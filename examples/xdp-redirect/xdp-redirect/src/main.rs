use std::{
    ffi::{CStr, CString},
    fs, io,
    mem::offset_of,
    num::NonZeroU32,
    os::fd::AsRawFd as _,
    ptr::NonNull,
    slice,
    time::Duration,
};

use anyhow::Context as _;
use aya::{
    maps::XskMap,
    programs::{Xdp, XdpMode},
};
use aya_log::EbpfLogger;
use clap::Parser;
use log::{info, warn};
use network_types::{
    eth::EthHdr,
    icmp::{Icmpv4Hdr, Icmpv4Type},
    ip::Ipv4Hdr,
};
use tokio::{
    io::{Interest, unix::AsyncFd},
    signal,
    task::{self, LocalSet},
    time,
};
use xdpilone::{
    BufIdx, DeviceQueue, IfInfo, RingRx, RingTx, Socket, SocketConfig, Umem,
    UmemConfig, xdp::XdpDesc,
};

#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long, default_value = "eth0")]
    iface: CString,
    /// Number of RX queues to serve, starting at queue 0. Defaults to the
    /// number of RX queues the interface has.
    #[clap(short, long)]
    queues: Option<u32>,
}

// ANCHOR: umem
/// Size of one frame of the UMEM. Each frame holds one packet.
const FRAME_SIZE: u32 = 4096;
/// Number of frames per socket. Every ring has this many entries too, so a
/// ring always has room for all the frames.
const FRAME_COUNT: u32 = 64;
const UMEM_SIZE: usize = (FRAME_SIZE * FRAME_COUNT) as usize;

/// The packet buffers shared with the kernel. They must be page aligned; 64 KiB
/// is the largest page size on x86-64 and arm64.
#[repr(C, align(65536))]
struct Frames([u8; UMEM_SIZE]);
// ANCHOR_END: umem

/// An `AF_XDP` socket bound to one RX queue, with the rings that drive it.
struct Responder {
    queue_id: u32,
    rx: AsyncFd<RingRx>,
    tx: RingTx,
    /// The fill and completion rings.
    device: DeviceQueue,
    umem: Umem,
}

fn os_error(err: xdpilone::Errno) -> io::Error {
    io::Error::from_raw_os_error(err.get_raw().abs())
}

impl Responder {
    // ANCHOR: bind
    fn bind(iface: &CStr, queue_id: u32) -> anyhow::Result<Self> {
        // The kernel writes into this memory until the socket is closed, so it
        // must not be freed before then. Leaking it is the simplest way to make
        // sure of that.
        let frames = Box::leak(Box::new(Frames([0; UMEM_SIZE])));
        let config = UmemConfig {
            fill_size: FRAME_COUNT,
            complete_size: FRAME_COUNT,
            frame_size: FRAME_SIZE,
            ..UmemConfig::default()
        };
        // SAFETY: `frames` is page aligned, lives forever and is only accessed
        // through `umem` from here on.
        let umem =
            unsafe { Umem::new(config, NonNull::from(&mut frames.0[..])) }
                .map_err(os_error)
                .context("failed to register the UMEM")?;

        let mut info = IfInfo::invalid();
        info.from_name(iface)
            .map_err(os_error)
            .with_context(|| format!("no interface named {iface:?}"))?;
        info.set_queue(queue_id);
        let socket = Socket::with_shared(&info, &umem)
            .map_err(os_error)
            .context("failed to create an AF_XDP socket")?;
        let mut device = umem
            .fq_cq(&socket)
            .map_err(os_error)
            .context("failed to create the fill and completion rings")?;
        let rings = umem
            .rx_tx(
                &socket,
                &SocketConfig {
                    rx_size: NonZeroU32::new(FRAME_COUNT),
                    tx_size: NonZeroU32::new(FRAME_COUNT),
                    // Have the kernel tell us when it needs a syscall to make
                    // progress, instead of making one every time.
                    bind_flags: SocketConfig::XDP_BIND_NEED_WAKEUP,
                },
            )
            .map_err(os_error)
            .context("failed to create the RX and TX rings")?;
        let rx = rings.map_rx().map_err(os_error)?;
        let tx = rings.map_tx().map_err(os_error)?;
        // Without XDP_BIND_COPY or XDP_BIND_ZEROCOPY, the kernel uses
        // zero-copy if the driver supports it and copy mode otherwise.
        umem.bind(&rings)
            .map_err(os_error)
            .with_context(|| format!("failed to bind to queue {queue_id}"))?;

        // Give every frame to the kernel to receive packets into.
        let mut fill = device.fill(FRAME_COUNT);
        let filled =
            fill.insert((0..FRAME_COUNT).map(|i| u64::from(i * FRAME_SIZE)));
        fill.commit();
        drop(fill);
        assert_eq!(filled, FRAME_COUNT);

        // SAFETY: The RX ring owns the socket's fd, and receiving does not
        // close or replace it.
        let rx =
            unsafe { AsyncFd::register_with_interest(rx, Interest::READABLE) }
                .map_err(|e| e.into_parts().1)?;
        Ok(Self {
            queue_id,
            rx,
            tx,
            device,
            umem,
        })
    }
    // ANCHOR_END: bind

    // ANCHOR: serve
    async fn serve(self) -> anyhow::Result<()> {
        let Self {
            queue_id,
            mut rx,
            mut tx,
            mut device,
            umem,
        } = self;
        // Frames we own that don't hold a reply; they go back to the kernel on
        // the fill ring.
        let mut free = Vec::with_capacity(FRAME_COUNT as usize);
        // Echo replies we haven't put on the TX ring yet.
        let mut replies = Vec::with_capacity(FRAME_COUNT as usize);
        // Frames on the TX ring or the completion ring.
        let mut in_flight = 0;
        loop {
            // Frames the kernel has finished sending can receive again.
            {
                let mut completed = device.complete(in_flight);
                let before = free.len();
                free.extend(completed.by_ref());
                completed.release();
                in_flight -= u32::try_from(free.len() - before)?;
            }

            if !free.is_empty() {
                let mut fill = device.fill(u32::try_from(free.len())?);
                let filled = fill.insert(free.iter().copied());
                fill.commit();
                drop(fill);
                // Whatever didn't fit stays in `free` for the next round.
                free.drain(..filled as usize);
                if device.needs_wakeup() {
                    device.wake();
                }
            }

            let mut received = 0;
            {
                let mut batch = rx.get_mut().receive(FRAME_COUNT);
                while let Some(desc) = batch.read() {
                    received += 1;
                    // SAFETY: The kernel handed us this frame on the RX ring,
                    // and it's ours until we put it on the TX or fill ring.
                    if unsafe { echo_reply(&umem, &desc) } {
                        replies.push(desc);
                    } else {
                        free.push(desc.addr);
                    }
                }
                batch.release();
            }

            if !replies.is_empty() {
                let mut batch = tx.transmit(u32::try_from(replies.len())?);
                let sent = batch.insert(replies.iter().copied());
                batch.commit();
                drop(batch);
                info!("queue {queue_id}: sending {sent} echo replies");
                // Whatever didn't fit stays in `replies` for the next round.
                replies.drain(..sent as usize);
                in_flight += sent;
            }
            // In copy mode the kernel only transmits from within a syscall, so
            // this is set whenever there is something to send.
            if in_flight > 0 && tx.needs_wakeup() {
                tx.wake();
            }

            if received == 0 {
                if in_flight == 0 && replies.is_empty() {
                    rx.readable_mut().await?.clear_ready();
                } else {
                    // Completed transmissions don't make the socket readable,
                    // so check back soon.
                    let readable = rx.readable_mut();
                    if let Ok(guard) =
                        time::timeout(Duration::from_millis(1), readable).await
                    {
                        guard?.clear_ready();
                    }
                }
            } else {
                // Under sustained traffic every batch is nonempty, so yield to
                // let the other queues and the Ctrl-C handler run.
                task::yield_now().await;
            }
        }
    }
    // ANCHOR_END: serve
}

// ANCHOR: reply
/// Turns the ICMP echo request in the frame `desc` points to into an echo
/// reply, in place. Returns `false` if it isn't one.
///
/// # Safety
///
/// The frame must belong to user space: received on the RX ring and not yet
/// put on the fill or TX ring.
unsafe fn echo_reply(umem: &Umem, desc: &XdpDesc) -> bool {
    const IP: usize = EthHdr::LEN;
    const ICMP: usize = IP + Ipv4Hdr::LEN;
    const ICMP_TYPE: usize = ICMP + offset_of!(Icmpv4Hdr, type_);
    const ICMP_CHECK: usize = ICMP + offset_of!(Icmpv4Hdr, check);

    let index = BufIdx((desc.addr / u64::from(FRAME_SIZE)) as u32);
    let Some(chunk) = umem.frame(index) else {
        return false;
    };
    let offset = (desc.addr - chunk.offset) as usize;
    let len = desc.len as usize;
    if offset + len > chunk.addr.len() {
        return false;
    }
    // SAFETY: The range is within the frame, and the caller guarantees that
    // nothing else accesses the frame.
    let packet = unsafe {
        let start = chunk.addr.cast::<u8>().as_ptr().add(offset);
        slice::from_raw_parts_mut(start, len)
    };

    // The eBPF program only redirects unfragmented echo requests without IP
    // options.
    if packet.len() < ICMP + Icmpv4Hdr::LEN
        || packet[ICMP_TYPE] != Icmpv4Type::Echo as u8
    {
        return false;
    }

    // Send it back where it came from.
    let (dst, src) = packet[..IP].split_at_mut(offset_of!(EthHdr, src_addr));
    dst.swap_with_slice(&mut src[..dst.len()]);
    // The source and destination addresses end the IPv4 header. Swapping them
    // leaves its checksum unchanged.
    let addrs = &mut packet[IP + offset_of!(Ipv4Hdr, src_addr)..ICMP];
    let (src, dst) = addrs.split_at_mut(addrs.len() / 2);
    src.swap_with_slice(dst);

    packet[ICMP_TYPE] = Icmpv4Type::EchoReply as u8;
    // Update the checksum for the new type instead of computing it over the
    // whole message (RFC 1624): HC' = ~(~HC + ~m + m'), where m is the 16-bit
    // word holding the type and code.
    let code = packet[ICMP_TYPE + 1];
    let old = u16::from_be_bytes([Icmpv4Type::Echo as u8, code]);
    let new = u16::from_be_bytes([Icmpv4Type::EchoReply as u8, code]);
    let check =
        u16::from_be_bytes([packet[ICMP_CHECK], packet[ICMP_CHECK + 1]]);
    let mut sum = u32::from(!check) + u32::from(!old) + u32::from(new);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    let check = !(sum as u16);
    packet[ICMP_CHECK..ICMP_CHECK + 2].copy_from_slice(&check.to_be_bytes());
    true
}
// ANCHOR_END: reply

// ANCHOR: queues
/// Counts the interface's RX queues, which sysfs lists as
/// `/sys/class/net/<iface>/queues/rx-<n>`.
fn rx_queue_count(iface: &CStr) -> anyhow::Result<u32> {
    let dir = format!("/sys/class/net/{}/queues", iface.to_str()?);
    let mut count = 0;
    for entry in
        fs::read_dir(&dir).with_context(|| format!("failed to read {dir}"))?
    {
        if entry?.file_name().as_encoded_bytes().starts_with(b"rx-") {
            count += 1;
        }
    }
    Ok(count)
}
// ANCHOR_END: queues

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let Opt { iface, queues } = Opt::parse();

    env_logger::init();

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Ebpf::load_file` instead.
    let mut bpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/xdp-redirect"
    )))?;
    match EbpfLogger::init(&mut bpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            // SAFETY: The logger owns the fd, and `flush` does not close
            // or replace it.
            let mut logger = unsafe {
                AsyncFd::register_with_interest(logger, Interest::READABLE)
            }?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }
    // ANCHOR: main
    let program: &mut Xdp =
        bpf.program_mut("xdp_redirect").unwrap().try_into()?;
    program.load(None)?;
    program.attach(&iface, XdpMode::default())
        .context("failed to attach the XDP program with default mode - try changing XdpMode::default() to XdpMode::Skb")?;

    let queues = match queues {
        Some(queues) => queues,
        None => rx_queue_count(&iface)?,
    };
    let mut socks: XskMap<_> = bpf.map_mut("SOCKS").unwrap().try_into()?;
    // The rings aren't `Send`, so serve every queue from this thread.
    let responders = LocalSet::new();
    let mut bound = 0;
    for queue_id in 0..queues {
        // A queue we can't serve isn't fatal: the eBPF program passes its
        // echo requests on to the kernel.
        let responder = match Responder::bind(&iface, queue_id) {
            Ok(responder) => responder,
            Err(e) => {
                warn!("not serving queue {queue_id}: {e:#}");
                continue;
            }
        };
        if let Err(e) = socks.set(queue_id, responder.rx.as_raw_fd(), 0) {
            warn!("not serving queue {queue_id}: {e}");
            continue;
        }
        responders.spawn_local(async move {
            if let Err(e) = responder.serve().await {
                warn!("stopped serving queue {queue_id}: {e:#}");
            }
        });
        bound += 1;
    }
    anyhow::ensure!(bound > 0, "failed to serve any of {queues} RX queues");
    // ANCHOR_END: main

    info!("Serving {bound} of {queues} RX queues. Waiting for Ctrl-C...");
    responders.run_until(signal::ctrl_c()).await?;
    info!("Exiting...");

    Ok(())
}
