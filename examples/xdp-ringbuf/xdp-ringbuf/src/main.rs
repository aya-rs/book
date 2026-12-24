use std::{ffi::CString, net::Ipv4Addr};

use anyhow::Context as _;
use aya::{
    maps::RingBuf,
    programs::{Xdp, XdpMode},
};
use clap::Parser;
use log::{info, warn};
use tokio::{
    io::{Interest, unix::AsyncFd},
    signal,
};
use xdp_ringbuf_common::PacketLog;

#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long, default_value = "eth0")]
    iface: CString,
}

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    let opt = Opt::parse();

    env_logger::init();

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Ebpf::load_file` instead.
    let mut bpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/xdp-ringbuf"
    )))?;
    let program: &mut Xdp =
        bpf.program_mut("xdp_ringbuf").unwrap().try_into()?;
    program.load(None)?;
    program.attach(&opt.iface, XdpMode::default())
        .context("failed to attach the XDP program with default mode - try changing XdpMode::default() to XdpMode::Skb")?;

    // (1)
    let ring_buf = RingBuf::try_from(
        bpf.take_map("EVENTS").context("EVENTS map not found")?,
    )?;
    // (2)
    // SAFETY: The ring buffer owns the fd, and `next` does not close or
    // replace it.
    let mut ring_buf = unsafe {
        AsyncFd::register_with_interest(ring_buf, Interest::READABLE)
    }?;

    tokio::task::spawn(async move {
        loop {
            let mut guard = ring_buf.readable_mut().await.unwrap();
            let ring_buf = guard.get_inner_mut();
            // (3)
            while let Some(item) = ring_buf.next() {
                // (4)
                if item.len() != size_of::<PacketLog>() {
                    warn!("unexpected event size: {}", item.len());
                    continue;
                }
                // (5)
                // SAFETY: The length matches, and `PacketLog` is `repr(C)`
                // with only integer fields, so every bit pattern is valid.
                let event: PacketLog = unsafe {
                    item.as_ptr().cast::<PacketLog>().read_unaligned()
                };
                // (6)
                info!(
                    "SRC IP: {}, SRC PORT: {}",
                    Ipv4Addr::from(event.ipv4_address),
                    event.port
                );
            }
            guard.clear_ready();
        }
    });

    let ctrl_c = signal::ctrl_c();
    info!("Waiting for Ctrl-C...");
    ctrl_c.await?;
    info!("Exiting...");

    Ok(())
}
