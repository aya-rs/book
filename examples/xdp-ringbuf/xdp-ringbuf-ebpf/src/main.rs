#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::RingBuf,
    programs::XdpContext,
};

use core::mem;
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpError, IpProto, Ipv4Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};
use xdp_ringbuf_common::PacketLog;

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[map] // (1)
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[xdp]
pub fn xdp_ringbuf(ctx: XdpContext) -> u32 {
    match try_xdp_ringbuf(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();

    if start + offset + len > end {
        return Err(());
    }

    Ok((start + offset) as *const T)
}

fn try_xdp_ringbuf(ctx: XdpContext) -> Result<u32, ()> {
    let ethhdr: *const EthHdr = ptr_at(&ctx, 0)?;
    match unsafe { (*ethhdr).ether_type() } {
        Ok(EtherType::Ipv4) => {}
        _ => return Ok(xdp_action::XDP_PASS),
    }

    let ipv4hdr: *const Ipv4Hdr = ptr_at(&ctx, EthHdr::LEN)?;
    let source_addr = u32::from_be_bytes(unsafe { (*ipv4hdr).src_addr });

    // Only the first fragment of a packet carries the TCP or UDP header.
    if unsafe { (*ipv4hdr).frag_offset() } != 0 {
        return Ok(xdp_action::XDP_PASS);
    }

    // The IPv4 header can be longer than `Ipv4Hdr::LEN` if it has options.
    let ip_header_len = usize::from(unsafe { (*ipv4hdr).ihl() });
    if ip_header_len < Ipv4Hdr::LEN {
        return Ok(xdp_action::XDP_PASS);
    }
    let transport_offset = EthHdr::LEN + ip_header_len;

    let proto = unsafe { (*ipv4hdr).proto() }
        .map_err(|IpError::InvalidProto(_proto)| ())?;

    let source_port = match proto {
        IpProto::Tcp => {
            let tcphdr: *const TcpHdr = ptr_at(&ctx, transport_offset)?;
            u16::from_be_bytes(unsafe { (*tcphdr).source })
        }
        IpProto::Udp => {
            let udphdr: *const UdpHdr = ptr_at(&ctx, transport_offset)?;
            unsafe { (*udphdr).src_port() }
        }
        _ => return Ok(xdp_action::XDP_PASS),
    };

    // (2)
    if let Some(mut entry) = EVENTS.reserve::<PacketLog>(0) {
        // (3)
        entry.write(PacketLog {
            ipv4_address: source_addr,
            port: u32::from(source_port),
        });
        // (4)
        entry.submit(0);
    }

    Ok(xdp_action::XDP_PASS)
}
