#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::XskMap,
    programs::XdpContext,
};
use aya_log_ebpf::info;
use core::mem;
use network_types::{
    eth::{EthHdr, EtherType},
    icmp::{Icmpv4Hdr, Icmpv4Type},
    ip::{IpProto, Ipv4Hdr},
};

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

// ANCHOR: map
/// One `AF_XDP` socket per RX queue, indexed by queue ID.
///
/// User space fills in an entry for every queue it binds. Interfaces with more
/// RX queues than this need a bigger map.
#[map]
static SOCKS: XskMap = XskMap::with_max_entries(64, 0);
// ANCHOR_END: map

#[xdp]
pub fn xdp_redirect(ctx: XdpContext) -> u32 {
    // Packets too short to hold the headers we look at aren't ours; pass them
    // on to the kernel.
    try_xdp_redirect(ctx).unwrap_or(xdp_action::XDP_PASS)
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

// ANCHOR: redirect
fn try_xdp_redirect(ctx: XdpContext) -> Result<u32, ()> {
    let ethhdr: *const EthHdr = ptr_at(&ctx, 0)?;
    match unsafe { (*ethhdr).ether_type() } {
        Ok(EtherType::Ipv4) => {}
        _ => return Ok(xdp_action::XDP_PASS),
    }

    let ipv4hdr: *const Ipv4Hdr = ptr_at(&ctx, EthHdr::LEN)?;
    if unsafe { (*ipv4hdr).proto } != IpProto::Icmp as u8 {
        return Ok(xdp_action::XDP_PASS);
    }
    // The ICMP header comes right after a header without options; leave
    // anything else to the kernel.
    if usize::from(unsafe { (*ipv4hdr).ihl() }) != Ipv4Hdr::LEN {
        return Ok(xdp_action::XDP_PASS);
    }
    // A reply has to echo the whole request, so leave fragments to the
    // kernel, which reassembles them first. The first fragment has the "more
    // fragments" flag set and the others have a nonzero offset.
    const MORE_FRAGMENTS: u8 = 0b001;
    if unsafe { (*ipv4hdr).frag_offset() } != 0
        || unsafe { (*ipv4hdr).frag_flags() } & MORE_FRAGMENTS != 0
    {
        return Ok(xdp_action::XDP_PASS);
    }

    let icmphdr: *const Icmpv4Hdr = ptr_at(&ctx, EthHdr::LEN + Ipv4Hdr::LEN)?;
    if unsafe { (*icmphdr).type_ } != Icmpv4Type::Echo as u8 {
        return Ok(xdp_action::XDP_PASS);
    }

    let queue = ctx.rx_queue_index();
    info!(&ctx, "redirecting echo request from queue {}", queue);

    // If no socket is bound to this queue, the lower bits of the flags are
    // returned instead: pass the packet on and let the kernel answer it.
    let action = match SOCKS.redirect(queue, u64::from(xdp_action::XDP_PASS)) {
        Ok(action) | Err(action) => action,
    };
    Ok(action)
}
// ANCHOR_END: redirect
