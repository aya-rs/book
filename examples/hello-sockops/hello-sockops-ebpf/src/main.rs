#![no_std]
#![no_main]

use aya_ebpf::{macros::sock_ops, programs::SockOpsContext};
use aya_log_ebpf::info;

// From include/linux/socket.h.
const AF_INET: u32 = 2;

#[sock_ops]
pub fn hello_sockops(ctx: SockOpsContext) -> u32 {
    // `op` identifies the TCP event that triggered this call, one of the
    // `BPF_SOCK_OPS_*` values from include/uapi/linux/bpf.h.
    let op = ctx.op();
    if ctx.family() == AF_INET {
        // `local_ip4` is in network byte order, `local_port` in host byte
        // order.
        let local_ip4 = u32::from_be(ctx.local_ip4());
        let local_port = ctx.local_port();
        info!(&ctx, "op {} on {:i}:{}", op, local_ip4, local_port);
    }

    // The verifier only accepts 0 or 1. Returning 0 makes the kernel ignore
    // any reply set by the program, so always return 1.
    1
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
