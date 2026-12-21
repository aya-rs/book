# xdp-redirect

An XDP program that redirects IPv4 ICMP echo requests to `AF_XDP` sockets,
and a user space program that answers them with echo replies.

## Prerequisites

1. Install a rust stable toolchain: `rustup install stable`
1. Install a rust nightly toolchain: `rustup install nightly`
1. Install bpf-linker: `cargo install bpf-linker`

## Build & Run

Use `cargo build`, `cargo check`, etc. as normal. Run your program with:

```shell
RUST_LOG=info cargo run -- --iface <interface>
```

See [Redirecting with AF_XDP](../../src/book/programs/xdp-redirect.md) for how
to test it with a veth pair.
