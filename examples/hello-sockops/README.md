# hello-sockops

An eBPF program attached to the root cgroup that logs the local IPv4 address
and port of TCP sockets as the kernel invokes `sock_ops` callbacks on them.

## Prerequisites

1. Install a rust stable toolchain: `rustup install stable`
1. Install a rust nightly toolchain: `rustup install nightly`
1. Install bpf-linker: `cargo install bpf-linker`

## Build & Run

Use `cargo build`, `cargo check`, etc. as normal. Run your program with:

```shell
RUST_LOG=info cargo run
```

Open a TCP connection in a different terminal, for example with
`curl -4 http://example.com`, to see the callbacks logged.
