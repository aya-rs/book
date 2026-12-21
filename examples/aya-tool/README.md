# myapp

An LSM program attached to the `task_alloc` hook that records the PID of
each new task in a map. It reads `task_struct` through bindings generated
with `aya-tool`.

## Prerequisites

1. Install a rust stable toolchain: `rustup install stable`
1. Install a rust nightly toolchain: `rustup install nightly`
1. Install bpf-linker: `cargo install bpf-linker`

## Build & Run

Use `cargo build`, `cargo check`, etc. as normal. Run your program with:

```shell
RUST_LOG=info cargo run
```
