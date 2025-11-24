# Sockets

> [!NOTE]
> Full code for the example in this chapter is available [on GitHub][source-code].

## What are SockOps programs?

SockOps programs (`BPF_PROG_TYPE_SOCK_OPS`) are attached to v2 cgroups and are
invoked at various points in the life of a TCP socket owned by that cgroup:
when a connection is initiated or established, when retransmission timers
fire, and so on. They can observe those events and tune per-connection
parameters, for example with the `bpf_setsockopt` helper.

See [docs.ebpf.io][sock-ops-docs] for a more detailed description of the
program type.

## Example project

Let's write a program that logs the local IPv4 address and port of TCP sockets
each time the kernel invokes it. The project can be generated with:

```console
cargo generate --name hello-sockops -d program_type=sock_ops \
    https://github.com/aya-rs/aya-template
```

## eBPF code

The program:

- Reads the operation (`op`) that triggered the call. Its values are the
  `BPF_SOCK_OPS_*` constants from `include/uapi/linux/bpf.h`.
- Checks whether the socket family is `AF_INET`.
- Reads the local address and local port from `SockOpsContext`. The address is
  stored in network byte order, so it is converted to host byte order before
  being logged with the `{:i}` (IP address) display hint; the port is already
  in host byte order.
- Returns `1`. The verifier only accepts `0` or `1` from a SockOps program, and
  `0` makes the kernel ignore any reply the program sets.

Here's what the eBPF code looks like:

```rust,ignore
{{#include ../../../examples/hello-sockops/hello-sockops-ebpf/src/main.rs}}
```

## Userspace code

The userspace side loads the compiled eBPF object, initializes Aya's logger,
loads the `hello_sockops` program, and attaches it to the root of the cgroup v2
hierarchy (`/sys/fs/cgroup`) so that it sees every TCP socket on the system.
It attaches with `CgroupAttachMode::AllowMultiple` so that it can coexist with
other programs attached to the same cgroup.

Here's what the code looks like:

```rust,ignore
{{#include ../../../examples/hello-sockops/hello-sockops/src/main.rs}}
```

## Running the program

Start the program with `RUST_LOG=info cargo run` and run
`curl -4 http://example.com` in another terminal. The eBPF program logs a line for
each callback on the new connection's socket.

[sock-ops-docs]: https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_SOCK_OPS/
[source-code]: https://github.com/aya-rs/book/tree/main/examples/hello-sockops
