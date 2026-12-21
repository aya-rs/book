# Getting Data to User Space

In the previous chapters we logged packet information with aya-log. Logging is
great for debugging, but log lines are text meant for humans. When a user space
program needs to act on what the eBPF program observed, it is better to send it
structured data. In this chapter we'll define our own struct in the `-common`
crate, fill it in from the eBPF program and read it from user space.

> [!NOTE]
> Full code for the example in this chapter is available [on GitHub][source-code].

## Choosing a map

eBPF programs send data to user space through maps. For a stream of events, the
two candidates are:

- [`RingBuf`][ringbuf], a single buffer shared by all CPUs. Events arrive in
  the order in which they were submitted, and the eBPF program can write an
  event directly into the buffer instead of copying it from the stack. It
  requires Linux 5.8 or newer.
- [`PerfEventArray`][perf-event-array], a collection of per-CPU buffers. Each
  CPU writes to its own buffer, so events from different CPUs are unordered
  and user space has to read every CPU's buffer. It works on kernels as old as
  Linux 4.3.

Aya recommends `RingBuf` for transferring per-event data, so that's what we'll
use in this chapter. If you need to support older kernels, the
[Cgroup SKB](../programs/cgroup-skb.md) example sends the same kind of struct
through a `PerfEventArray`; everything this chapter says about defining the
struct applies there too.

## Defining the data

We want to send the source IPv4 address and port of each packet. Both the eBPF
program and the user space program need to agree on how those values are laid
out in memory, so we define the struct in the `-common` crate that both of
them depend on:

```rust,ignore
{{#include ../../../examples/xdp-ringbuf/xdp-ringbuf-common/src/lib.rs}}
```

1. `#[repr(C)]` gives the struct a stable, C-compatible layout, so the eBPF
   program and user space agree on the offset of each field.
1. The port is a `u16`, but we store it in a `u32` so that the struct has no
   padding. See below for why that matters.

The struct is copied byte by byte from kernel memory to user memory, so it has
to be plain old data: no pointers or references (they would be meaningless in
the other address space), and only fields for which every bit pattern is valid,
such as integers and arrays of integers. Aya expresses this requirement with
its [`Pod`][pod] trait, which is needed to use a struct as the key or value of
maps such as `HashMap`. `RingBuf` hands user space raw bytes instead, so it's up
to us to uphold it when we turn the bytes back into a `PacketLog`.

Both programs run on the same machine, so the fields are in host byte order.
Packet headers, on the other hand, are in network byte order (big endian),
which is why the eBPF program converts the address and the port before storing
them.

> [!TIP]
> **Alignment, padding and verifier errors**
>
> To keep fields aligned, the compiler may insert padding bytes between them.
> For example, in
>
> ```rust,ignore
> #[repr(C)]
> struct SourceInfo {
>     source_port: u16,
>     source_ip: u32,
> }
> ```
>
> two bytes of padding are inserted after `source_port` so that `source_ip`
> is aligned to 4 bytes. Nothing initializes the padding bytes. When such a
> struct is built on the stack and copied to a map (for example with
> `PerfEventArray::output` or `RingBuf::output`), the verifier may reject the
> program with the infamous `invalid indirect read from stack` error. When it
> is written directly into a `RingBuf` entry, user space may instead see
> whatever bytes were previously in that part of the buffer.
>
> To avoid this, make sure your structs have no implicit padding, either by
> making the fields larger, as we did with the port, or by adding the padding
> explicitly and setting it to zero:
>
> ```rust,ignore
> #[repr(C)]
> pub struct SourceInfo {
>     pub source_port: u16,
>     pub _padding: u16,
>     pub source_ip: u32,
> }
> ```
>
> `#[repr(packed)]` also removes padding, but creating references to unaligned
> fields is not allowed and unaligned accesses can be slower, so explicit
> padding is usually the better choice.

## Sending events from eBPF

The eBPF program parses packets much like in the
[Parsing Packets](parsing-packets.md) chapter. It also uses the header length
from the IPv4 header to find the TCP or UDP header, since IPv4 options can make
the header longer than `Ipv4Hdr::LEN`, and skips fragments other than the
first one, which don't contain a TCP or UDP header. Instead of logging the
source address and port, it puts them in a `PacketLog` and submits it to a
`RingBuf` map:

```rust,ignore
{{#include ../../../examples/xdp-ringbuf/xdp-ringbuf-ebpf/src/main.rs}}
```

1. Create the ring buffer. Its size is in bytes and must be a power-of-2
   multiple of the page size.
1. Reserve space for one `PacketLog` in the ring buffer. `reserve` returns
   `None` when the buffer is full, in which case we drop the event.
1. Write the event directly into the reserved space.
1. Submit the entry, making it visible to user space.

## Reading events in user space

On the user space side, we take ownership of the `EVENTS` map and wrap it in
Aya's [`RingBuf`][ringbuf-user]. The ring buffer's file descriptor becomes
readable when new events are available, so we register it with Tokio's
[`AsyncFd`][async-fd] and drain the buffer whenever it's readable:

```rust,ignore
{{#include ../../../examples/xdp-ringbuf/xdp-ringbuf/src/main.rs}}
```

1. Take the `EVENTS` map out of the `Ebpf` instance and open it as a
   `RingBuf`.
1. Register the ring buffer with Tokio so that we can wait for it to become
   readable.
1. Read all the events that are currently in the buffer.
1. Make sure the event has the size we expect before interpreting it.
1. Copy the bytes into a `PacketLog`. Ring buffer entries are 8-byte aligned,
   but `read_unaligned` doesn't rely on that.
1. Log the event. `Ipv4Addr::from` takes the address in host byte order, which
   is how the eBPF program stored it.

## Running the program

As before, the interface can be overwritten by providing the interface name as a
parameter, for example, `RUST_LOG=info cargo run -- --iface wlp2s0`.

```console
$ RUST_LOG=info cargo run
[2023-01-25T08:57:41Z INFO  xdp_ringbuf] SRC IP: 60.235.240.157, SRC PORT: 443
[2023-01-25T08:57:41Z INFO  xdp_ringbuf] SRC IP: 98.21.76.76, SRC PORT: 443
[2023-01-25T08:57:41Z INFO  xdp_ringbuf] SRC IP: 95.194.217.172, SRC PORT: 443
[2023-01-25T08:57:41Z INFO  xdp_ringbuf] SRC IP: 95.194.217.172, SRC PORT: 443
[2023-01-25T08:57:41Z INFO  xdp_ringbuf] SRC IP: 95.10.251.142, SRC PORT: 443
```

[source-code]: https://github.com/aya-rs/book/tree/main/examples/xdp-ringbuf
[ringbuf]: https://docs.rs/aya-ebpf/latest/aya_ebpf/maps/ring_buf/struct.RingBuf.html
[perf-event-array]: https://docs.rs/aya-ebpf/latest/aya_ebpf/maps/perf/struct.PerfEventArray.html
[pod]: https://docs.rs/aya/latest/aya/trait.Pod.html
[ringbuf-user]: https://docs.rs/aya/latest/aya/maps/ring_buf/struct.RingBuf.html
[async-fd]: https://docs.rs/tokio/latest/tokio/io/unix/struct.AsyncFd.html
