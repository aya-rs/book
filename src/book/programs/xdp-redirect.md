# Redirecting with AF_XDP

> [!NOTE]
> Full code for the example in this chapter is available [on GitHub][source-code].

An XDP program can do more than pass or drop packets: with `XDP_REDIRECT` it
can hand them to an [`AF_XDP`][af-xdp] socket, which delivers them to user
space without going through the kernel's network stack. In this chapter we
build a tiny ping responder: the XDP program redirects ICMP echo requests to
`AF_XDP` sockets, and a user space program turns each request into an echo
reply and sends it back out of the same interface.

## AF_XDP sockets, rings and queues

An `AF_XDP` socket exchanges packets with the kernel through a memory area
called the UMEM, which user space allocates and registers with the kernel. The
UMEM is divided into equally sized frames, each holding one packet, and the
two sides pass frames to each other over four single-producer,
single-consumer rings:

- the fill ring, on which user space gives the kernel empty frames to
  receive packets into
- the RX ring, on which the kernel hands user space the frames it received
  packets into
- the TX ring, on which user space gives the kernel frames to send
- the completion ring, on which the kernel returns frames it has sent

Only offsets into the UMEM travel over the rings; the packets themselves never
move. Every frame is always in exactly one place: on one of the rings, with the
kernel, or with user space. A program that forgets to give a frame back loses
it for good, and once all of them are lost the socket stops receiving.

A network interface spreads incoming traffic over its RX queues, and an
`AF_XDP` socket is bound to exactly one of them: it only receives packets that
arrive on that queue. To see all traffic we bind one socket per queue.

The sockets meet the XDP program in an `XskMap`, which maps an index to a
socket. User space stores each socket at the index of the queue it is bound
to, and the XDP program redirects a packet to the entry for the queue the
packet arrived on.

We use the [`xdpilone`][xdpilone] crate for the user space side. It is written
in Rust and takes care of the socket and ring plumbing without depending on
`libxdp` or `libbpf`.

## The eBPF component

The program parses the headers as in [Parsing Packets][parsing-packets] and
checks that the packet is an unfragmented IPv4 ICMP echo request. If it is, the
program redirects it to the socket for its RX queue. Anything else gets
`XDP_PASS`, so the rest of the system keeps working while the program is
attached.

The socket map is sized for the largest number of queues we want to serve:

```rust,ignore
{{#include ../../../examples/xdp-redirect/xdp-redirect-ebpf/src/main.rs:map}}
```

```rust,ignore
{{#include ../../../examples/xdp-redirect/xdp-redirect-ebpf/src/main.rs:redirect}}
```

Requests with IP options are passed to keep the parsing simple. Fragmented
requests are passed because an echo reply has to carry the request's whole
payload, and only the kernel reassembles fragments: the first fragment has the
"more fragments" flag set, and the others have a nonzero fragment offset and no
ICMP header at all.

The second argument to `redirect` is a set of flags, whose lower two bits are
the action to return if there is no socket at that index. We pass `XDP_PASS`,
so that echo requests arriving on a queue we haven't bound a socket to still
reach the kernel, which answers them as usual.

> [!NOTE]
> The fallback action needs Linux 5.3 or later. Older kernels reject any
> nonzero flags by returning `XDP_ABORTED`, and drop packets redirected to an
> empty index.

A redirected packet never reaches the kernel's network stack, so the kernel
doesn't answer it as well: our program is the only one that replies.

## The user space component

### Allocating the UMEM

Each socket gets its own UMEM of 64 frames of 4 KiB. The kernel requires it to
be page aligned:

```rust,ignore
{{#include ../../../examples/xdp-redirect/xdp-redirect/src/main.rs:umem}}
```

### Binding a socket to a queue

```rust,ignore
{{#include ../../../examples/xdp-redirect/xdp-redirect/src/main.rs:bind}}
```

We create the socket and its four rings and bind it to the interface queue,
then put every frame on the fill ring so that the kernel has somewhere to
receive packets into.

Binding without `XDP_BIND_COPY` or `XDP_BIND_ZEROCOPY` lets the kernel choose
how packets reach the UMEM. In zero-copy mode the driver DMAs packets straight
into the UMEM; this needs driver support, which most virtual interfaces lack.
Otherwise the socket works in copy mode, where the kernel copies each packet
into the UMEM. The program is the same either way.

`XDP_BIND_NEED_WAKEUP` asks the kernel to set a flag on the fill and TX rings
when it needs a syscall to make progress on them. Without it, user space has
no way to tell and has to make the syscall every time; with it, a busy socket
in zero-copy mode can avoid most of them. In copy mode the kernel only sends
packets from within a syscall, so the TX ring's flag is always set.

### Answering pings

Each socket is served by a loop that moves frames between the rings:

```rust,ignore
{{#include ../../../examples/xdp-redirect/xdp-redirect/src/main.rs:serve}}
```

On every round we:

- move the frames the kernel has finished sending from the completion ring
  back to the fill ring
- take the received frames off the RX ring and rewrite the echo requests
  among them into replies; any other frame goes straight back to the fill ring
- put the replies on the TX ring, and wake the kernel up if it asked for it

Rings can be full. Frames that don't fit stay where they are, in `free` or
`replies`, until the next round, so none of them is ever lost.

When there is nothing left to do we wait for the socket to become readable,
which happens when packets arrive on the RX ring. Frames returning on the
completion ring don't make the socket readable, so while some are still in
flight we only wait for a millisecond.

The reply is built in place, in the frame the request was received into:

```rust,ignore
{{#include ../../../examples/xdp-redirect/xdp-redirect/src/main.rs:reply}}
```

We swap the Ethernet and IPv4 source and destination addresses, change the
ICMP type from echo request to echo reply, and update the ICMP checksum for
the changed type. The rest of the packet, including the identifier, sequence
number and payload of the request, goes back unchanged, as an echo reply
requires.

### Putting it together

```rust,ignore
{{#include ../../../examples/xdp-redirect/xdp-redirect/src/main.rs:main}}
```

After attaching the XDP program we bind a socket to every RX queue of the
interface and store each socket in `SOCKS` at the index of its queue. By
default we count the queues in sysfs:

```rust,ignore
{{#include ../../../examples/xdp-redirect/xdp-redirect/src/main.rs:queues}}
```

Use `--queues` to serve fewer queues. A queue we fail to bind is logged and
skipped: the eBPF program passes its echo requests to the kernel.

## Running the program

Pinging an address of the machine the program runs on won't work: the kernel
delivers those packets over the loopback interface, so they never arrive on a
network interface and XDP never sees them. Instead, create a pair of virtual
Ethernet interfaces with one end in a separate network namespace and ping
across them:

```console
sudo ip netns add xdp-peer
sudo ip link add xdp0 type veth peer name xdp1 netns xdp-peer
sudo ip addr add 10.0.0.1/24 dev xdp0
sudo ip link set xdp0 up
sudo ip -n xdp-peer addr add 10.0.0.2/24 dev xdp1
sudo ip -n xdp-peer link set xdp1 up
```

Start the program on `xdp0`:

```console
RUST_LOG=info cargo run -- --iface xdp0
```

and ping it from the namespace in another terminal:

```console
sudo ip netns exec xdp-peer ping -4 -c 3 10.0.0.1
```

To check that the replies come from our program rather than the kernel, tell
the kernel to ignore echo requests and ping again: the pings are still
answered while the program runs, and no longer once it stops.

```console
sudo sysctl net.ipv4.icmp_echo_ignore_all=1
```

Clean up with:

```console
sudo sysctl net.ipv4.icmp_echo_ignore_all=0
sudo ip netns del xdp-peer
```

Deleting the namespace deletes both ends of the veth pair.

[source-code]: https://github.com/aya-rs/book/tree/main/examples/xdp-redirect
[af-xdp]: https://www.kernel.org/doc/html/latest/networking/af_xdp.html
[xdpilone]: https://docs.rs/xdpilone
[parsing-packets]: ../start/parsing-packets.md
