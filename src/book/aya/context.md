# Reading Values From A Context

Every eBPF program is called with a single argument: a pointer whose meaning
depends on the program type. For a kprobe it points to the saved CPU registers,
for a tracepoint to the event's record, and for XDP to a description of the
packet. Aya wraps this pointer in a context type, such as `ProbeContext` or
`XdpContext`, and the accessors on that type are how your program reads
values.

This page is an overview of those accessors. The chapter for each program type
shows them in a complete example.

## Accessors by context type

<!-- markdownlint-disable MD013 -->

| Context | Accessors | Example |
| --- | --- | --- |
| Every context (`EbpfContext` trait) | `pid()`, `tgid()`, `uid()`, `gid()`, `command()` | |
| `ProbeContext` (kprobe, uprobe) | `arg(n) -> Option<T>` | [Probes](../programs/probes.md) |
| `RetProbeContext` (kretprobe, uretprobe) | `ret() -> T` | |
| `FEntryContext` | `arg(n) -> T` | [Fentry / Fexit](../programs/fentry.md) |
| `FExitContext` | `arg(n) -> T`, `ret() -> Result<T, i32>` | [Fentry / Fexit](../programs/fentry.md) |
| `TracePointContext` | `unsafe read_at(offset) -> Result<T, i32>` | [Tracepoints](../programs/tracepoints.md) |
| `RawTracePointContext`, `BtfTracePointContext` | `arg(n) -> T` | |
| `LsmContext` | `arg(n) -> T` | [LSM](../programs/lsm.md) |
| `XdpContext` | `data()`, `data_end()` | [Parsing Packets](../start/parsing-packets.md), [XDP](../programs/xdp.md) |
| `TcContext` | `data()`, `data_end()`, `load(offset)`, `load_bytes(offset, buf)` | [Classifiers](../programs/classifiers.md) |
| `SkBuffContext` (cgroup SKB) | `data()`, `data_end()`, `load(offset)`, `load_bytes(offset, buf)` | [Cgroup SKB](../programs/cgroup-skb.md) |
| `SkBuffContext` (socket filter) | `load(offset)`, `load_bytes(offset, buf)` | |

<!-- markdownlint-enable MD013 -->

The `EbpfContext` methods don't read the context at all. They call the
`bpf_get_current_pid_tgid`, `bpf_get_current_uid_gid` and
`bpf_get_current_comm` helpers, which describe the task currently running on
the CPU. Note that `pid` returns the kernel's thread ID; the value userspace
calls the process ID is `tgid`.

Tracing programs (probes, tracepoints, fentry/fexit and LSM) can call these
helpers on any kernel. Packet-processing programs (XDP, classifiers, socket
filters and cgroup SKB) can't: the verifier rejects the call before Linux 6.10
for `pid` and `tgid`, and before Linux 6.16 for `uid`, `gid` and `command`,
which also needs `CAP_PERFMON`. Even where the call is allowed, the current
task in a packet-processing program is whichever task the CPU happens to be
running when the packet is processed, which may have nothing to do with the
packet.

## Kernel and user memory

The accessors return plain values: integers, or pointers that your program has
to read through. How it does that depends on the program type.

- In kprobes and uprobes, a pointer argument can't be dereferenced directly.
  Copy the data with `bpf_probe_read_kernel` (or `bpf_probe_read_kernel_buf`
  and `bpf_probe_read_kernel_str_bytes` for buffers and strings) when it points
  to kernel memory, and with the `bpf_probe_read_user` family when it points to
  user memory, as it usually does in a uprobe.
- In fentry, fexit, BTF tracepoint and LSM programs, the verifier knows the
  argument types from the kernel's BTF, so pointers to kernel structures can be
  dereferenced directly.
- Pointers into user memory, such as the filename passed to a system call,
  need a helper that reads user memory, such as `bpf_probe_read_user` or
  `bpf_probe_read_user_str_bytes`, in every program type.

## Tracepoint offsets

`TracePointContext::read_at` reads a value at a byte offset into the event's
record. The offsets come from the event's format file,
`/sys/kernel/tracing/events/<category>/<event>/format` (or the same path under
`/sys/kernel/debug/tracing` on systems that only mount tracefs inside
debugfs), which lists each field with its type, offset and size. The record
starts with fields shared by every event, such as `common_pid`, followed by
the event's own fields. Offsets can change between kernel versions, so read
the format file on the kernel you target, and pick a Rust type with the same
size as the field (a `pid_t` is an `i32`).

## Return values

A kretprobe runs when the function returns, and `RetProbeContext::ret` reads
the register that holds the return value. The registers that held the
arguments may have been reused by then, so a kretprobe can't reliably read the
function's arguments. If you need both, attach a kprobe to the same function,
store the arguments in a `HashMap` keyed by `bpf_get_current_pid_tgid()`, and
look them up from the kretprobe.

A fexit program sees both the arguments and the return value. The return value
is the slot after the last argument, so for a function with one argument it can
be read with `ctx.arg(1)`, as the [Fentry / Fexit](../programs/fentry.md)
chapter does. `FExitContext::ret` reads it with the `bpf_get_func_ret` helper
instead, which doesn't depend on the number of arguments but requires Linux
5.17 or later.

## Packet data

`data()` and `data_end()` return the addresses of the start and end of the
packet. Before reading through a pointer computed from `data()`, check that the
whole value lies before `data_end()`; the verifier rejects programs that don't.
The `ptr_at` function in [Parsing Packets](../start/parsing-packets.md) shows
how.

Not every program type may access packet data this way. XDP and classifier
programs can read and write it. Cgroup SKB programs can only read it, and only
when loaded with `CAP_BPF`. Socket filter programs can't use `data()` and
`data_end()` at all; the verifier rejects the program.

`TcContext` and `SkBuffContext` also have `load` and `load_bytes`, which copy
bytes out of the packet with the `bpf_skb_load_bytes` helper and return an
error if the read would go past the end of the packet, so they need no bounds
check of their own. Socket filters must read packet data this way.
