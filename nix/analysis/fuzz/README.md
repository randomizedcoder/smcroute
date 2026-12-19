# Fuzz harnesses

libFuzzer harnesses for everything `smcrouted` parses. They are built out
of tree, from this directory, against the daemon's own objects.

| Harness        | Input                                  | Entry point (daemon code)                  | Covers |
|----------------|----------------------------------------|--------------------------------------------|--------|
| `fuzz_conf`    | a `smcroute.conf`                      | `conf_read()`, as on SIGHUP                | `conf.c`, `lib/fparseln.c`, `inet.c` ranges, VIFs, joins, routes, filters, proxy settings, pending list |
| `fuzz_ipc`     | bytes a client writes to the IPC socket | `ipc_read()`                              | `ipc.c` framing and reassembly, `msg.c`, add/remove/join/leave/flush, every `show` in plain and JSON |
| `fuzz_packet`  | a sequence of received packets         | `handle_nocache4()`, `handle_nocache6()`, and `igmp_recv()` / `mld_recv()` / `mrdisc_recv*()` directly | `igmp.c`, `mld.c`, `mrdisc.c`, kernel upcalls in `mroute.c`, the proxy state machine in `proxy.c` |
| `fuzz_netlink` | one rtnetlink datagram                 | `nl_cb()`                                  | `ifevent_nl.c` message and attribute walk |

`fuzz_packet.c` documents its framing; `gen_seeds.py` writes a valid seed
for each message type.

## How the daemon runs without root

The harnesses are not parser stubs: `fuzz_daemon.c` starts the daemon with
the calls of `start_server()` and resets it between inputs with the calls
of `reload()`, so a harness exercises the same state a running daemon has.

What that needs from the system is answered by `fuzz_shim.c` instead,
through `ld --wrap`: sockets are local datagram sockets, `setsockopt()`
always succeeds (so VIFs, routes and joins "work"), `getifaddrs()` reports
three interfaces `fz0`..`fz2`, packets sent are dropped, and timers never
fire. See the header of that file for the full list.

Consequences worth knowing when reading a crash:

- Kernel failure paths (a join the kernel refuses, a full VIF table) are
  not reached.
- Nothing ages: timer callbacks (`sweep`, `cache_flush`, queries) never run.
- `include` matches no file.
- Static functions are reached by compiling the daemon source into the
  harness (`#include "ipc.c"`); that object is then left out of the link.
- A packet delivered through the socket handlers lives in their 2048-byte
  stack buffer, so a read past the packet but inside the buffer is not
  reported. Flag `0x20` delivers the same payload in an exact-size heap
  buffer to catch those.

## Running

    nix build .#fuzz
    FUZZ_TIME=600 FUZZ_FORK=8 ./result/bin/run-fuzzers

    nix build .#fuzz-run          # 60 s per harness, in the sandbox
    cat result/summary.txt

One harness by hand, on a crash input:

    ./result/bin/fuzz_packet -runs=1 crash-<hash>
    ./result/bin/replay_packet crash-<hash>     # same code, no libFuzzer

`nix flake check` replays the seed corpora (`fuzz-replay`).
