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
for each message type, and the `regress-*` seeds are the inputs of bugs
found before (B1 to B3 in `doc/analysis-findings.md`), so that
`fuzz-replay` catches their return.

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
- Sockets past fd 1024 fail with `EMFILE`, as under the usual `ulimit -n`.
  Without that limit a join range of 65536 groups opens about 3300
  sockets, and `alloc_mc_sock()` walks that list once per group, which
  takes long enough to be reported as a hang.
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

`run-fuzzers.sh` is the one runner; its header lists the `FUZZ_*`
settings. After the run it reproduces each crash and hang input and keeps
one per signature: the sanitizer `SUMMARY` line plus the first frame in
`src/` or `lib/`. `distinct.txt` lists them, marked `known` when
`known-findings.txt` has a line the signature contains and `NEW`
otherwise.

### Long runs

    nix run .#fuzz-deep -- ~/fuzz-work       # 4 h, 3 forks per harness
    cat ~/fuzz-work/progress.txt              # refreshed every 10 min
    nix run .#fuzz-merge -- ~/fuzz-work       # shrink the corpora
    nix run .#fuzz-cov -- ~/fuzz-work ~/fuzz-cov

`fuzz-deep` runs every harness at once, at nice 10. `FUZZ_TIME`,
`FUZZ_FORK`, `FUZZ_NICE`, `FUZZ_PROGRESS` and `FUZZ_HARNESSES` change it.
A second run on the same directory starts from the corpus the first left.

`fuzz-cov` replays the seeds, and each corpus in the directory, through a
build with llvm source coverage instead of the sanitizers. It writes
`report.txt` (per file), `uncovered-functions.txt`, `smcroute.lcov` and
`html/`. `nix build .#fuzz-cov` does the same for the seeds alone.

### Checks

`nix flake check` runs `fuzz-replay`, the seeds through the `replay_*`
binaries, and `fuzz-selftest`. The selftest fails if a daemon object was
compiled without libFuzzer's coverage, or if `selftest_conf` (`fuzz_conf`
with `-DFUZZ_SELFTEST`) does not find its planted heap overread from the
seeds within 300 s.

One harness by hand, on a crash input:

    ./result/bin/fuzz_packet -runs=1 crash-<hash>
    ./result/bin/replay_packet crash-<hash>     # same code, no libFuzzer

`nix flake check` replays the seed corpora (`fuzz-replay`).
