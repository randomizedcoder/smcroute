# Analysis findings

First full run of the Nix analysis suite (`nix/README.md`) over SMCRoute
3.0.0-dev at 25c8d7e, x86_64-linux.  **Update: B1 to B5, B9 and B14 are
now fixed (see "Fixes applied"), with regression tests in `test/mixed.sh`
and replay seeds in `nix/analysis/fuzz/gen_seeds.py`.** No source was
changed at the time of the original listing; this is a list
to decide from.

Reproduce everything with:

    nix build .#analysis-max          # static tools + triage
    nix build .#analysis-sanitizers   # make check under ASan/UBSan
    nix build .#analysis-valgrind     # make check under memcheck
    nix build .#fuzz-run              # 60 s per fuzz harness

## Summary

- Four bugs reproduced on the built binaries: a daemon abort, a daemon
  hang, a silent miscount, and a client segfault (B1 to B4). All need
  root-level input (config file or the IPC socket, mode 0660).
- Nothing found in the paths a LAN host can reach. The IGMP, MLD and
  mrdisc parsers validate lengths before use; the packet and netlink
  fuzzers ran clean, as did the test suite under ASan, UBSan and valgrind.
- 986 static findings in total, 96 ranked high-confidence. Most are one
  of five habits (section "Bulk classes"), not individual defects.
- borrIR: 26 findings, no memory-safety bug. 11 are a real
  const-correctness gap; the rest are C idioms it cannot model.

| Tool | Findings | Real | Notes |
|------|---------:|-----:|-------|
| fuzz (60 s) | 2 crashes, 7 hangs | 3 distinct | B1, B2, B3 |
| gcc -fanalyzer | 2 | 2 | B4, B5 |
| clang-analyzer | 34 | 1 | B3 again; 18 are packet-buffer casts |
| cppcheck | 118 | 5 | B6, B10; about 100 are style |
| clang-tidy | 267 | see classes | 105 thread-safety notes on a single-threaded daemon |
| gcc warnings | 221 | see classes | 64 discarded qualifiers, 108 conversions |
| clang -Weverything | 186 | see classes | mostly the same conversions |
| flawfinder | 221 | 0 | 165 are "char array" and "strlen" |
| semgrep | 14 | 0 new | 16 files only partly parsed |
| coccinelle | 12 | 0 | rules need tuning, see "Tooling" |
| shellcheck | 37 | style | 26 unquoted variables in test scripts |
| borrIR | 26 | 11 | const-correctness (C1) |
| hardening | 6 | 1 | H1 |
| sanitizers | 0 | 0 | 42/43 tests pass instrumented |
| valgrind | 5 | 1 to review | B8 |
| build variants | 1 | 1 | B7, musl |

## Confirmed bugs

Severity assumes the documented trust model: only root (or the socket's
group) can feed the config parser and IPC.

| ID | Where | Found by | What | Severity |
|----|-------|----------|------|----------|
| B1 | `src/conf.c:281-297`, `src/inet.c:106` | fuzz_conf | An `mroute` whose source and group differ in address family aborts the daemon | Medium |
| B2 | `src/mcgroup.c:360-376` | fuzz_conf, fuzz_ipc | An `mgroup` with a short prefix joins every group in the range, one at a time; the daemon stops responding, also to SIGTERM | Medium |
| B3 | `src/inet.c:300` | UBSan, clang-analyzer | `1 << (max_len - len)` shifts an `int` by up to 128 bits for IPv6 prefixes of /96 or shorter | Low |
| B4 | `src/smcroutectl.c:488` | gcc -fanalyzer | `smcroutectl -b` dereferences NULL on an input line that starts with a NUL byte | Low |
| B14 | `src/kern.c:246` | manual, recvmsg(2) | `kern_recv()` never checks `MSG_TRUNC`: on BSD the full datagram length is returned for a truncated receive, so `result` can exceed the 2048-byte buffer and the packet parsers bound their reads by it.  Linux returns the copied length (verified empirically), so there it only means a truncated packet is parsed as complete | Low (Medium on BSD) |

### B1: mixed-family mroute aborts the daemon

    phyint a1 enable
    phyint a2 enable
    mroute from a1 source 10.0.0.9 group ff2e::42 to a2

    smcrouted: inet.c:106: inet_netaddr: Assertion `len > 0 && len <= max_len' failed.

`conf_mroute()` takes the maximum prefix length from the group's family
and applies it to the source, so the IPv4 source gets length 128.
`is_match()` then calls `inet_netaddr()` on it. The same line through
`smcroutectl add` reaches the same code. All routes are lost with the
daemon.

Fix: reject a source whose family differs from the group's, and validate
`src_len` against the source's own family. Return an error from
`inet_netaddr()` instead of asserting.

### B2: wide mgroup prefix hangs the daemon

    phyint a1 enable
    mgroup from a1 group 225.0.0.0/8

`mcgroup_action()` iterates 2^24 groups, with a `setsockopt()` each and a
new socket every 20 groups. The loop runs in the main thread, so the
signal flag is never checked; `timeout 8 smcrouted ...` was still running
three minutes later. `smcroutectl join a1 225.0.0.0/8` does the same to a
running daemon.

Fix: refuse ranges above a limit (the kernel's `igmp_max_memberships`
suggests one), and say so in the log.

### B3: shift wider than the type

    phyint a1 enable
    mgroup from a1 group ff2e::/64

    inet.c:300:17: runtime error: shift exponent 64 is too large for 32-bit type 'int'

Undefined behaviour. On x86-64 the shift count wraps, so this line joins
one group and reports success. Fix together with B2: compute the range
size in 64 bits and reject what exceeds the limit.

### B4: client crash in batch mode

    printf '\0\n' | smcroutectl -b      # Segmentation fault

`chomp()` returns NULL for an empty string and `batch()` uses the result
unchecked. Fix: `if (!ptr || ptr[0] == '#') continue;`.

## Fixes applied

Applied as one small series after the listing above; each is guarded by
`test/mixed.sh` (config verify, live IPC, batch mode) and by replay seeds
in `nix/analysis/fuzz/gen_seeds.py` (`b1-family`, `b2-range`), which
`checks.fuzz-replay` runs on every build.

| Fix | Where | What |
|-----|-------|------|
| B1 | `src/conf.c` | `conf_mgroup()` and `conf_mroute()` reject a source whose address family differs from the group's, with a warning |
| B2 | `src/inet.c`, `src/inet.h`, `src/conf.c`, `src/mcgroup.c` | `inet_iter_init()` refuses ranges wider than `INET_RANGE_MAX` (4096 addresses) with `ERANGE`; `conf_mgroup()` refuses a source/group range product wider than that, also in verify mode; `mcgroup_action()` no longer ignores `inet_iter_init()`'s return |
| B3 | `src/inet.c` | `inet_prefix_count()` computes the range size with a guarded 64-bit shift; the old `1 << (max_len - len)` was undefined for IPv6 prefixes shorter than /97 |
| B4 | `src/smcroutectl.c` | `batch()` skips a line for which `chomp()` returns NULL |
| B5 | `src/inet.c` | `inet_netaddr()` returns `EINVAL` with the address unfiltered instead of asserting on an out-of-range prefix length |
| B9 | `src/conf.c` | the `WARN()` macro now also counts an error when called over IPC (`conf == NULL`), so `smcroutectl` reports the daemon's rejection instead of exit 0; file parsing stays lenient (a warning does not stop the daemon) and verify mode is unchanged |
| B14 | `src/kern.c` | `kern_recv()` drops the packet with `EMSGSIZE` when `recvmsg()` sets `MSG_TRUNC` |

The 10-minute follow-up fuzz run over the fixed tree (233,703 conf
execs) found no crashes and no hangs, and a fix attempt that reintroduced
a too-wide shift was itself caught by the fuzzer before it was committed.

## Likely and latent issues

| ID | Where | Found by | What | Suggested action |
|----|-------|----------|------|------------------|
| B5 | `src/inet.c:116` | gcc -fanalyzer | Stack write out of bounds for IPv6 with `len == 0`: `pos` wraps after four iterations. Only the `assert` two lines up prevents it, so it is live under `-DNDEBUG` | Fix with B1 |
| B6 | `src/mroute.c:1189,1196,1246,1250` | cppcheck, gcc `-Wformat=` | `%u` given a `short` | Use `%d` |
| B7 | `src/ifevent_nl.c`, `src/kern.c` | `.#smcroute-static` | Does not build against musl: `<linux/in6.h>` clashes with `<netinet/in.h>`, and musl lacks `setsourcefilter()` | Decide whether musl is supported |
| B8 | `src/kern.c:234` | valgrind | `setsourcefilter()` passes uninitialised bytes to the kernel | Probably padding in `inet_addr_t`; zero it and re-run |
| B9 | `smcrouted -F` | manual | The config check accepts the B1, B2 and B3 files without a word | Run the same validation in verify mode |
| B10 | `src/iface.c:388` | cppcheck | `iface_iterator(0)` after the end dereferences NULL | Return NULL when `iface` is NULL |
| B11 | `src/log.c:60-80` | reading | The comment says `LOG_ERR` exits; it does not. In verify mode `syslog()` sends the previous message | Fix comment; skip `syslog()` when verifying |
| B12 | `src/ipc.c:142`, `src/timer.c:182` | clang-tidy `android-cloexec-*` | `accept()` and `pipe()` without close-on-exec: an `exec` script started meanwhile inherits the client connection and the timer pipe, as root. Three short-lived `fopen()`/`open()` calls are flagged too | `accept4()`, `pipe2()`, mode `"e"` |
| B13 | `src/smcrouted.c:410-481`, `src/msg.c:53`, `src/proxy.c:220`, `src/log.c:51` | semgrep, flawfinder | Eight `atoi()` calls on options and config values: `-c abc` is silently 0 | `strtol()` with range checks |

## Bulk classes

Each is one decision, not one fix per line.

| ID | Class | Count | Verdict |
|----|-------|------:|---------|
| C1 | String literals passed through `char *` parameters (`-Wdiscarded-qualifiers` 64, cppcheck const 73, borrIR E0004 11) | ~150 | Real but harmless today. Adding `const` is mechanical and silences three tools |
| C2 | Implicit integer conversions (`-Wconversion`, `-Wsign-conversion`, clang equivalents, `bugprone-narrowing-conversions`) | ~240 | Not read line by line. Worth one pass over the packet-length arithmetic in `igmp.c`, `mld.c`, `kern.c`; not worth fixing wholesale |
| C3 | Unchecked return values (`cert-err33-c`): 59 `snprintf()`, the rest `fprintf`/`fputs`/`fclose` | 77 | Look at the 8 that gcc also flags with `-Wformat-truncation=`; ignore the rest |
| C4 | Casts of packet buffers to header structs (`alpha.core.CastToStruct` 18, `-Wcast-align` 26) | 44 | By design. Matters only on strict-alignment targets; `memcpy` the header out if those are supported |
| C5 | Non-reentrant libc (`concurrency-mt-unsafe` 105, cppcheck `*Called`) | ~110 | False positive: one thread |

## False positives worth recording

| Where | Tool | Why not |
|-------|------|---------|
| `src/kern.c:560,818` | cppcheck nullPointer | `setsockopt(..., NULL, 0)` is valid for `MRT_DONE` |
| `src/proxy.c:682` | clang-analyzer ArrayBound | `num` cannot exceed `max`, counted over the same lists just above |
| `src/smcroutectl.c:456` | clang-analyzer ArrayBound | The walk back stops at the table's first entry, which has help text |
| `src/smcroutectl.c:143` | flawfinder scanf | `%d` only, no `%s` |
| `src/igmp.c:191`, `src/mrdisc.c:247` | semgrep ip-header-len | Both check `hlen` against the received length before use |
| 7 loops in `proxy.c`, `mroute.c`, `mcgroup.c`, `timer.c` | coccinelle use_after_free | All use the `_SAFE` iterators |
| `src/pending.c:217,245`, `src/mcgroup.c:434` | borrIR E0007 | The allocation is linked into a global list |

## borrIR

337 functions in 26 files checked, none failed to load.

| Code | Count | Meaning | Verdict |
|------|------:|---------|---------|
| E0004 | 11 | Write through an immutable borrow | Real const gap (C1): literals passed as `char *` to `compose()`, `run()`, `qconf_show()`, `append()`. No write happens |
| E0003 | 6 | Mutable aliasing | False positive: `memmove()` inside one buffer (`ipc.c:112`), two views of one packet in `send_raw()` (`kern.c:378-407`) |
| E0006 | 6 | Mutation while borrowed | False positive: checksum over a packet being filled in (`kern.c:334`), `chomp()` walking its own string |
| E0007 | 3 | Leak at return | False positive: ownership moves to a TAILQ, which the checker cannot see |
| E0002, E0005 | 0 | Use after free, dangling stack pointer | None |

The self-test (`checks.borrir-selftest`, 14 cases) shows it does catch
use-after-free, double free, leaks and stack escapes with the ownership
rules in `nix/analysis/borrir/ownership.json`. Its value here is as a
regression gate on E0002 and E0005 rather than as a source of findings.

## Dynamic

- Sanitizers: 42 of 43 tests pass, no report. `mem.sh` is the suite's own
  valgrind run and cannot nest.
- Valgrind: 41 of 43 pass. Besides B8, it reports the timer pipe and the
  syslog socket still open at exit, which is cosmetic. `json.sh` fails on
  timing: querier election has not finished when it asks.
- Fuzzing, 60 s each: `fuzz_packet` 65k runs and `fuzz_netlink` 82k runs
  clean; `fuzz_conf` and `fuzz_ipc` find B1 to B3 within seconds, and the
  B2 hangs then eat most of their time budget.

## Hardening

Both binaries: PIE, full RELRO, stack protector, NX, FORTIFY. Missing:

| ID | What | Action |
|----|------|--------|
| H1 | No CET (IBT, shadow stack) and no stack-clash protection | Add `-fcf-protection=full -fstack-clash-protection` where the distribution does not already |

## Tooling follow-ups

- Coccinelle's use-after-free rule should skip `*_FOREACH_SAFE`.
- Semgrep parses 16 files only partly (macro-heavy code); its coverage
  line says so in every report.
- Teach borrIR's ownership rules that `TAILQ_INSERT_*` takes ownership.
- After B2 is fixed, add the B1 to B3 inputs as fuzz seeds so
  `checks.fuzz-replay` guards them, and fuzz for longer than 60 s.
- aarch64-linux evaluates but has not been built.

## Next steps to choose from

1. Fix B1 to B5 in one small series with tests (`test/` has the harness
   for config and IPC cases). Offer upstream.
2. Then B6, B9 to B13: each a few lines.
3. Decide on C1 (`const` sweep) as a separate, mechanical change.
4. Decide whether musl (B7) and strict-alignment targets (C4) are goals.
5. Wire `nix flake check` into CI; later add `analysis-max` with a
   baseline so new findings fail the build.
