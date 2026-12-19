# Analysis findings

The first analysis run covered SMCRoute 3.0.0-dev at `25c8d7e` on
x86_64-linux. The findings and tool counts below refer to that revision.
The fixes section describes subsequent changes.

## Summary

- Mixed address families, very wide membership ranges and an invalid shift
  affected administrative configuration and commands over the local mode-0660
  socket. Socket writers already have permission to stop the daemon.
- A separate batch parsing error affected the client reading its own stdin.
- The packet harness reported no failures during the sampled runs. It wraps
  `kern_recv()`, so it cannot establish real socket truncation behavior.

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

## Findings addressed in PR 3

| ID | Original behavior | Change |
|----|-------------------|--------|
| B1 | A mixed-family route could abort the daemon. | Validate source and group families before applying a route or group membership or queuing it for a missing interface. |
| B2 | A short membership prefix could keep the event loop busy while it expanded a large range. | Limit each directive to 4096 source/group combinations per matched interface. Route and filter prefixes do not expand into memberships. |
| B3 | Wide prefixes could shift an integer by its bit width or more, making the range count undefined. | Check the number of host bits before shifting. |
| B4 | A batch input line starting with NUL could stop the local client. | Skip the line and continue with the next command. |
| B5 | A static finding identified a dependency on an assertion in the prefix masking helper. Reachability with assertions disabled was unconfirmed. | Return a checked error for invalid lengths. Route and filter comparisons skip an invalid mask. |
| B9 | Verify mode missed bad address combinations. Some IPC validation failures returned success to the client. | Share address validation across both paths and propagate rejections. Normal configuration loading warns and skips the invalid directive. |
| B14 | The receive path could pass an incomplete datagram to its parser. | Drop inputs flagged with `MSG_TRUNC`. The reported BSD out-of-bounds read was unverified. |

The receive call supplies zero input flags. FreeBSD documents a request
for the full datagram length separately from the output flag that signals
discarded bytes. [FreeBSD recvmsg(2)](https://man.freebsd.org/cgi/man.cgi?query=recvmsg&sektion=2)

`test/mixed.sh` checks verifier results, IPC diagnostics and continued batch
processing. The config seeds `b1-family` and `b2-range` exercise the config
parser during `checks.fuzz-replay`. The harness checks for crashes and hangs.
The shell test checks command outcomes.

## Likely and latent issues

| ID | Where | Found by | What | Suggested action |
|----|-------|----------|------|------------------|
| B6 | `src/mroute.c:1189,1196,1246,1250` | cppcheck, gcc `-Wformat=` | `%u` given a `short` | Use `%d` |
| B7 | `src/ifevent_nl.c`, `src/kern.c` | `.#smcroute-static` | Does not build against musl: `<linux/in6.h>` clashes with `<netinet/in.h>`, and musl lacks `setsourcefilter()` | Decide whether musl is supported |
| B8 | `src/kern.c:234` | valgrind | `setsourcefilter()` passes uninitialised bytes to the kernel | Probably padding in `inet_addr_t`; zero it and re-run |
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
- aarch64-linux evaluates but has not been built.

## Next steps to choose from

1. Review the remaining B6 to B8 and B10 to B13 findings individually.
2. Decide on C1 (`const` sweep) as a separate, mechanical change.
3. Decide whether musl (B7) and strict-alignment targets (C4) are goals.
4. Wire `nix flake check` into CI; later add `analysis-max` with a
   baseline so new findings fail the build.
