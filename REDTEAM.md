# SMCRoute Red Team Analysis Plan

**Target:** smcroute 3.0.0-dev (~12.8k LOC C, `src/` + `lib/`)
**Posture:** daemon runs as root (or with `CAP_NET_ADMIN/NET_RAW/SETUID/SETGID/CHOWN` per
`smcroute.service.in`), talks raw sockets, netlink, a UNIX IPC socket, and executes
user-configured scripts. Bugs here are network-infra impacting: crash = multicast outage,
memory corruption = potential root RCE.

---

## 1. Threat model — who can reach what

| Attacker | Channel | Files | Priority |
|---|---|---|---|
| **LAN host** (unprivileged) | raw IGMP/MLD reports, MRD solicitations, query packets | `igmp.c`, `mld.c`, `mrdisc.c`, packet paths in `mroute.c`, `mcgroup.c` | **P1** — remote, unauthenticated |
| **Local user** | IPC socket `/run/smcroute.sock` | `ipc.c`, `msg.c`, `smcroutectl.c` | **P1** — cmds: kill, reload, route add/del |
| Kernel / netns peer | netlink events, mroute socket ioctls | `ifevent_nl.c`, `kern.c`, `iface.c`, `mroute.c` | P2 — crash/DoS only, but bad input handling |
| Root-configured input | `smcroute.conf`, CLI argv, env | `conf.c`, `smcrouted.c`, `cap.c` | P3 — robustness (don't crash the daemon on typos) |
| Root-configured exec | script on group match | `script.c` | P3 — argv/env hygiene of a root-run child |

## 2. Pre-identified leads (from scoping pass — verify each)

1. **`src/igmp.c:80-131` — `igmp_v3_records()`** *THE* remote parser (IGMPv3/MLDv2
   reports from any LAN host). Record walk computes
   `size = 4 + alen + nsrcs * alen + ptr[1] * 4` — audit: is `nsrcs` bounds-checked
   against remaining length *before* `sources()` dereferences `nsrcs` source
   addresses? Is `size` overflow-checked before `ptr += size`? Truncated packet
   → OOB read on daemon. Also check `igmp_recv()` header validation
   (`hlen = ip->ip_hl << 2` etc.) and `mld_recv()` equivalent.
2. **`src/ipc.c:95-123` — `ipc_read()` multi-command loop**: `ptr += msg->len;
   pos -= msg->len` with client-controlled `msg->len`. `ipc_parse()` validates
   `len >= sizeof(struct ipc_msg)` and `sz >= msg->len`, but verify the
   argv word-walk (`strlen(ptr)+1`) can't run past `msg->len` into the *next*
   command's bytes (semantic confusion → arguments from an attacker's second
   message leaking into the first's `argv`). Also: integer sign of `pos`
   (ssize_t) vs `msg->len` type; `ptr > buf + sizeof(buf)` possibilities after
   the shift loop.
3. **`src/ipc.c:200-220` — socket perms**: `umask(0117)` → 0660 + `chown(uid,gid)`
   (root). Confirm: no `smcroute`-group distribution setup that hands group
   write to unprivileged users; check the runtime dir creation
   (`smcrouted.c:196-201` `rundir_chown()`) for TOCTOU/symlink on `chown(run_dir)`.
4. **`src/pidfile.c`**: pidfile path build + `chown`/`utimensat` (`lib/tempfile.c`)
   — classic pidfile symlink clobber review; does it `O_NOFOLLOW`? Runs as root.
5. **`src/script.c:100-104`**: `fork()` + `execv(argv[0], argv)` — no shell, so no
   classic injection, but audit: fork-failure handling, child signal/env
   inheritance (env scrubbing for a root child), SIGCHLD `handler()` reaping,
   and whether network-derived strings (group addr, iface name) reach argv
   unfiltered.
6. **`atoi()` unvalidated numerics**: `conf.c:563` (ttl), `smcrouted.c:410-481`
   (CLI opts incl. `table_id`, `cache_tmo`), `proxy.c:220`, `log.c:51` —
   negative/overflowing values feeding kernel ioctls or loop counters.
7. **`src/cap.c:158-159`**: `strtok()` on `--user`-style option — empty
   tokens/`user::group` forms.
8. **`proxy.c` (1659 LOC, largest file)**: SSDP-style proxy state machine fed by
   network membership reports — fuzz target; check `mcache`/queue lifetimes and
   the json emitter in `smcroutectl.c:323-329` file reads.
9. **`ifevent_nl.c` netlink parser**: robustness on truncated attributes
   (`NLMSG_*` macros vs hand-rolled walks), `iface.c` event handling.

## 3. Phased methodology

### Phase 0 — build & baseline (½ day)
- `autoreconf -i && ./configure && make` — both gcc and clang.
- `make clean` builds with: `-O1 -g -fsanitize=address,undefined` (ASan+UBSan daemon;
  run `test/basic.sh`, `test/ipc.sh`, `test/dyn.sh`, `test/proxy.sh` under it).
- Baseline run of the full `test/` suite under the sanitizer build; triage any
  hits *before* deeper work — existing test infra is the cheapest bug finder.
- Review `git log --all --grep="overflow\|crash\|CVE\|security"` — upstream fix
  history shows where past classes of bugs live.

### Phase 1 — static audit, P1 files (2-3 days)
Ordered: `igmp.c`+`mld.c` → `ipc.c`+`msg.c` → `mrdisc.c` → `mcgroup.c` → `proxy.c`.
Per file checklist:
- every `recv()`/read path: length validated *before* deref; offsets arithmetic
  overflow-checked; pointer-walk loops (`ptr += X`) bounded by an independently
  computed `end`;
- untrusted strings reaching `inet_ntop/pton`, `snprintf` truncation semantics;
- allocations sized from packet fields → `malloc(n * alen)` overflow;
- parser state carried between packets (mcache, pending list in `pending.c`,
  timers in `timer.c`) — stale entries on malformed packets → UAF/double-free.

### Phase 2 — tooling sweep (1 day, mostly parallel)
- `cppcheck --enable=all src/ lib/` and `flawfinder` — triage noise manually.
- `clang --analyze` / `gcc -fanalyzer` full-tree.
- `grep` hygiene sweep: already found `atoi`×N; also audit `strcpy/strcat/sprintf`
  (none found — good), `alloca`, VLAs, `char buf[N]` on packet paths.
- `valgrind` run of `smcrouted -n` + scripted `smcroutectl` sessions from `test/`.

### Phase 3 — fuzzing (2-3 days)
- **`ipc_parse()`** — libFuzzer harness: feed raw byte buffers; 30-line harness;
  corpus = `smcroutectl` command captures. Local unpriv-user replayability makes
  this the highest-ROI fuzzer.
- **`igmp_v3_records()` / `mld_recv()`** — harness with a synthetic IP/IPv6
  header prefix; corpus from `tcpdump -i eth0 -w igmp.pcap` IGMP traffic or
  scapy-generated reports; check fuzz *with and without* the iface registered.
- **`conf.c`** config parser — dictionary fuzz on `smcroute.conf` snippets
  (include-glob handling in `conf.c`).
- **`ifevent_nl.c`** — replay captured netlink dumps as raw buffers.
- All fuzzers under ASan+UBSan; each crash → minimized repro → map to attack
  surface row.

### Phase 4 — dynamic / manual redteam (1-2 days)
- Run daemon in a netns pair (`test/isolated.sh`-style, or `unshare`) with
  `scapy` (or `nsmg`/hand-rolled) sending: truncated IGMPv3 reports, zero-count,
  max-count, length field = 0/0xFFFF, unaligned IGMP in IP options, MLDv2 with
  nsrcs spanning past the packet.
- IPC: connect directly to `/run/smcroute.sock` with a raw socket client,
  replay garbage: `len` = 0, 0xFF.., `count` = 0x7FFFFFFF, word strings without
  trailing NUL, two chained messages to test the multi-command walk (lead #2),
  partial send then FIN (test the `first_call`/EAGAIN logic), oversized cmd.
- Watch the daemon under `strace -f` + sanitizer; log injection via iface
  names (`%s` in `smclog`) — check `log.c` format-string hygiene.
- Script exec: hostile iface/group names with shell metachars reaching argv[0]
  path or args; verify no `sh -c` anywhere (none seen — confirm).

### Phase 5 — hardening backlog & writeup (1 day)
Deliverables:
1. **Findings report**: each issue with repro, severity (CWE), attack-surface row,
   suggested patch.
2. **Crash-fix patches** for anything found (user goal: "less likely to crash"
   — separate *security* bugs from *robustness* bugs, patch both).
3. **Hardening recommendations** beyond bugs:
   - systemd unit: add `MemoryDenyWriteExecute`, `RestrictAddressFamilies=
     AF_INET AF_INET6 AF_UNIX AF_NETLINK`, `SystemCallFilter`, `PrivateTmp`,
     `ProtectKernelTunables`, `DynamicUser` feasibility;
   - `seccomp` profile via unit once validated;
   - IPC socket: consider `SO_PEERCRED` peer check even with 0660 perms
     (defense in depth vs. group expansion mistakes);
   - fail-fast vs. skip-packet policy: malformed network input should *drop*
     the packet, never `assert`/abort — audit every `exit()`/`abort()` reachable
     from a packet path.

## 4. Out of scope
- The `nix/` build machinery, autotools/m4 macros, `man/` docs.
- Linux kernel's own mroute/IGMP implementation (only how we feed/consume it).
- Upstream release engineering.

## 5. Results (executed run)

Phases 0-3 executed 2026-02-04 (repo at 25c8d7e + fixes from this run).

### Baseline
- gcc and clang builds clean; `analysis-quick` triage: 24 high-confidence
  findings, **all false positives** on manual review (recorded in
  `doc/analysis-findings.md`).

### Fuzzing (10 min/harness, 4 fork jobs each)
- `packet` (IGMP/MLD/mrdisc/upcalls/proxy state machine): 694,242 execs —
  **clean**.  Manual audit of `igmp.c`, `mld.c`, `mrdisc.c`, `mroute.c`
  receive paths confirms all packet walks are length-bounded before use.
  **Nothing found in the paths a LAN host can reach.**
- `ipc`: 541,988 execs — clean.
- `netlink`: 1,056,988 execs — clean.
- `conf`: **98 crashes/hangs, 3 distinct signatures**, all minimized to
  one-line configs (see bugs below).

### Confirmed bugs (all fixed in this run, see `doc/analysis-findings.md`)
| ID | Repro (28-43 bytes) | Impact |
|----|--------------------|--------|
| B1 | `mroute from a1 source 10.0.0.9 group ff2e::42 to a2` | mixed-family (S,G) reaches `kern_mroute4()`/`is_match()` → assert abort; config file + IPC |
| B2 | `mgroup from a1 group 225.0.0.0/8` | unbounded join loop (2^24+) wedges single-threaded daemon, ignores SIGTERM |
| B3 | `mgroup from a1 group ff2e::/1` | `1 << 127` UB; wraps to 2^31 on x86 → same wedge |
| B4 | `printf '\0\n' \| smcroutectl -b` | NULL deref in `batch()` via `chomp()` |
| B9+ | any conf-level `WARN` over IPC | daemon rejected the command but `smcroutectl` exited 0 |
| B14 | oversized packet to the raw socket | `kern_recv()` ignores `MSG_TRUNC`; BSD returns inflated length → parser OOB (Linux verified safe empirically) |

### Fixes
`src/conf.c` (family checks, range product cap, WARN counts IPC errors),
`src/inet.c`+`src/inet.h` (`inet_prefix_count()` with guarded shifts,
`INET_RANGE_MAX`, `inet_netaddr()` error return), `src/mcgroup.c` (checked
`inet_iter_init()`), `src/smcroutectl.c` (batch NULL), `src/kern.c`
(MSG_TRUNC drop).  Regression test `test/mixed.sh` + fuzz seeds
`b1-family`/`b2-range` in `nix/analysis/fuzz/gen_seeds.py`.

Post-fix validation: all 98 original crash inputs replay clean; fresh
10-min conf fuzz 0 crashes/0 hangs; `joinlen`, `vrfy`, `batch`, `basic`,
`poison` and `mixed` tests pass.

## 6. Schedule (ballpark, solo)
P0 0.5d → P1 2-3d → P2 1d → P3 2-3d → P4 1-2d → P5 1d ⇒ **~8-11 days** full pass;
compressed 3-day triage possible by doing P0+P1-only on `igmp.c`/`ipc.c`/`mld.c`.
