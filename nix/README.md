# Nix for SMCRoute

`flake.nix` at the top of the tree wires together the modules in this
directory. Linux only (`x86_64-linux`, `aarch64-linux`): the test suite
needs network namespaces and the kernel's multicast routing.

Flakes only see git-tracked files: `git add` new files under `nix/`
before building.

## Quick start

    nix develop                 # compilers, test tools, analysers; smc-help
    nix build                   # smcrouted + smcroutectl in ./result/bin
    nix build .#container       # OCI image; docker load < result
    nix build .#vm-test         # make check in a NixOS VM
    nix build .#analysis-max    # every static analyser; cat result/summary.txt
    nix flake check             # everything that must keep passing

## Layout

| File | Purpose |
|------|---------|
| `lib.nix` | Shared context: version from `configure.ac`, configure flags, helper derivations |
| `packages.nix` | Dependency and tool sets (build, test, analysis, dev) |
| `derivation.nix` | The hermetic build; takes compiler, sanitizers, extra flags |
| `variants.nix` | clang, slim, musl-static, and each feature switched off |
| `mtools.nix` | troglobit's mtools (msend, mreceive), used by the tests |
| `devshell.nix`, `shell-commands.nix` | `nix develop` and its `smc-*` commands |
| `container.nix` | Layered OCI image and its smoke test |
| `tests/vm-test.nix` | `make check` as an unprivileged user in a NixOS VM |
| `checks/` | Lint of the Nix code itself: nixfmt, deadnix, statix |
| `analysis/` | Static analysis, borrIR, sanitizers, valgrind, fuzzing, triage |

## Packages

Build with `nix build .#<name>`.

| Name | What |
|------|------|
| `smcroute` (default) | The daemon and client, every feature on |
| `smcroute-clang` | Built with clang |
| `smcroute-slim` | No libsystemd; what the container ships |
| `smcroute-minimal` | No IPv6, mrdisc, proxy, libcap or libsystemd |
| `smcroute-static` | musl, static. Does not compile yet (kept to reproduce it) |
| `mtools` | msend, mreceive, mprobe |
| `container` / `image` | OCI image, runs `smcrouted -n -N -l info` |
| `vm-test` | The test suite's logs from a VM run; always builds |
| `compile-db` | Configured tree with `compile_commands.json` |
| `fuzz` | Harnesses, seeds and `bin/run-fuzzers` |
| `fuzz-run` | 60 s per harness in the sandbox; crashes and hangs, one stack per distinct bug |
| `fuzz-deep` | `nix run`: a long run outside the sandbox, resumable |
| `fuzz-merge` | `nix run`: minimize the corpora of a run |
| `fuzz-cov` | llvm source coverage over the seeds; `nix run` it on a run's corpora |
| `smc-*` | The dev shell's commands |

## Analysis

Reports cover `src/` and `lib/`. Each target writes `report.txt` and
`count.txt`; none fails on findings.

| Target | Tool |
|--------|------|
| `analysis-clang-tidy` | bugprone, cert, clang-analyzer, concurrency, misc, performance, portability |
| `analysis-cppcheck` | `--enable=all --inconclusive`, exhaustive value flow |
| `analysis-flawfinder` | Risky libc calls |
| `analysis-clang-analyzer` | scan-build, with the alpha, security and optin checkers |
| `analysis-gcc-warnings` | Every bug-oriented gcc `-W` flag |
| `analysis-gcc-analyzer` | gcc `-fanalyzer` |
| `analysis-clang-warnings` | clang `-Weverything` |
| `analysis-coccinelle` | Semantic patches in `analysis/coccinelle/` |
| `analysis-semgrep` | Rules in `analysis/semgrep-rules.yaml`, self-tested |
| `analysis-shellcheck` | The test scripts and init script |
| `analysis-hardening` | checksec and ELF mitigations of the built binaries |
| `analysis-borrir` | LLVM-IR borrow checker, with ownership rules for libc and SMCRoute; `review.txt` is what its false-positive filter left |
| `analysis-sanitizers` | `make check` under ASan + UBSan + LSan, in a VM |
| `analysis-valgrind` | `make check` under memcheck, in a VM |

Aggregates run several tools and rank the result (`result/triage/`):

| Target | Adds |
|--------|------|
| `analysis-quick` | clang-tidy, cppcheck |
| `analysis-standard` | flawfinder, clang-analyzer, gcc-warnings, coccinelle, shellcheck |
| `analysis-deep` | gcc-analyzer, semgrep |
| `analysis-max` | clang-warnings, borrir, hardening |

`triage/high-confidence.txt` keeps findings that two independent tools
agree on, that belong to a bug class, or that are rare; `full-report.txt`
has everything, scored.

Fuzzing is described in `analysis/fuzz/README.md`:

    nix build .#fuzz
    FUZZ_TIME=600 FUZZ_FORK=8 ./result/bin/run-fuzzers
    nix run .#fuzz-deep -- ~/fuzz-work

## Checks

`nix flake check` builds:

- `nix-fmt`, `deadnix`, `statix`: the Nix code
- `smcroute`, `clang`, `slim`, `minimal`, `no-ipv6`, `no-mrdisc`,
  `no-proxy`, `no-libcap`: every configuration compiles
- `container-smoke`: the image's binaries start and parse its config
- `vm-test`: the test suite passes
- `fuzz-replay`: every seed runs clean through every harness, among
  them the inputs of the bugs fuzzing found before
- `fuzz-selftest`: every daemon object is instrumented, and libFuzzer
  with ASan finds a bug planted in `fuzz_conf`
- `triage-tests`, `borrir-selftest`: the analysis tooling's own tests

The VM targets want KVM; without it they run, slowly.

`nix fmt` formats the Nix files.
