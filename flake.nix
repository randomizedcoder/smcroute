#
# flake.nix for SMCRoute
#
# A reproducible development environment, a hermetic build, a container
# image, the test suite in a VM, and a suite of static, dynamic and fuzz
# analysis targets. This slim flake wires together single-purpose modules
# under nix/ (see nix/README.md).
#
# Enter the development shell:
#   nix develop                       # then: smc-help
#
# Build the daemon:
#   nix build .#smcroute && ./result/bin/smcrouted -v
#
# Run the analysis (nix/README.md lists every target):
#   nix build .#analysis-max && cat result/summary.txt
#   nix build .#fuzz && FUZZ_TIME=300 ./result/bin/run-fuzzers
#   nix run .#fuzz-deep -- ~/fuzz-work    # 4 h, every harness, resumable
#   nix run .#fuzz-cov -- ~/fuzz-work     # coverage of that run's corpus
#
# NOTE: flakes only see git-tracked files. After adding or editing files
# under nix/, `git add` them before `nix build` / `nix develop`.
#
{
  description = "SMCRoute — build, dev shell, container, static analysis and fuzzing";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    # semgrep from nixos-unstable currently fails to build (patchelf on
    # semgrep-core); take it from the stable channel until that is fixed.
    nixpkgs-semgrep.url = "github:NixOS/nixpkgs/nixos-26.05";
    # LLVM-IR borrow checker (nix/analysis/borrir.nix), pinned by rev.
    borrir = {
      url = "github:fzakaria/borrir/1790d74c7335ebb0fed9173d60cffad94fcecd02";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  # Linux-only: the tests need network namespaces, and the sanitizer,
  # valgrind and VM tooling don't apply to Darwin or the BSDs.
  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
      nixpkgs-semgrep,
      borrir,
    }:
    flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" ] (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [
            (_final: _prev: { inherit (nixpkgs-semgrep.legacyPackages.${system}) semgrep; })
          ];
        };
        inherit (nixpkgs) lib;
        # The SMCRoute tree without the Nix files, so editing nix/ doesn't
        # invalidate every build. Modules reference their own helper files
        # (harnesses, rules, triage) as Nix paths instead.
        src = lib.cleanSourceWith {
          src = self;
          filter =
            path: fileType:
            let
              rel = lib.removePrefix (toString self + "/") (toString path);
            in
            lib.cleanSourceFilter path fileType
            && !(rel == "nix" || lib.hasPrefix "nix/" rel || rel == "flake.nix" || rel == "flake.lock");
        };

        ctx = import ./nix/lib.nix { inherit pkgs lib src; };

        smcroute = import ./nix/derivation.nix { inherit ctx src; };
        variants = import ./nix/variants.nix { inherit ctx src; };
        mtools = import ./nix/mtools.nix { inherit pkgs; };

        shellCommands = import ./nix/shell-commands.nix { inherit ctx; };
        devshell = import ./nix/devshell.nix { inherit ctx shellCommands mtools; };

        container = import ./nix/container.nix {
          inherit pkgs;
          smcroute = variants.slim;
        };

        vmTests = import ./nix/tests/vm-test.nix { inherit ctx mtools; };

        analysis = import ./nix/analysis {
          inherit
            ctx
            src
            smcroute
            vmTests
            ;
          borrir = borrir.packages.${system}.default;
        };

        checks = import ./nix/checks {
          inherit pkgs;
          src = self;
        };
      in
      {
        packages = {
          inherit smcroute mtools;
          default = smcroute;

          # Other compilers, libc and feature sets (nix/variants.nix).
          smcroute-clang = variants.clang;
          smcroute-slim = variants.slim;
          smcroute-static = variants.static; # musl; does not compile yet
          smcroute-minimal = variants.minimal;

          # OCI image: docker load < result
          inherit (container) image;
          container = container.image;

          # `make check` as an unprivileged user inside a NixOS VM.
          vm-test = vmTests.run;

          # Compilation database (consumed by clang-tidy / cppcheck / borrir).
          compile-db = analysis.compileDb;

          # Aggregate analysis levels.
          analysis-quick = analysis.quick;
          analysis-standard = analysis.standard;
          analysis-deep = analysis.deep;
          analysis-max = analysis.max;

          # Per-tool static analysis.
          analysis-clang-tidy = analysis.clang-tidy;
          analysis-cppcheck = analysis.cppcheck;
          analysis-flawfinder = analysis.flawfinder;
          analysis-semgrep = analysis.semgrep;
          analysis-coccinelle = analysis.coccinelle;
          analysis-clang-analyzer = analysis.clang-analyzer;
          analysis-clang-warnings = analysis.clang-warnings;
          analysis-gcc-warnings = analysis.gcc-warnings;
          analysis-gcc-analyzer = analysis.gcc-analyzer;
          analysis-shellcheck = analysis.shellcheck;
          analysis-hardening = analysis.hardening;

          # LLVM-IR borrow checker.
          analysis-borrir = analysis.borrir;

          # Dynamic analysis: the test suite under instrumentation, in a VM.
          analysis-sanitizers = analysis.sanitizers;
          analysis-valgrind = analysis.valgrind;

          # Fuzzing.
          fuzz = analysis.fuzzers; # harnesses + corpora + run-fuzzers
          inherit (analysis) fuzz-run; # bounded sandboxed run, collect crashes
          inherit (analysis) fuzz-deep fuzz-merge; # long runs outside the sandbox
          inherit (analysis) fuzz-cov; # llvm source coverage, of seeds or a run
        }
        // shellCommands.packages;

        checks = checks // {
          inherit smcroute;
          inherit (variants)
            clang
            slim
            minimal
            no-ipv6
            no-mrdisc
            no-proxy
            no-libcap
            ;
          container-smoke = container.smoke;
          vm-test = vmTests.check;
          inherit (analysis)
            fuzz-replay
            fuzz-selftest
            triage-tests
            borrir-selftest
            ;
        };

        devShells.default = devshell;

        formatter = pkgs.nixfmt-tree;
      }
    );
}
