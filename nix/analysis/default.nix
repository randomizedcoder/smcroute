# nix/analysis/default.nix
#
# Analysis entry point for SMCRoute, following the FRR / xdp2 framework.
#
# Static tools (scoped to src/ and lib/, roots.nix):
#   clang-tidy, cppcheck           via the compilation database
#   flawfinder, semgrep,           raw-source scanners
#   coccinelle
#   gcc-warnings, gcc-analyzer,    full builds with extra diagnostics
#   clang-warnings
#   clang-analyzer                 scan-build path-sensitive analysis
#   borrir                         LLVM-IR borrow checker
#   shellcheck                     the shell test suite and scripts
#   hardening                      mitigations of the installed binaries
#
# Aggregate levels (each also runs the triage prioritiser):
#   quick     = clang-tidy + cppcheck
#   standard  = quick + flawfinder + clang-analyzer + gcc-warnings
#               + coccinelle + shellcheck
#   deep      = standard + gcc-analyzer + semgrep
#   max       = deep + clang-warnings + borrir + hardening
#
# Dynamic (dynamic.nix): sanitizers (ASan+UBSan) and valgrind, the test
# suite under instrumentation in a VM. Fuzzing: fuzz.nix. Neither is in an
# aggregate: the VM runs take minutes and want KVM.
#
# Usage:
#   nix build .#analysis-quick | -standard | -deep | -max
#   nix build .#analysis-cppcheck   (etc. per-tool)

{
  ctx,
  src,
  smcroute,
  vmTests,
  borrir,
}:

let
  inherit (ctx) pkgs lib;
  python = pkgs.python3;
  roots = import ./roots.nix;

  # ── Compilation database ────────────────────────────────────────
  compileDb = import ./compile-db.nix { inherit ctx src; };

  # ── Helpers ─────────────────────────────────────────────────────
  # Tools that consume the compilation DB: script args = (compileDb, out).
  mkCompileDbReport =
    name: script:
    pkgs.runCommand "smcroute-analysis-${name}" { nativeBuildInputs = [ script ]; } ''
      mkdir -p $out
      ${lib.getExe script} ${compileDb} $out
    '';

  # Tools that scan raw source: script args = (src, out).
  mkSourceReport =
    name: script:
    pkgs.runCommand "smcroute-analysis-${name}" { nativeBuildInputs = [ script ]; } ''
      mkdir -p $out
      ${lib.getExe script} ${src} $out
    '';

  # ── Individual tool targets ─────────────────────────────────────
  clang-tidy = import ./clang-tidy.nix { inherit pkgs mkCompileDbReport roots; };
  cppcheck = import ./cppcheck.nix { inherit pkgs mkCompileDbReport roots; };
  flawfinder = import ./flawfinder.nix { inherit pkgs mkSourceReport roots; };
  semgrep = import ./semgrep.nix { inherit pkgs mkSourceReport roots; };
  coccinelle = import ./coccinelle.nix { inherit pkgs mkSourceReport roots; };
  shellcheck = import ./shellcheck.nix { inherit pkgs mkSourceReport; };
  hardening = import ./hardening.nix { inherit pkgs smcroute; };
  gccTargets = import ./gcc.nix { inherit ctx src; };
  clang-analyzer = import ./clang-analyzer.nix { inherit ctx src; };

  borrirTargets = import ./borrir.nix {
    inherit
      ctx
      compileDb
      roots
      borrir
      ;
  };

  # ── Dynamic analysis (not part of the static triage aggregates) ─
  dynamicTargets = import ./dynamic.nix { inherit ctx vmTests; };

  # ── Fuzzing ─────────────────────────────────────────────────────
  fuzzTargets = import ./fuzz.nix { inherit ctx src; };

  # ── Triage ──────────────────────────────────────────────────────
  triagePath = ./triage;

  triage-tests =
    pkgs.runCommand "smcroute-analysis-triage-tests" { nativeBuildInputs = [ python ]; }
      ''
        export PYTHONDONTWRITEBYTECODE=1
        python3 ${triagePath}/test_triage.py -v 2>&1 | tee $out
      '';

  # Build an aggregate: symlink each tool's output under $out/<name>, run
  # the triage prioritiser, and print a summary table.
  mkAggregate =
    level: tools: summaryExtra:
    pkgs.runCommand "smcroute-analysis-${level}" { nativeBuildInputs = [ python ]; } ''
      mkdir -p $out
      ${lib.concatMapStringsSep "\n" (t: "ln -s ${t.drv} $out/${t.name}") tools}

      export PYTHONDONTWRITEBYTECODE=1
      python3 ${triagePath} $out --output-dir $out/triage

      {
        echo "=== Analysis Summary (${level}) ==="
        echo ""
        ${lib.concatMapStringsSep "\n" (t: ''
          echo "${lib.fixedWidthString 16 " " (t.name + ":")} $(cat ${t.drv}/count.txt) findings"
          if [ -f ${t.drv}/coverage.txt ]; then cat ${t.drv}/coverage.txt; fi
        '') tools}
        echo "${
          lib.fixedWidthString 16 " " "triage:"
        } $(cat $out/triage/count.txt 2>/dev/null || echo 0) high-confidence findings"
        echo ""
        ${summaryExtra}
      } > $out/summary.txt
      cat $out/summary.txt
    '';

  tool = name: drv: { inherit name drv; };

  quickTools = [
    (tool "clang-tidy" clang-tidy)
    (tool "cppcheck" cppcheck)
  ];

  standardTools = quickTools ++ [
    (tool "flawfinder" flawfinder)
    (tool "clang-analyzer" clang-analyzer)
    (tool "gcc-warnings" gccTargets.gcc-warnings)
    (tool "coccinelle" coccinelle)
    (tool "shellcheck" shellcheck)
  ];

  deepTools = standardTools ++ [
    (tool "gcc-analyzer" gccTargets.gcc-analyzer)
    (tool "semgrep" semgrep)
  ];

  maxTools = deepTools ++ [
    (tool "clang-warnings" gccTargets.clang-warnings)
    (tool "borrir" borrirTargets.report)
    (tool "hardening" hardening)
  ];

  quick =
    mkAggregate "quick" quickTools
      ''echo "Run 'nix build .#analysis-standard' for a broader sweep."'';
  standard =
    mkAggregate "standard" standardTools
      ''echo "Run 'nix build .#analysis-deep' for gcc -fanalyzer + semgrep."'';
  deep =
    mkAggregate "deep" deepTools
      ''echo "Run 'nix build .#analysis-max' for clang -Weverything, borrIR and hardening."'';
  max = mkAggregate "max" maxTools ''
    echo "All static analysis tools completed. Dynamic: .#analysis-sanitizers,"
    echo ".#analysis-valgrind, .#fuzz-run."
  '';
in
{
  inherit
    compileDb
    clang-tidy
    cppcheck
    flawfinder
    semgrep
    coccinelle
    shellcheck
    hardening
    clang-analyzer
    quick
    standard
    deep
    max
    triage-tests
    ;
  inherit (gccTargets) gcc-warnings gcc-analyzer clang-warnings;
  inherit (dynamicTargets) sanitizers valgrind;
  borrir = borrirTargets.report;
  borrir-selftest = borrirTargets.selftest;
  inherit (fuzzTargets)
    fuzzers
    fuzz-run
    fuzz-deep
    fuzz-merge
    fuzz-cov
    fuzz-replay
    fuzz-selftest
    ;
}
