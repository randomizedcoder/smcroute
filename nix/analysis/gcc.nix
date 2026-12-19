# nix/analysis/gcc.nix
#
# Compiler diagnostics as full autotools builds:
#   gcc-warnings    every bug-oriented -W flag gcc has, including the
#                   conversion and sign-conversion families: the tree is
#                   small enough to read them all
#   gcc-analyzer    -fanalyzer path-sensitive (interprocedural) analysis,
#                   every default checker
#   clang-warnings  clang -Weverything, minus the flags that only restate
#                   the language level
#
# Flags go in through CFLAGS on the configure line; SMCRoute keeps its own
# -W -Wall -Wextra on top. `make -k` so one TU's problem doesn't hide the
# rest. Only src/ is built (it compiles lib/ too): make runs there, so the
# compilers print paths relative to src/, and the report rewrites them to
# repo-relative ones.
{ ctx, src }:

let
  inherit (ctx)
    pkgs
    lib
    mkAnalysisDrv
    configureSmc
    ;
  roots = import ./roots.nix;

  gccWarningFlags = [
    "-Wall"
    "-Wextra"
    "-Wformat=2"
    "-Wformat-overflow=2"
    "-Wformat-truncation=2"
    "-Wformat-signedness"
    "-Wstringop-overflow=4"
    "-Warray-bounds=2"
    "-Wshadow"
    "-Wduplicated-cond"
    "-Wduplicated-branches"
    "-Wlogical-op"
    "-Wnull-dereference"
    "-Wimplicit-fallthrough=5"
    "-Walloca"
    "-Wvla"
    "-Wcast-align=strict"
    "-Wcast-qual"
    "-Wuse-after-free=3"
    "-Wconversion"
    "-Wsign-conversion"
    "-Warith-conversion"
    "-Wfloat-equal"
    "-Wpointer-arith"
    "-Wundef"
    "-Wwrite-strings"
    "-Wstrict-prototypes"
    "-Wmissing-prototypes"
    "-Wmissing-declarations"
    "-Wold-style-definition"
    "-Wredundant-decls"
    "-Wnested-externs"
    "-Wbad-function-cast"
    "-Wjump-misses-init"
    "-Wswitch-enum"
    "-Wswitch-default"
    "-Wstrict-overflow=4"
    "-Wunused-macros"
    "-Wtrampolines"
    "-Wdouble-promotion"
    "-Wstack-usage=8192"
    "-Wattribute-alias=2"
    "-Wshift-overflow=2"
    "-Wstringop-truncation"
    "-Wunsafe-loop-optimizations"
    "-Wdate-time"
  ];

  clangWarningFlags = [
    "-Weverything"
    # Restate the language level or the project's style, not bugs.
    "-Wno-declaration-after-statement"
    "-Wno-padded"
    "-Wno-unsafe-buffer-usage"
    "-Wno-pre-c11-compat"
    "-Wno-c++-compat"
    "-Wno-gnu-zero-variadic-macro-arguments"
    "-Wno-disabled-macro-expansion"
    "-Wno-reserved-macro-identifier"
    "-Wno-reserved-identifier"
    "-Wno-covered-switch-default"
    "-Wno-switch-default"
  ];

  mkWarningBuild =
    {
      name,
      flags,
      stdenv ? pkgs.stdenv,
    }:
    mkAnalysisDrv {
      inherit name src stdenv;

      # _FORTIFY_SOURCE needs optimisation and warns without; the analysis
      # builds pick their own -O level.
      hardeningDisable = [ "fortify" ];

      buildPhase = ''
        runHook preBuild
        srcTop="$PWD"
        ${configureSmc [ "CFLAGS=-g -O2 ${lib.concatStringsSep " " flags}" ]}
        make -C src -k -j"$NIX_BUILD_CORES" 2>&1 \
          | tee "$NIX_BUILD_TOP/build-output.log" || true
        runHook postBuild
      '';

      installPhase = ''
        mkdir -p $out
        # Repo-relative, in-root diagnostics only; dedupe (headers are
        # reported once per including TU). Full log kept alongside.
        grep -E ': warning:|: error:' "$NIX_BUILD_TOP/build-output.log" \
          | sed -e "s|$srcTop/||g" -e 's|^\([^/]\)|src/\1|' -e 's|^src/\./|src/|' -e 's|^src/\.\./||' \
          | grep -E '^(${builtins.concatStringsSep "|" roots.dirs})/' \
          | sort -u > $out/report.txt || true
        findings=$(wc -l < $out/report.txt)
        echo "$findings" > $out/count.txt
        # Findings per flag, most frequent first.
        grep -oE '\[-W[^]]+\]$' $out/report.txt | sort | uniq -c | sort -rn > $out/by-check.txt || true
        cp "$NIX_BUILD_TOP/build-output.log" $out/full-build.log
        {
          echo "=== ${name} Analysis ==="
          echo "Extra flags: ${lib.concatStringsSep " " flags}"
          echo "Findings: $findings unique warnings/errors"
        } > $out/summary.txt
      '';
    };
in
{
  gcc-warnings = mkWarningBuild {
    name = "gcc-warnings";
    flags = gccWarningFlags;
  };
  gcc-analyzer = mkWarningBuild {
    name = "gcc-analyzer";
    flags = [
      "-fanalyzer"
      "-fdiagnostics-plain-output"
      "-fanalyzer-verbosity=1"
    ];
  };
  clang-warnings = mkWarningBuild {
    name = "clang-warnings";
    flags = clangWarningFlags;
    stdenv = pkgs.clangStdenv;
  };
}
