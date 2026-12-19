# nix/analysis/clang-analyzer.nix
#
# Clang Static Analyzer (scan-build) over the full autotools build.
# scan-build wraps both ./configure and make so the analyzer wrapper is
# baked in as $CC and every translation unit is analysed. On top of the
# default checkers: the whole security, optin, nullability and valist
# groups and the alpha (experimental) core, security, unix and deadcode
# groups. The alpha checkers are noisy by design; the tree is small enough
# to read what they say.
{ ctx, src }:

let
  inherit (ctx)
    pkgs
    lib
    mkAnalysisDrv
    configureSmc
    ;

  scanBuildCheckers = lib.concatMapStringsSep " " (c: "-enable-checker ${c}") [
    "core"
    "unix"
    "deadcode"
    "security"
    "nullability"
    "valist"
    "optin.taint"
    "optin.performance"
    "optin.portability"
    "optin.core"
    "alpha.core"
    "alpha.security"
    "alpha.unix"
    "alpha.deadcode"
    "alpha.clone"
  ];

  # Configure + build in one script so both run under scan-build's
  # compiler interception. $1 = source root. patchShebangs is a stdenv
  # shell function, so buildPhase runs it before entering this script.
  analyzeScript = pkgs.writeShellApplication {
    name = "analyze-build";
    text = ''
      cd "$1"
      ${lib.replaceStrings [ "patchShebangs .\n" ] [ "" ] (configureSmc [ ])}
      make -C src -k -j"$NIX_BUILD_CORES"
    '';
  };
in
mkAnalysisDrv {
  name = "clang-analyzer";
  inherit src;

  extraNativeBuildInputs = [
    pkgs.clang
    pkgs.clang-analyzer
  ];

  hardeningDisable = [
    "fortify"
    "fortify3"
  ];

  buildPhase = ''
    runHook preBuild
    srcTop="$PWD"
    patchShebangs .
    # clang-analyzer's scan-build: the copy in pkgs.clang has a
    # /usr/bin/env shebang that fails in the sandbox.
    ${pkgs.clang-analyzer}/bin/scan-build \
      --use-analyzer=${pkgs.clang}/bin/clang \
      ${scanBuildCheckers} \
      -analyzer-config aggressive-binary-operation-simplification=true \
      -maxloop 8 \
      -o "$NIX_BUILD_TOP/scan-results" \
      ${lib.getExe analyzeScript} "$srcTop" \
      2>&1 | tee "$NIX_BUILD_TOP/scan-build.log" || true
    runHook postBuild
  '';

  installPhase = ''
    mkdir -p $out
    if [ -d "$NIX_BUILD_TOP/scan-results" ] && \
       [ "$(ls -A "$NIX_BUILD_TOP/scan-results" 2>/dev/null)" ]; then
      mkdir -p $out/html-report
      cp -r "$NIX_BUILD_TOP/scan-results"/* $out/html-report/ 2>/dev/null || true
    fi

    # Repo-relative analyzer diagnostics for triage (the build's ordinary
    # compiler warnings carry no [checker] tag, analyzer ones do). make
    # runs in src/, so that is what the paths are relative to.
    grep -E ': warning:.*\[(core|unix|security|alpha|optin|deadcode|nullability|valist)\.' \
      "$NIX_BUILD_TOP/scan-build.log" \
      | sed -e "s|$srcTop/||g" -e 's|^\([^/]\)|src/\1|' -e 's|^src/\./|src/|' -e 's|^src/\.\./||' \
      | sort -u > $out/report.txt || true
    wc -l < $out/report.txt > $out/count.txt
    grep -oE '\[[a-zA-Z.]+\]$' $out/report.txt | sort | uniq -c | sort -rn > $out/by-check.txt || true
    cp "$NIX_BUILD_TOP/scan-build.log" $out/full-build.log

    {
      echo "=== Clang Static Analyzer ==="
      echo "Findings: $(cat $out/count.txt) (html-report/ has path traces)"
    } > $out/summary.txt
  '';
}
