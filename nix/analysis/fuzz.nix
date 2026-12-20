# nix/analysis/fuzz.nix
#
# libFuzzer harnesses for everything smcrouted parses: its configuration
# file, the IPC socket, IGMP/MLD/mrdisc packets with the kernel's upcalls,
# and rtnetlink events. Targets:
#   fuzzers        the daemon's objects built with clang (libFuzzer + ASan +
#                  UBSan instrumentation), the fuzz_* binaries, plain-main
#                  replay_* binaries, seed corpora and bin/run-fuzzers
#   fuzz-run       run every harness for runSeconds in the sandbox; saves
#                  crash inputs, one symbolized reproduction per distinct
#                  signature (always exits 0: the crashes are the
#                  deliverable, not a build failure)
#   fuzz-deep      a command for long runs outside the sandbox:
#                  nix run .#fuzz-deep -- <workdir>, resumable
#   fuzz-merge     a command: minimize the corpora a run left in <workdir>
#   fuzz-cov       llvm source coverage of the daemon over the seeds; as a
#                  command, over the corpora of a run:
#                  nix run .#fuzz-cov -- <workdir> [outdir]
#   fuzz-replay    flake check: replay the seed corpora through replay_*, so
#                  harnesses that stop building or crash on seeds fail CI
#   fuzz-selftest  flake check: every daemon object is instrumented, and
#                  libFuzzer + ASan find a bug planted in fuzz_conf
#
# Harness sources, the seed generator, fuzz.mk and the runner live in
# ./fuzz; see ./fuzz/README.md for what each harness covers and how the
# daemon runs without root or a kernel to talk to.

{ ctx, src }:

let
  inherit (ctx) pkgs lib version;

  harnessSrc = ./fuzz;
  symbolizer = "${lib.getBin pkgs.llvm}/bin/llvm-symbolizer";

  harnesses = [
    "conf"
    "ipc"
    "packet"
    "netlink"
  ];
  harnessList = lib.concatStringsSep " " harnesses;

  # Largest useful input per harness: the IPC buffer is 1024 bytes and is
  # refilled; the packet handlers read 2048 bytes, a few per input; the
  # netlink callback reads 8192.
  maxLen = {
    conf = 4096;
    ipc = 4096;
    packet = 8192;
    netlink = 8192;
  };

  # -fno-sanitize=function: callbacks go through void (*)(void *) and
  # void (*)(int, void *) pointers (timer.c, socket.c); the check fires on
  # the calls, not on a defect.
  sanFlags = "-fsanitize=address,undefined -fno-sanitize=function -fno-sanitize-recover=undefined";
  sanCflags = "-fsanitize=fuzzer-no-link ${sanFlags} -fno-omit-frame-pointer -g -O1";
  covFlags = "-fprofile-instr-generate -fcoverage-mapping";

  runFuzzers = pkgs.writeShellApplication {
    name = "run-fuzzers";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.findutils
      pkgs.gawk
      pkgs.gnugrep
      pkgs.gnused
    ];
    # Keep going when a harness crashes; the caller reads the workdir.
    bashOptions = [ "nounset" ];
    text =
      lib.replaceStrings
        [ "@HARNESSES@" "@MAXLENS@" "@SYMBOLIZER@" ]
        [
          harnessList
          (lib.concatStringsSep " " (lib.mapAttrsToList (n: v: "${n}=${toString v}") maxLen))
          symbolizer
        ]
        (builtins.readFile ./fuzz/run-fuzzers.sh);
  };

  # The daemon configured with clang and @flags, then fuzz.mk's @targets.
  mkFuzzBuild =
    {
      pname,
      flags,
      ldflags,
      targets,
      install,
    }:
    pkgs.clangStdenv.mkDerivation {
      inherit pname version src;

      nativeBuildInputs = ctx.packages.nativeBuildInputs ++ [ pkgs.python3 ];
      inherit (ctx.packages) buildInputs;

      hardeningDisable = [
        "fortify"
        "fortify3"
      ];
      enableParallelBuilding = true;
      dontFixup = true;
      doCheck = false;

      configurePhase = ''
        runHook preConfigure
        ${ctx.configureSmc [
          "CFLAGS=${flags}"
          "LDFLAGS=${ldflags}"
        ]}
        runHook postConfigure
      '';

      # Automake's own rules compile the daemon's objects; fuzz.mk adds the
      # harnesses and links them.
      buildPhase = ''
        runHook preBuild
        make -C src -j"$NIX_BUILD_CORES" -f Makefile -f ${harnessSrc}/fuzz.mk \
          FUZZ_SRC=${harnessSrc} FUZZ_OUT=$PWD/fuzz-out ${targets}
        python3 ${harnessSrc}/gen_seeds.py . fuzz-out/seeds
        runHook postBuild
      '';

      installPhase = ''
        runHook preInstall
        mkdir -p $out/bin $out/share/smcroute-fuzz/seeds
        for h in ${harnessList}; do
          cp -r fuzz-out/seeds/$h $out/share/smcroute-fuzz/seeds/$h
        done
        ${install}
        runHook postInstall
      '';
    };

  fuzzers = mkFuzzBuild {
    pname = "smcroute-fuzzers";
    flags = sanCflags;
    ldflags = sanFlags;
    targets = "fuzz-all fuzz-instrumented";
    install = ''
      for h in ${harnessList}; do
        install -m755 fuzz-out/bin/fuzz_$h fuzz-out/bin/replay_$h $out/bin/
        if [ -f ${harnessSrc}/$h.dict ]; then
          cp ${harnessSrc}/$h.dict $out/share/smcroute-fuzz/
        fi
      done
      install -m755 fuzz-out/bin/selftest_conf $out/bin/
      install -m755 ${lib.getExe runFuzzers} $out/bin/run-fuzzers
      cp fuzz-out/instrumented.txt ${harnessSrc}/known-findings.txt \
        ${harnessSrc}/README.md $out/share/smcroute-fuzz/
    '';
  };

  # The replay_* binaries with source coverage instead of sanitizers.
  covBuild = mkFuzzBuild {
    pname = "smcroute-fuzz-cov-build";
    flags = "${covFlags} -g -O0";
    ldflags = covFlags;
    targets = "replay-all";
    install = ''
      for h in ${harnessList}; do
        install -m755 fuzz-out/bin/replay_$h $out/bin/
      done
      # Where the sources were compiled, so that llvm-cov can find them.
      echo "$PWD" > $out/share/smcroute-fuzz/builddir
    '';
  };

  fuzzCovTool = pkgs.writeShellApplication {
    name = "fuzz-cov";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.findutils
      pkgs.gawk
      pkgs.gnugrep
      pkgs.llvm
    ];
    text = ''
      # fuzz-cov [workdir|-] [outdir]: replay the seeds, and the corpus of
      # each harness in a fuzz-deep / run-fuzzers workdir, through the
      # coverage build; report per file and list the functions never run.
      bin=${covBuild}/bin
      share=${covBuild}/share/smcroute-fuzz
      workdir=''${1:--}
      out=''${2:-fuzz-cov-out}
      mkdir -p "$out/profraw"
      out=$(cd "$out" && pwd)
      rm -f "$out"/profraw/*

      for h in ${harnessList}; do
        dirs=("$share/seeds/$h")
        if [ "$workdir" != - ] && [ -d "$workdir/$h/corpus" ]; then
          dirs+=("$workdir/$h/corpus")
        fi
        # One process for the lot; if an input kills it, one per input.
        if ! LLVM_PROFILE_FILE="$out/profraw/$h-all-%p.profraw" \
          "$bin/replay_$h" "''${dirs[@]}" > "$out/$h.replay.log" 2>&1; then
          echo "replay_$h failed on the corpus as a whole; replaying one input at a time"
          rm -f "$out"/profraw/"$h"-all-*.profraw
          find "''${dirs[@]}" -type f -print0 |
            while IFS= read -r -d "" f; do
              LLVM_PROFILE_FILE="$out/profraw/$h-%p.profraw" \
                timeout 10 "$bin/replay_$h" "$f" > /dev/null 2>&1 ||
                echo "failed: $f" >> "$out/$h.replay.log"
            done
        fi
      done

      llvm-profdata merge -sparse "$out"/profraw/*.profraw -o "$out/smcroute.profdata"
      objects=()
      for h in ${harnessList}; do
        objects+=(-object "$bin/replay_$h")
      done
      opts=(-instr-profile="$out/smcroute.profdata" -ignore-filename-regex='/nix/store/')
      llvm-cov report "''${objects[@]}" "''${opts[@]}" > "$out/report.txt"
      llvm-cov export -format=lcov "''${objects[@]}" "''${opts[@]}" > "$out/smcroute.lcov"
      # FNDA:0,<function> for every function with no calls, per file (a
      # static function is named <file.c>:<function>)
      awk -F'[:,]' '/^SF:/ {f=$2; sub(".*/src/", "src/", f); sub(".*/lib/", "lib/", f)}
        /^FNDA:0,/ {print f ": " substr($0, 8)}' "$out/smcroute.lcov" | sort -u > "$out/uncovered-functions.txt"
      llvm-cov show "''${objects[@]}" "''${opts[@]}" -format=html -output-dir="$out/html" \
        -path-equivalence="$(cat "$share/builddir")",${src} > /dev/null 2>&1 || true

      tail -n 1 "$out/report.txt"
      echo "$(wc -l < "$out/uncovered-functions.txt") functions never run; $out"
    '';
  };

  fuzz-cov = pkgs.runCommand "smcroute-fuzz-cov-${version}" { meta.mainProgram = "fuzz-cov"; } ''
    mkdir -p $out/bin
    ln -s ${lib.getExe fuzzCovTool} $out/bin/fuzz-cov
    ${lib.getExe fuzzCovTool} - $out/report
    rm -rf $out/report/profraw
  '';

  fuzz-deep = pkgs.writeShellApplication {
    name = "fuzz-deep";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      # fuzz-deep [workdir]: every harness at once for FUZZ_TIME seconds
      # (default 4 h), FUZZ_FORK jobs each (default 3), at nice FUZZ_NICE
      # (default 10), with progress.txt every FUZZ_PROGRESS seconds
      # (default 600). Run it again on the same workdir to resume.
      workdir=''${1:-fuzz-deep-out}
      mkdir -p "$workdir"
      export FUZZ_WORKDIR
      FUZZ_WORKDIR=$(cd "$workdir" && pwd)
      export FUZZ_TIME=''${FUZZ_TIME:-14400} FUZZ_FORK=''${FUZZ_FORK:-3} \
        FUZZ_PARALLEL=1 FUZZ_PROGRESS=''${FUZZ_PROGRESS:-600}
      {
        echo "start:     $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "fuzzers:   ${fuzzers}"
        echo "version:   ${version}"
        echo "settings:  FUZZ_TIME=$FUZZ_TIME FUZZ_FORK=$FUZZ_FORK FUZZ_TIMEOUT=''${FUZZ_TIMEOUT:-10} FUZZ_HARNESSES=''${FUZZ_HARNESSES:-${harnessList}}"
      } >> "$FUZZ_WORKDIR/run-info.txt"
      exec nice -n "''${FUZZ_NICE:-10}" ${fuzzers}/bin/run-fuzzers
    '';
  };

  fuzz-merge = pkgs.writeShellApplication {
    name = "fuzz-merge";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.findutils
    ];
    text = ''
      # fuzz-merge <workdir>: shrink each harness's corpus to the inputs
      # that add coverage (libFuzzer -merge=1). The old corpus is kept as
      # corpus.premerge until the next merge.
      workdir=''${1:?usage: fuzz-merge <workdir>}
      export ASAN_OPTIONS="detect_leaks=0:allocator_may_return_null=1"
      for h in ${harnessList}; do
        dir="$workdir/$h"
        [ -d "$dir/corpus" ] || continue
        rm -rf "$dir/corpus.new" "$dir/corpus.premerge"
        mkdir "$dir/corpus.new"
        (cd "$dir" && TMPDIR="$dir" ${fuzzers}/bin/fuzz_$h -merge=1 -timeout=10 -rss_limit_mb=0 \
          corpus.new corpus > merge.log 2>&1)
        mv "$dir/corpus" "$dir/corpus.premerge"
        mv "$dir/corpus.new" "$dir/corpus"
        echo "$h: $(find "$dir/corpus.premerge" -type f | wc -l) -> $(find "$dir/corpus" -type f | wc -l) inputs"
      done
    '';
  };

  runSeconds = 60;

  fuzz-run = pkgs.stdenv.mkDerivation {
    pname = "smcroute-fuzz-run";
    inherit version;
    dontUnpack = true;
    dontConfigure = true;

    buildPhase = ''
      runHook preBuild
      export FUZZ_TIME=${toString runSeconds} FUZZ_WORKDIR=$PWD/work FUZZ_PARALLEL=1
      ${fuzzers}/bin/run-fuzzers
      runHook postBuild
    '';

    installPhase = ''
      mkdir -p $out
      cp work/summary.txt work/distinct.txt work/count.txt work/new_count.txt $out/
      for h in ${harnessList}; do
        mkdir -p $out/$h
        cp work/$h/fuzz.log $out/$h/
        cp -r work/$h/crashes work/$h/distinct $out/$h/
      done
    '';
  };

  fuzz-replay = pkgs.runCommand "smcroute-fuzz-replay-${version}" { } ''
    export ASAN_OPTIONS="detect_leaks=0:symbolize=1"
    export ASAN_SYMBOLIZER_PATH="${symbolizer}"
    export UBSAN_OPTIONS="print_stacktrace=1"
    for h in ${harnessList}; do
      echo "=== replay_$h ==="
      ${fuzzers}/bin/replay_$h ${fuzzers}/share/smcroute-fuzz/seeds/$h
    done 2>&1 | tee $out
  '';

  fuzz-selftest = pkgs.runCommand "smcroute-fuzz-selftest-${version}" { } ''
    share=${fuzzers}/share/smcroute-fuzz
    mkdir -p $out work/corpus work/crashes
    cp $share/instrumented.txt $out/
    if grep -q 'cov=no' $share/instrumented.txt; then
      grep 'cov=no' $share/instrumented.txt
      echo "SELFTEST FAILED: daemon objects without libFuzzer coverage" | tee $out/verdict.txt
      exit 1
    fi

    # libFuzzer has to reach the planted read from the conf seeds.
    cp $share/seeds/conf/* work/corpus/
    export ASAN_OPTIONS="detect_leaks=0:symbolize=1"
    export ASAN_SYMBOLIZER_PATH="${symbolizer}"
    # Fork mode, so that a slow input is set aside rather than ending the
    # run; the first crash ends it.
    (cd work && TMPDIR=$PWD ${fuzzers}/bin/selftest_conf -seed=1 -max_total_time=300 \
      -fork=1 -ignore_timeouts=1 -ignore_ooms=1 -timeout=10 \
      -artifact_prefix=crashes/ corpus > $out/selftest.log 2>&1) || true
    for c in work/crashes/crash-*; do
      [ -f "$c" ] || continue
      (cd work && TMPDIR=$PWD ${fuzzers}/bin/selftest_conf -runs=1 ../$c) >> $out/repro.txt 2>&1 || true
    done
    if grep -q 'heap-buffer-overflow' $out/repro.txt 2>/dev/null &&
      grep -q 'in fuzz_selftest' $out/repro.txt; then
      echo "SELFTEST PASS: planted overflow found in" \
        "$(grep -oE 'time: [0-9]+s' $out/selftest.log | tail -1)" | tee $out/verdict.txt
    else
      tail -n 30 $out/selftest.log
      echo "SELFTEST FAILED: libFuzzer + ASan did not find the planted overflow" | tee $out/verdict.txt
      exit 1
    fi
  '';
in
{
  inherit
    fuzzers
    fuzz-run
    fuzz-deep
    fuzz-merge
    fuzz-cov
    fuzz-replay
    fuzz-selftest
    ;
}
