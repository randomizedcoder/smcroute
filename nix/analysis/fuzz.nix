# nix/analysis/fuzz.nix
#
# libFuzzer harnesses for everything smcrouted parses: its configuration
# file, the IPC socket, IGMP/MLD/mrdisc packets with the kernel's upcalls,
# and rtnetlink events. Targets:
#   fuzzers      the daemon's objects built with clang (libFuzzer + ASan +
#                UBSan instrumentation), the fuzz_* binaries, plain-main
#                replay_* binaries, seed corpora and a run-fuzzers wrapper
#   fuzz-run     run every harness for runSeconds in the sandbox; saves
#                crash inputs and symbolized reproductions (always exits 0:
#                the crashes are the deliverable, not a build failure)
#   fuzz-replay  flake check: replay the seed corpora through replay_*, so
#                harnesses that stop building or crash on seeds fail CI
#
# Harness sources, the seed generator and fuzz.mk live in ./fuzz; see
# ./fuzz/README.md for what each harness covers and how the daemon runs
# without root or a kernel to talk to.

{ ctx, src }:

let
  inherit (ctx) pkgs lib version;

  stdenv = pkgs.clangStdenv;
  harnessSrc = ./fuzz;
  symbolizer = "${lib.getBin pkgs.llvm}/bin/llvm-symbolizer";

  harnesses = [
    "conf"
    "ipc"
    "packet"
    "netlink"
  ];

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

  runFuzzers = pkgs.writeShellApplication {
    name = "run-fuzzers";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.findutils
      pkgs.gnugrep
      pkgs.gnused
    ];
    # Keep going when a harness crashes; the caller reads the workdir.
    bashOptions = [ "nounset" ];
    text = ''
      # Env:
      #   FUZZ_TIME       seconds per harness (default 60)
      #   FUZZ_WORKDIR    output dir (default: mktemp -d)
      #   FUZZ_FORK       libFuzzer -fork jobs per harness (default 1); with
      #                   -fork, crashes are recorded and fuzzing continues
      #   FUZZ_HARNESSES  space-separated subset (default: all)
      #   FUZZ_PARALLEL   1 = run harnesses concurrently (default 1)
      #   FUZZ_TIMEOUT    seconds before one input counts as a hang
      #                   (default 10)
      root="$(cd "$(dirname "$0")/.." && pwd)"
      time="''${FUZZ_TIME:-60}"
      workdir="''${FUZZ_WORKDIR:-$(mktemp -d)}"
      fork="''${FUZZ_FORK:-1}"
      parallel="''${FUZZ_PARALLEL:-1}"
      tmo="''${FUZZ_TIMEOUT:-10}"
      harnesses="''${FUZZ_HARNESSES:-${lib.concatStringsSep " " harnesses}}"

      export ASAN_SYMBOLIZER_PATH="${symbolizer}"
      export UBSAN_SYMBOLIZER_PATH="${symbolizer}"
      export ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:symbolize=1:allocator_may_return_null=1"
      export UBSAN_OPTIONS="halt_on_error=1:abort_on_error=1:print_stacktrace=1:symbolize=1"

      max_len() {
        case "$1" in
      ${
        lib.concatStrings (lib.mapAttrsToList (n: v: "    ${n}) echo ${toString v} ;;\n") maxLen)
      }    *) echo 4096 ;;
        esac
      }

      run_one() {
        local name="$1" dir="$workdir/$1" dict=()
        mkdir -p "$dir/corpus" "$dir/crashes"
        cp -n "$root/share/smcroute-fuzz/seeds/$name"/* "$dir/corpus/" 2>/dev/null || true
        if [ -f "$root/share/smcroute-fuzz/$name.dict" ]; then
          dict=("-dict=$root/share/smcroute-fuzz/$name.dict")
        fi
        (cd "$dir" && TMPDIR="$dir" "$root/bin/fuzz_$name" \
          -max_total_time="$time" \
          -max_len="$(max_len "$name")" \
          -rss_limit_mb=0 \
          -timeout="$tmo" \
          -fork="$fork" \
          -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
          -artifact_prefix="$dir/crashes/" \
          -print_final_stats=1 \
          "''${dict[@]}" \
          "$dir/corpus" > "$dir/fuzz.log" 2>&1) || true
      }

      echo "Fuzzing for ''${time}s each (fork=$fork); workdir=$workdir"
      for name in $harnesses; do
        if [ "$parallel" = 1 ]; then
          run_one "$name" &
        else
          run_one "$name"
        fi
      done
      wait

      # Symbolized reproduction of every saved input, then a summary.
      summary="$workdir/summary.txt"
      printf '%-12s %8s %8s %8s %10s %s\n' harness corpus crashes hangs execs cov > "$summary"
      for name in $harnesses; do
        dir="$workdir/$name"
        mkdir -p "$dir/repro"
        for c in "$dir"/crashes/*; do
          [ -f "$c" ] || continue
          TMPDIR="$dir" "$root/bin/fuzz_$name" -runs=1 -timeout="$tmo" "$c" > "$dir/repro/$(basename "$c").txt" 2>&1 || true
        done
        hangs=$(find "$dir/crashes" -type f -name 'timeout-*' | wc -l)
        crashes=$(find "$dir/crashes" -type f ! -name 'timeout-*' | wc -l)
        corpus=$(find "$dir/corpus" -type f | wc -l)
        # -fork mode: progress lines are "#<total execs>: cov: ..."; no stat:: lines.
        execs=$(grep -aoE '^#[0-9]+: cov:' "$dir/fuzz.log" | tail -1 | tr -dc '0-9' || true)
        cov=$(grep -aoE 'cov: [0-9]+' "$dir/fuzz.log" | tail -1 | sed 's/cov: //' || true)
        printf '%-12s %8s %8s %8s %10s %s\n' "$name" "$corpus" "$crashes" "$hangs" "''${execs:-0}" "''${cov:-?}" >> "$summary"
      done
      cat "$summary"
      echo "$workdir"
    '';
  };

  fuzzers = stdenv.mkDerivation {
    pname = "smcroute-fuzzers";
    inherit version src;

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
        "CFLAGS=${sanCflags}"
        "LDFLAGS=${sanFlags}"
      ]}
      runHook postConfigure
    '';

    # Automake's own rules compile the daemon's objects; fuzz.mk adds the
    # harnesses and links them.
    buildPhase = ''
      runHook preBuild
      make -C src -j"$NIX_BUILD_CORES" -f Makefile -f ${harnessSrc}/fuzz.mk \
        FUZZ_SRC=${harnessSrc} FUZZ_OUT=$PWD/fuzz-out fuzz-all
      python3 ${harnessSrc}/gen_seeds.py . fuzz-out/seeds
      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      mkdir -p $out/bin $out/share/smcroute-fuzz/seeds
      for h in ${lib.concatStringsSep " " harnesses}; do
        install -m755 fuzz-out/bin/fuzz_$h $out/bin/
        install -m755 fuzz-out/bin/replay_$h $out/bin/
        cp -r fuzz-out/seeds/$h $out/share/smcroute-fuzz/seeds/$h
        if [ -f ${harnessSrc}/$h.dict ]; then
          cp ${harnessSrc}/$h.dict $out/share/smcroute-fuzz/
        fi
      done
      install -m755 ${lib.getExe runFuzzers} $out/bin/run-fuzzers
      cp ${harnessSrc}/README.md $out/share/smcroute-fuzz/
      runHook postInstall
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
      cp work/summary.txt $out/
      for d in work/*/; do
        name=$(basename "$d")
        mkdir -p $out/$name
        cp "$d"/fuzz.log $out/$name/
        cp -r "$d"/crashes "$d"/repro $out/$name/ 2>/dev/null || true
      done
      awk 'NR>1 {s+=$3+$4} END {print s+0}' work/summary.txt > $out/count.txt
    '';
  };

  fuzz-replay = pkgs.runCommand "smcroute-fuzz-replay-${version}" { } ''
    export ASAN_OPTIONS="detect_leaks=0:symbolize=1"
    export ASAN_SYMBOLIZER_PATH="${symbolizer}"
    export UBSAN_OPTIONS="print_stacktrace=1"
    for h in ${lib.concatStringsSep " " harnesses}; do
      echo "=== replay_$h ==="
      ${fuzzers}/bin/replay_$h ${fuzzers}/share/smcroute-fuzz/seeds/$h
    done 2>&1 | tee $out
  '';
in
{
  inherit
    fuzzers
    fuzz-run
    fuzz-replay
    ;
}
