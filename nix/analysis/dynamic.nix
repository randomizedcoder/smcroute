# nix/analysis/dynamic.nix
#
# Dynamic analysis: the test suite (`make check`, 45 scripts driving real
# multicast traffic through network namespaces) with the daemon and client
# under instrumentation, in the VM of nix/tests/vm-test.nix.
#
#   sanitizers   built with ASan + LSan + UBSan
#   valgrind     smcrouted replaced by a wrapper running it under memcheck
#
# Every report goes to a per-process log in /tmp/collect, which the VM test
# copies out. Findings never fail the build, and neither do test failures:
# instrumentation slows the daemon down and some tests are timing
# sensitive (json.sh under valgrind), and mem.sh is the suite's own
# valgrind run, which cannot nest in either. The run's test-suite.log is
# kept next to the report to tell the two apart.
{ ctx, vmTests }:

let
  inherit (ctx) pkgs scrubStore;

  sanFlags = "-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all";

  sanRun = vmTests.mk {
    name = "sanitizers";
    cflags = "-g -O1 ${sanFlags}";
    ldflags = sanFlags;
    env = ''
      export ASAN_OPTIONS="log_path=/tmp/collect/asan:detect_leaks=1:abort_on_error=0:halt_on_error=1:detect_stack_use_after_return=1:strict_string_checks=1:check_initialization_order=1:log_exe_name=1"
      export UBSAN_OPTIONS="log_path=/tmp/collect/ubsan:print_stacktrace=1:halt_on_error=1:log_exe_name=1"
      export LSAN_OPTIONS="log_path=/tmp/collect/lsan:log_exe_name=1"
    '';
  };

  valgrindRun = vmTests.mk {
    name = "valgrind";
    cflags = "-g -O1";
    # The tests start ../src/smcrouted; give them memcheck instead.
    preCheck = ''
      mv src/smcrouted src/smcrouted.real
      cat > src/smcrouted <<'WRAP'
      #!/bin/sh
      exec valgrind -q --error-exitcode=0 --leak-check=full \
        --show-leak-kinds=definite,indirect,possible --errors-for-leak-kinds=definite,indirect \
        --track-origins=yes --track-fds=yes --read-var-info=yes \
        --log-file=/tmp/collect/valgrind.%p "$(dirname "$0")/smcrouted.real" "$@"
      WRAP
      chmod +x src/smcrouted
    '';
  };

  # $1 = glob of the logs, $2 = grep -E pattern marking one finding.
  mkReport =
    {
      name,
      run,
      logs,
      marker,
    }:
    pkgs.runCommand "smcroute-analysis-${name}" { } ''
      mkdir -p $out/logs
      ln -s ${run} $out/vm-run
      cp ${run}/test/test-suite.log $out/ 2>/dev/null || true
      for f in ${run}/collect/${logs}; do
        [ -s "$f" ] || continue
        ${scrubStore} "$f" > "$out/logs/$(basename "$f")"
      done
      cat $out/logs/* > $out/full.txt 2>/dev/null || : > $out/full.txt
      # One line per distinct finding: the marker line and its first
      # frame with a source position (ASan: /path/src/x.c:12:3, valgrind:
      # (x.c:12); frames in libraries have neither).
      grep -hE -A12 ${pkgs.lib.escapeShellArg marker} $out/full.txt \
        | grep -E ${pkgs.lib.escapeShellArg marker}'|[ (/][a-z_0-9]+\.[ch]:[0-9]+' \
        | sed -E 's/^==[0-9]+==\s*//; s/^\s+#[0-9]+ 0x[0-9a-f]+ //; s/^\s*(at|by) 0x[0-9A-F]+: //' \
        | awk -v m=${pkgs.lib.escapeShellArg marker} '$0 ~ m { head = $0; want = 1; next } want { print head " @ " $0; want = 0 }' \
        | sort | uniq -c | sort -rn > $out/report.txt || true
      wc -l < $out/report.txt > $out/count.txt
      {
        echo "=== ${name} ==="
        echo "make check exit status: $(cat ${run}/collect/make-check.rc 2>/dev/null || echo '?')"
        grep -E '^# (TOTAL|PASS|SKIP|XFAIL|FAIL|XPASS|ERROR):' $out/test-suite.log 2>/dev/null || true
        echo "log files with content: $(ls $out/logs | wc -l)"
        echo "distinct findings: $(cat $out/count.txt)"
      } > $out/summary.txt
      cat $out/summary.txt
    '';
in
{
  sanitizers = mkReport {
    name = "sanitizers";
    run = sanRun;
    logs = "*san.*";
    marker = "ERROR: (Address|Leak)Sanitizer|runtime error:|SUMMARY: ";
  };

  valgrind = mkReport {
    name = "valgrind";
    run = valgrindRun;
    logs = "valgrind.*";
    marker = "Invalid (read|write|free)|uninitialised|definitely lost|indirectly lost|Mismatched free|Source and destination overlap|Open (file descriptor|AF_[A-Z0-9]+ socket) [0-9]+:|Syscall param";
  };

  inherit sanRun valgrindRun;
}
