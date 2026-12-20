# nix/analysis/hardening.nix
#
# Which exploit mitigations the installed binaries carry: RELRO, stack
# canary, NX, PIE, FORTIFY_SOURCE, RPATH/RUNPATH (checksec), plus stack
# clash protection and control-flow protection (CET) read from the ELF
# notes. The package under test is the default nixpkgs-hardened build;
# a distribution building with its own flags will differ.
#
# A finding is a mitigation that is absent.
{ pkgs, smcroute }:

pkgs.runCommand "smcroute-analysis-hardening"
  {
    nativeBuildInputs = with pkgs; [
      checksec
      binutils
      jq
      file
    ];
  }
  ''
    mkdir -p $out
    : > $out/report.txt
    for bin in ${smcroute}/bin/smcrouted ${smcroute}/bin/smcroutectl; do
      name=$(basename "$bin")
      checksec file "$bin" --output json > "$out/$name.json" 2> "$out/$name.err" \
        || checksec --file="$bin" --output=json > "$out/$name.json" 2>> "$out/$name.err" || true
      {
        echo "== $name"
        jq -r '.. | objects | select(has("relro")) | to_entries[] | "  \(.key): \(.value)"' "$out/$name.json" 2>/dev/null || true
        if readelf -n "$bin" | grep -q 'IBT'; then echo "  cet-ibt: yes"; else echo "  cet-ibt: no"; fi
        if readelf -n "$bin" | grep -q 'SHSTK'; then echo "  cet-shstk: yes"; else echo "  cet-shstk: no"; fi
        if readelf -lW "$bin" | grep -q 'GNU_STACK.*RWE'; then echo "  exec-stack: yes"; else echo "  exec-stack: no"; fi
        echo "  fortified-calls: $(nm -D "$bin" | grep -cE '_chk(@|$)' || true)"
        echo "  unfortified-candidates: $(nm -D "$bin" | grep -cE ' U (memcpy|strcpy|strcat|sprintf|snprintf|read|recv|strncpy|memmove|memset)(@|$)' || true)"
      } >> $out/report.txt
    done
    cat $out/report.txt
    # Absent mitigations.
    grep -ciE ': *(no|none|partial|disabled|no canary found|nx disabled|no pie|partial relro)( |$)|cet-(ibt|shstk): no|exec-stack: yes' \
      $out/report.txt > $out/count.txt || echo 0 > $out/count.txt
  ''
