# nix/analysis/coccinelle.nix
#
# Coccinelle with the semantic patches in ./coccinelle. SMCRoute ships none
# of its own, so these are the generic C bug patterns that suit a small
# daemon: an allocation dereferenced with no NULL check, use after free,
# realloc() onto itself, sizeof(pointer) as a length, and ignored results
# of calls that can fail. Run in context mode: each patch prints the lines
# it matched as a diff; nothing is changed. A hunk counts as one finding.
{
  pkgs,
  mkSourceReport,
  roots,
}:

let
  rulesDir = ./coccinelle;

  runner = pkgs.writeShellApplication {
    name = "run-coccinelle-analysis";
    runtimeInputs = with pkgs; [
      coccinelle
      coreutils
      findutils
      gnugrep
      gnused
    ];
    text = ''
      source_dir="$1"
      output_dir="$2"

      echo "=== coccinelle Analysis ==="

      # spatch wants a writable cache dir.
      export HOME="$TMPDIR"
      : > "$output_dir/report.txt"
      : > "$output_dir/errors.txt"
      total=0
      for cocci in ${rulesDir}/*.cocci; do
        name=$(basename "$cocci" .cocci)
        log="$output_dir/$name.diff"
        # A rule that does not parse must not pass for "no findings".
        spatch --parse-cocci "$cocci" > /dev/null 2> "$output_dir/parse.txt" || {
          cat "$output_dir/parse.txt" >&2
          echo "coccinelle: $name.cocci does not parse" >&2
          exit 1
        }
        for d in ${builtins.concatStringsSep " " roots.dirs}; do
          spatch --very-quiet --timeout 120 \
            -I "$source_dir" -I "$source_dir/src" \
            --sp-file "$cocci" --dir "$source_dir/$d" \
            -j "$(nproc)" 2>> "$output_dir/errors.txt" || true
        done | sed "s|$source_dir/||g" > "$log"
        hunks=$(grep -c '^@@' "$log" || true)
        hunks=''${hunks:-0}
        total=$((total + hunks))
        echo "$name: $hunks" >> "$output_dir/summary.txt"
        if [ "$hunks" -gt 0 ]; then
          { echo "=== $name ($hunks) ==="; cat "$log"; echo; } >> "$output_dir/report.txt"
        else
          rm -f "$log"
        fi
      done
      rm -f "$output_dir/parse.txt"
      echo "$total" > "$output_dir/count.txt"
    '';
  };
in
mkSourceReport "coccinelle" runner
