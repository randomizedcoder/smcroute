# nix/analysis/shellcheck.nix
#
# shellcheck over every shell script in the tree: the test suite
# (test/*.sh), autogen.sh, the SysV init script and doc/mkrel.sh. The
# tests' own `# shellcheck disable=` comments are honoured; everything
# else is reported, down to style level, in gcc format.
{
  pkgs,
  mkSourceReport,
}:

let
  runner = pkgs.writeShellApplication {
    name = "run-shellcheck-analysis";
    runtimeInputs = with pkgs; [
      shellcheck
      coreutils
      findutils
      gnugrep
      gnused
    ];
    text = ''
      source_dir="$1"
      output_dir="$2"

      echo "=== shellcheck Analysis ==="

      cd "$source_dir"
      mapfile -t files < <(
        { find . -name '*.sh' -type f; echo ./smcroute.init; } | sed 's|^\./||' | sort -u
      )
      echo "files: ''${#files[@]}"

      shellcheck --severity=style --external-sources --format=gcc "''${files[@]}" \
        > "$output_dir/report.txt" 2>&1 || true

      grep -c ': \(error\|warning\|note\):' "$output_dir/report.txt" > "$output_dir/count.txt" \
        || echo 0 > "$output_dir/count.txt"
    '';
  };
in
mkSourceReport "shellcheck" runner
