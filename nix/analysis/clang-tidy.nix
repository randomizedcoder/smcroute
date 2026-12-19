# nix/analysis/clang-tidy.nix
#
# clang-tidy over the compilation database, every .c under the analysis
# roots (roots.nix). The check set is everything that finds bugs in C:
# bugprone-*, cert-*, clang-analyzer-* (including the security and
# unix groups), concurrency-*, misc-*, performance-*, portability-* and
# the readability checks that point at logic errors. Only checks that
# cannot apply (C++-only reserved-identifier rules, include-cleaner) are
# switched off. SMCRoute has no .clang-tidy; --config pins the behaviour
# regardless.
{
  pkgs,
  mkCompileDbReport,
  roots,
}:

let
  checks = builtins.concatStringsSep "," [
    "-*"
    "bugprone-*"
    "cert-*"
    "clang-analyzer-*"
    "concurrency-*"
    "misc-*"
    "performance-*"
    "portability-*"
    "readability-misleading-indentation"
    "readability-suspicious-call-argument"
    "readability-redundant-control-flow"
    "readability-duplicate-include"
    "readability-non-const-parameter"
    "readability-inconsistent-declaration-parameter-name"
    "readability-misplaced-array-index"
    "readability-math-missing-parentheses"
    "android-cloexec-*"
    # Not applicable to this code base.
    "-misc-include-cleaner"
    "-bugprone-reserved-identifier"
    "-cert-dcl37-c"
    "-cert-dcl51-cpp"
    "-bugprone-easily-swappable-parameters"
  ];

  runner = pkgs.writeShellApplication {
    name = "run-clang-tidy-analysis";
    runtimeInputs = with pkgs; [
      clang-tools
      coreutils
      findutils
      gnugrep
      gnused
      jq
    ];
    text = ''
      compile_db="$1"
      output_dir="$2"

      echo "=== clang-tidy Analysis (C) ==="

      # Only files that are actually in the compile DB.
      jq -r '.[].file' "$compile_db/compile_commands.json" \
        | grep -E '^'"$compile_db"'/(${builtins.concatStringsSep "|" roots.dirs})/[^ ]*\.c$' \
        | grep -Ev '${roots.generatedRegex}' \
        | sort -u > "$output_dir/files.txt"
      echo "files: $(wc -l < "$output_dir/files.txt")"

      tr '\n' '\0' < "$output_dir/files.txt" | \
        xargs -0 -P "$(nproc)" -n 1 \
          clang-tidy \
            -p "$compile_db" \
            --quiet \
            --config='WarningsAsErrors: ""' \
            --header-filter='.*/(${builtins.concatStringsSep "|" roots.dirs})/.*' \
            --checks='${checks}' \
        > "$output_dir/raw.txt" 2>&1 || true

      # Diagnostics name files as the compile command did, relative to
      # src/ (notify.c, ../lib/strlcpy.c): make them repo-relative.
      sed -E -e "s|^$compile_db/||" \
             -e 's|^\.\./||' -e 't' \
             -e 's|^([^/ :]+\.[ch]:[0-9]+:)|src/\1|' \
        "$output_dir/raw.txt" > "$output_dir/report.txt"
      rm "$output_dir/raw.txt"

      findings=$(grep -c ': warning:\|: error:' "$output_dir/report.txt" || true)
      echo "''${findings:-0}" > "$output_dir/count.txt"
    '';
  };
in
mkCompileDbReport "clang-tidy" runner
