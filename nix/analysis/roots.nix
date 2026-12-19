# nix/analysis/roots.nix
#
# Which SMCRoute directories the analysers look at: the daemon and client
# in src/, and the libc replacement functions in lib/. test/ (one helper
# program and the shell tests) is excluded; the shell tests have their own
# target (shellcheck.nix). Shared by the runners (as find/flawfinder
# arguments) and triage (as path filters).
{
  dirs = [
    "src"
    "lib"
  ];

  # Generated sources. Regex for grep -E -v; the tree has none beyond
  # autoconf's config.h.
  generatedRegex = "(^|/)config\\.h$";
}
