# nix/analysis/borrir.nix
#
# borrIR (github:fzakaria/borrir), a borrow checker for LLVM IR: use after
# free, double free, leaks, dangling stack pointers and aliasing, one function
# at a time.
#
#   report    every .c in the compilation database under the analysis roots
#   selftest  borrir/fixtures: each function's codes must match expected.json
#
# borrIR knows malloc/free; borrir/ownership.json teaches it the rest of what
# the tree allocates with (calloc, strdup, realloc, fparseln) and which
# calls only borrow their arguments (logging, string and socket functions).
# The report is unfiltered. Part of the `max` aggregate only: the aliasing
# codes (E0003/E0004/E0006) are mostly noise on C.
{
  ctx,
  compileDb,
  roots,
  borrir,
}:

let
  inherit (ctx) pkgs lib packages;
  llvm = pkgs.llvmPackages_22;
  driver = ./borrir;

  # The stdenv of this clang, so that its wrapper sees the buildInputs.
  mkRun =
    name: script:
    pkgs.runCommandWith
      {
        inherit (llvm) stdenv;
        name = "smcroute-analysis-${name}";
        derivationArgs = {
          nativeBuildInputs = [
            llvm.llvm
            borrir
            pkgs.pkg-config
            pkgs.python3
          ];
          inherit (packages) buildInputs;
          hardeningDisable = [ "all" ];
          env.PYTHONDONTWRITEBYTECODE = "1";
        };
      }
      ''
        mkdir -p $out
        ${script}
      '';
in
{
  report = mkRun "borrir" ''
    python3 ${driver}/check.py ${compileDb} $out \
      ${lib.escapeShellArg (lib.concatStringsSep "|" roots.dirs)} \
      ${lib.escapeShellArg roots.generatedRegex}
  '';

  selftest = mkRun "borrir-selftest" ''
    cp ${driver}/fixtures/ownership_cases.c .
    python3 ${driver}/check.py --files $out ownership_cases.c
    python3 ${driver}/selftest.py ${driver}/fixtures/expected.json $out/report.txt | tee $out/result.txt
    [ "''${PIPESTATUS[0]}" -eq 0 ]
  '';
}
