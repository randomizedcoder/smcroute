# nix/devshell.nix
#
# `nix develop`: every build dependency, the tools the test suite drives
# (including troglobit's mtools), the analysers, and the smc-* helper
# commands (nix/shell-commands.nix) on PATH.

{
  ctx,
  shellCommands,
  mtools,
}:

ctx.pkgs.mkShell {
  packages = ctx.packages.allPackages ++ [ mtools ] ++ shellCommands.all;

  # pkgs.clang's setup hook would otherwise make clang the default CC;
  # SMCRoute's primary toolchain is gcc. Use CC=clang smc-configure to
  # switch.
  shellHook = ''
    export CC=gcc
    export PS1="\[\e[1;32m\][smcroute-nix]\[\e[0m\] \w \$ "
    smc-help
  '';
}
