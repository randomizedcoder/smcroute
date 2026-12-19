# nix/packages.nix
#
# Dependency and tool sets for the SMCRoute flake.
#
# Fields:
#   nativeBuildInputs   tools needed to bootstrap + build (autotools)
#   buildInputs         libraries smcrouted links against
#   testTools           what `make check` wants on PATH (test/README.md),
#                       minus mtools, which nix/mtools.nix builds
#   analysisTools       static/dynamic analysers used by nix/analysis
#   devTools            interactive extras for the dev shell
#   allPackages         everything, for the dev shell

{ pkgs }:

rec {
  nativeBuildInputs = with pkgs; [
    autoconf
    automake
    pkg-config
  ];

  buildInputs = with pkgs; [
    libcap
    systemd
  ];

  testTools = with pkgs; [
    util-linux # unshare, nsenter
    iproute2 # ip, bridge
    iputils # ping
    jq
    iptables
    valgrind
    socat
    tshark
    procps
    gawk
  ];

  analysisTools = with pkgs; [
    clang
    clang-tools
    clang-analyzer
    cppcheck
    flawfinder
    semgrep
    coccinelle
    bear
    valgrind
    shellcheck
    checksec
  ];

  devTools = with pkgs; [
    gdb
    strace
    ltrace
    jq
    git
    nixfmt
    deadnix
    statix
  ];

  allPackages = nativeBuildInputs ++ buildInputs ++ testTools ++ analysisTools ++ devTools;
}
