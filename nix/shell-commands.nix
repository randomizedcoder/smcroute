# nix/shell-commands.nix
#
# Dev-shell helper commands, written as writeShellApplication packages
# (shellcheck'd at build time) rather than shellHook functions. They are put
# on PATH by nix/devshell.nix and also exposed as flake packages.
#
#   smc-configure   ./autogen.sh + ./configure with the flake's flag set
#   smc-build       make -j$(nproc) (configures first if needed)
#   smc-check       make check (needs unprivileged user namespaces)
#   smc-compdb      bear -- make, for clangd / clang-tidy
#   smc-help        list commands and flake targets

{ ctx }:

let
  inherit (ctx) pkgs lib;

  # --prefix= and the default (in-tree) unit directory, as CI configures:
  # the dev build is run from the tree, never installed.
  configureLine = lib.escapeShellArgs (
    lib.filter (f: !(lib.hasPrefix "--sysconfdir" f)) ctx.configureFlags
  );

  smc-configure = pkgs.writeShellApplication {
    name = "smc-configure";
    text = ''
      top=$(git rev-parse --show-toplevel)
      cd "$top"
      ./autogen.sh
      ./configure --prefix= --with-systemd="$top/_units" ${configureLine} "$@"
    '';
  };

  smc-build = pkgs.writeShellApplication {
    name = "smc-build";
    runtimeInputs = [ smc-configure ];
    text = ''
      top=$(git rev-parse --show-toplevel)
      cd "$top"
      [ -f Makefile ] || smc-configure
      make -j"$(nproc)" "$@"
    '';
  };

  smc-check = pkgs.writeShellApplication {
    name = "smc-check";
    runtimeInputs = [ smc-build ];
    text = ''
      top=$(git rev-parse --show-toplevel)
      cd "$top"
      smc-build
      make -j"$(nproc)" check "$@" || { cat test/test-suite.log; exit 1; }
    '';
  };

  smc-compdb = pkgs.writeShellApplication {
    name = "smc-compdb";
    runtimeInputs = [
      smc-configure
      pkgs.bear
    ];
    text = ''
      top=$(git rev-parse --show-toplevel)
      cd "$top"
      [ -f Makefile ] || smc-configure
      make clean
      bear -- make -j"$(nproc)" "$@"
    '';
  };

  smc-help = pkgs.writeShellApplication {
    name = "smc-help";
    text = ''
      cat <<'HELP'
      SMCRoute dev shell (flake version ${ctx.version})

      Shell commands:
        smc-configure [args]   autogen + configure (flake flag set, extra args appended)
        smc-build [targets]    make -j$(nproc)
        smc-check              make check (needs unprivileged user namespaces)
        smc-compdb             bear -- make  -> compile_commands.json

      Flake targets:
        nix build .#smcroute                  smcrouted + smcroutectl
        nix build .#container                 OCI image; docker load < result
        nix build .#vm-test                   make check in a NixOS VM
        nix build .#analysis-quick            clang-tidy + cppcheck
        nix build .#analysis-standard         + flawfinder, scan-build, gcc warnings, coccinelle, shellcheck
        nix build .#analysis-deep             + gcc -fanalyzer, semgrep
        nix build .#analysis-max              + clang -Weverything, borrIR, hardening
        nix build .#analysis-<tool>           one tool (see nix/README.md)
        nix build .#analysis-sanitizers       make check under ASan+UBSan, in a VM
        nix build .#analysis-valgrind         make check under valgrind, in a VM
        nix build .#fuzz                      libFuzzer harnesses; ./result/bin/run-fuzzers
        nix build .#fuzz-run                  bounded fuzz run in the sandbox
        nix run .#fuzz-deep -- DIR            long fuzz run (FUZZ_TIME, default 4 h), resumable
        nix run .#fuzz-merge -- DIR           minimize the corpora of that run
        nix run .#fuzz-cov -- DIR [OUT]       llvm coverage of that run's corpora
        nix flake check                       nix lint + builds + fuzz replay + selftest
      HELP
    '';
  };
in
{
  packages = {
    inherit
      smc-configure
      smc-build
      smc-check
      smc-compdb
      smc-help
      ;
  };
  all = [
    smc-configure
    smc-build
    smc-check
    smc-compdb
    smc-help
  ];
}
