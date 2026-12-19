# nix/lib.nix
#
# Shared build context for the SMCRoute flake. Built once in flake.nix and
# threaded (as `ctx`) into the build, dev shell, and analysis modules.
#
# Fields:
#   pkgs, lib          the flake's per-system inputs, passed through
#   packages           dependency / tool sets (nix/packages.nix)
#   version            parsed from AC_INIT in configure.ac
#   configureFlags     the shared ./configure flag list
#   configureSmc       shell snippet: autogen + configure with extra flags
#   scrubStore         sed program stripping /nix/store/<hash>-<name>/
#   mkAnalysisDrv      base derivation for the autotools analysis builds
#
# Usage:
#   ctx = import ./nix/lib.nix { inherit pkgs lib; src = ./.; };

{
  pkgs,
  lib,
  src,
}:

let
  packages = import ./packages.nix { inherit pkgs; };

  # AC_INIT([SMCRoute], [3.0.0-dev], [...]) -> "3.0.0-dev"
  version =
    let
      lines = lib.splitString "\n" (builtins.readFile (src + "/configure.ac"));
      acInit = lib.findFirst (l: lib.hasPrefix "AC_INIT(" l) "" lines;
      m = builtins.match "AC_INIT[(][[]SMCRoute[]], [[]([^]]+)[]].*" acInit;
    in
    if m == null then "0.0.0" else builtins.head m;

  # Feature set used by every build: everything on (IPv6, mrdisc, proxy,
  # libcap, libsystemd), the compiled-in paths of a distribution package.
  # The unit directory is given explicitly: the default asks pkg-config,
  # which answers with a path inside systemd's own store directory.
  configureFlags = [
    "--sysconfdir=/etc"
    "--localstatedir=/var"
    "--runstatedir=/run"
    "--with-libcap"
    "--disable-silent-rules"
  ];

  # Bootstrap + configure in the current directory. `extra` is a list of
  # additional configure arguments (e.g. CFLAGS=..., CC=clang). The unit
  # files land in ./_units, never installed by the analysis builds.
  configureSmc = extra: ''
    patchShebangs .
    ./autogen.sh
    ./configure --prefix=/usr --with-systemd="$PWD/_units" ${
      lib.escapeShellArgs (configureFlags ++ extra)
    }
  '';

  scrubStore = ''sed 's|/nix/store/[a-z0-9]\{32\}-[^/]*/||g' '';

  # Base derivation for the analysis builds: shared inputs, no install,
  # no fixup. Callers supply buildPhase / installPhase.
  mkAnalysisDrv =
    {
      name,
      extraNativeBuildInputs ? [ ],
      stdenv ? pkgs.stdenv,
      ...
    }@args:
    stdenv.mkDerivation (
      {
        pname = "smcroute-analysis-${name}";
        inherit version src;
        nativeBuildInputs = packages.nativeBuildInputs ++ extraNativeBuildInputs;
        inherit (packages) buildInputs;
        dontConfigure = true;
        dontFixup = true;
        doCheck = false;
        enableParallelBuilding = true;
      }
      // (removeAttrs args [
        "name"
        "extraNativeBuildInputs"
        "stdenv"
      ])
    );
in
{
  inherit
    pkgs
    lib
    packages
    version
    configureFlags
    configureSmc
    scrubStore
    mkAnalysisDrv
    ;
}
