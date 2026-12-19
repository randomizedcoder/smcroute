# nix/variants.nix
#
# SMCRoute under other compilers, another libc, and with each optional
# feature switched off. The compilation database (nix/analysis) only sees
# the default configuration; these builds at least compile the other side
# of every #ifdef, so a change that breaks one of them fails
# `nix flake check`.
#
#   clang       clang instead of gcc
#   slim        no libsystemd, so the closure is glibc + libcap (the
#               container image)
#   static      musl, fully static. Does not compile yet: <linux/in6.h>
#               clashes with musl's <netinet/in.h> in ifevent_nl.c, and
#               musl has no setsourcefilter() (kern.c). Kept as a package
#               to reproduce that, left out of `nix flake check`.
#   minimal     no IPv6, mrdisc, proxy, libcap or libsystemd
#   no-<x>      one feature off at a time

{ ctx, src }:

let
  inherit (ctx) pkgs;
  mk = args: import ./derivation.nix ({ inherit ctx src; } // args);
  noCap = [ pkgs.systemd ];
in
{
  clang = mk {
    stdenv = pkgs.clangStdenv;
    pnameSuffix = "-clang";
  };

  slim = mk {
    buildInputs = [ pkgs.libcap ];
    extraConfigureFlags = [ "--with-systemd=no" ];
    pnameSuffix = "-slim";
  };

  static = mk {
    inherit (pkgs.pkgsStatic) stdenv;
    buildInputs = [ pkgs.pkgsStatic.libcap ];
    extraConfigureFlags = [ "--with-systemd=no" ];
    pnameSuffix = "-static";
  };

  minimal = mk {
    buildInputs = [ ];
    extraConfigureFlags = [
      "--disable-ipv6"
      "--disable-mrdisc"
      "--disable-proxy"
      "--without-libcap"
      "--with-systemd=no"
    ];
    pnameSuffix = "-minimal";
  };

  no-ipv6 = mk {
    extraConfigureFlags = [ "--disable-ipv6" ];
    pnameSuffix = "-no-ipv6";
  };

  no-mrdisc = mk {
    extraConfigureFlags = [ "--disable-mrdisc" ];
    pnameSuffix = "-no-mrdisc";
  };

  no-proxy = mk {
    extraConfigureFlags = [ "--disable-proxy" ];
    pnameSuffix = "-no-proxy";
  };

  no-libcap = mk {
    buildInputs = noCap;
    extraConfigureFlags = [ "--without-libcap" ];
    pnameSuffix = "-no-libcap";
  };
}
