# nix/derivation.nix
#
# Hermetic SMCRoute build from the working tree.
#
# Arguments:
#   ctx                  shared context (nix/lib.nix)
#   src                  source tree (the flake root)
#   stdenv               override to build with clang or musl
#   buildInputs          override to drop libcap / libsystemd
#   sanitizers           subset of [ "address" "undefined" ]; goes into
#                        CFLAGS/LDFLAGS as -fsanitize=...
#   extraConfigureFlags  appended to the shared flag list
#   extraCFlags          appended to CFLAGS
#   pnameSuffix          distinguishes the variants in the store
#
# `make check` is not run here: the tests need network namespaces and the
# kernel's multicast routing, which the build sandbox does not have. They
# run in a VM instead (nix/tests/vm-test.nix).
#
# Usage:
#   nix build .#smcroute && ./result/bin/smcrouted -v

{
  ctx,
  src,
  stdenv ? ctx.pkgs.stdenv,
  buildInputs ? ctx.packages.buildInputs,
  sanitizers ? [ ],
  extraConfigureFlags ? [ ],
  extraCFlags ? [ ],
  pnameSuffix ? "",
}:

let
  inherit (ctx) lib packages;
  sanFlags = lib.optionals (sanitizers != [ ]) [
    "-fsanitize=${lib.concatStringsSep "," sanitizers}"
    "-fno-omit-frame-pointer"
    "-fno-sanitize-recover=undefined"
  ];
  cflags = [
    "-g"
    "-O2"
  ]
  ++ sanFlags
  ++ extraCFlags;
in
stdenv.mkDerivation {
  pname = "smcroute${pnameSuffix}";
  inherit (ctx) version;
  inherit src buildInputs;

  inherit (packages) nativeBuildInputs;

  configureFlags =
    ctx.configureFlags
    ++ [
      "--sbindir=${placeholder "out"}/bin"
      "--with-systemd=${placeholder "out"}/lib/systemd/system"
    ]
    ++ extraConfigureFlags;

  # Through the environment: a configureFlags entry is split on spaces.
  env = {
    CFLAGS = lib.concatStringsSep " " cflags;
  }
  // lib.optionalAttrs (sanitizers != [ ]) {
    LDFLAGS = lib.concatStringsSep " " sanFlags;
  };

  preConfigure = ''
    patchShebangs .
    ./autogen.sh
  '';

  doCheck = false;
  enableParallelBuilding = true;
  # ASan needs its own allocator interposition; fortify fights it.
  hardeningDisable = lib.optionals (sanitizers != [ ]) [ "fortify" ];
  dontStrip = sanitizers != [ ];

  meta = {
    description = "Static multicast routing daemon (built from this tree)";
    homepage = "https://troglobit.com/smcroute.html";
    license = lib.licenses.gpl2Plus;
    platforms = lib.platforms.linux;
    mainProgram = "smcrouted";
  };
}
