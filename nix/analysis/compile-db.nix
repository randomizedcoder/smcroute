# nix/analysis/compile-db.nix
#
# Self-contained compilation database for the static analysers.
#
# SMCRoute is autotools, so there is no CMake export: we configure and run
# a full `bear -- make`. The output is the configured, built source tree
# minus object files, with compile_commands.json rewritten from the sandbox
# path to $out so every 'file'/'directory'/-I resolves.
#
# The tree sits at $out root so triage's /nix/store/<hash>-<name>/ stripping
# yields repo-relative paths (src/conf.c).
#
# Only the default configuration is recorded (Linux, every feature on):
# src/ifevent_stub.c and the BSD branches are not analysed.

{ ctx, src }:

let
  inherit (ctx) pkgs mkAnalysisDrv configureSmc;
in
mkAnalysisDrv {
  name = "compile-db";
  inherit src;
  extraNativeBuildInputs = [
    pkgs.bear
    pkgs.jq
  ];

  buildPhase = ''
    runHook preBuild
    srcTop="$PWD"
    ${configureSmc [ ]}
    bear --output "$srcTop/compile_commands.json" -- make -j"$NIX_BUILD_CORES"
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    find . \( -name '*.o' -o -name '*.a' \) -delete
    rm -f src/smcrouted src/smcroutectl
    mkdir -p "$out"
    cp -r . "$out/"
    # bear records the nix cc-wrapper; analysers want the real paths only.
    # Relocate to $out and make every "file" absolute and normalised (bear
    # records them relative to "directory", lib/ as ../lib/x.c), so runners
    # can filter on path prefixes.
    # The wrapper also adds the buildInputs' include directories behind
    # the build system's back (NIX_CFLAGS_COMPILE); spell them out, or the
    # analysers cannot find <sys/capability.h>.
    # shellcheck disable=SC2086
    inc=$(printf '%s\n' $NIX_CFLAGS_COMPILE | grep -A1 '^-isystem$' | grep -v '^--$' | jq -R . | jq -sc .)
    sed "s|$srcTop|$out|g" compile_commands.json \
      | jq --argjson inc "$inc" \
           'map(.file = (if (.file | startswith("/")) then .file else .directory + "/" + .file end)
                | .file |= gsub("/[^/]+/\\.\\./"; "/")
                | .arguments = (.arguments[:1] + $inc + .arguments[1:]))' \
      > "$out/compile_commands.json"
    echo "compile_commands.json entries: $(jq length "$out/compile_commands.json")"
    runHook postInstall
  '';
}
