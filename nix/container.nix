# nix/container.nix
#
# OCI image with smcrouted and smcroutectl.
#
# Build: nix build .#container
# Load:  docker load < result
# Run:   docker run -d --name smcroute --network host \
#          --cap-add NET_ADMIN --cap-add NET_RAW \
#          -v /path/to/smcroute.conf:/etc/smcroute.conf:ro smcroute:latest
# Ctl:   docker exec smcroute smcroutectl show routes
#
# smcrouted programs the kernel's multicast routing table of the network
# namespace it runs in, so it wants the host's namespace (or the one of the
# interfaces it routes between) and CAP_NET_ADMIN. It starts as root, as
# the MRT_INIT socket option requires; add `-p nobody` to the command to
# drop to an unprivileged user after initialisation.
#
# Arguments:
#   smcroute   the build to ship; the flake passes the slim variant (no
#              libsystemd), whose closure is glibc + libcap.
#
# Returns:
#   image   the image tarball
#   smoke   check: the unpacked image runs smcrouted -v and accepts its
#           own /etc/smcroute.conf

{ pkgs, smcroute }:

let
  # NSS files, for `-p nobody` and for the IPC socket's group.
  passwd = pkgs.writeTextDir "etc/passwd" ''
    root:x:0:0:root:/root:/bin/sh
    nobody:x:65534:65534:nobody:/var/empty:/bin/false
  '';
  group = pkgs.writeTextDir "etc/group" ''
    root:x:0:
    nogroup:x:65534:
  '';

  defaultConf = pkgs.writeText "smcroute.conf" ''
    # smcroute.conf for the container image: no interfaces, no routes.
    # See ${smcroute}/share/doc/smcroute/smcroute.conf for the syntax.
  '';

  image = pkgs.dockerTools.buildLayeredImage {
    name = "smcroute";
    tag = "latest";

    contents = [
      smcroute
      passwd
      group
    ];

    # The tree's sample smcroute.conf has live example routes, so the image
    # gets an empty one: the daemon starts idle until a real file is
    # mounted over it, or snippets are mounted into /etc/smcroute.d.
    extraCommands = ''
      mkdir -p etc/smcroute.d run var/empty tmp
      chmod 1777 tmp
      cp ${defaultConf} etc/smcroute.conf
    '';

    config = {
      Entrypoint = [ "${smcroute}/bin/smcrouted" ];
      Cmd = [
        "-n"
        "-N"
        "-l"
        "info"
      ];
      Env = [ "PATH=/bin" ];
      Labels = {
        "org.opencontainers.image.title" = "smcroute";
        "org.opencontainers.image.version" = smcroute.version;
        "org.opencontainers.image.source" = "https://github.com/troglobit/smcroute";
        "org.opencontainers.image.licenses" = "GPL-2.0-or-later";
      };
    };
  };

  # Unpack every layer into one root and run the binaries inside it, in a
  # user namespace, with nothing of the build environment visible.
  smoke =
    pkgs.runCommand "smcroute-container-smoke"
      {
        nativeBuildInputs = [
          pkgs.jq
          pkgs.bubblewrap
        ];
      }
      ''
        mkdir image root
        tar -xf ${image} -C image
        for layer in $(jq -r '.[0].Layers[]' image/manifest.json); do
          tar -xf "image/$layer" -C root
        done
        chmod -R u+w root

        entry=$(jq -r '.[0].Config' image/manifest.json | xargs -I{} jq -r '.config.Entrypoint[0]' image/{})
        run() { bwrap --bind root / --proc /proc --dev /dev --unshare-all "$@"; }

        {
          echo "entrypoint: $entry"
          run "$entry" -v
          run "$entry" -F /etc/smcroute.conf -l debug
          run /bin/smcroutectl -v
          echo "image size: $(stat -c %s ${image}) bytes"
        } 2>&1 | tee result.txt
        grep -q "SMCRoute v${smcroute.version}" result.txt
        mkdir -p $out
        cp result.txt $out/
      '';
in
{
  inherit image smoke;
}
