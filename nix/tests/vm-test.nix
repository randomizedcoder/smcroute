# nix/tests/vm-test.nix
#
# The test suite (`make check`) in a NixOS VM, the way CI runs it: as an
# unprivileged user, each test entering its own user, mount and network
# namespaces with `unshare -mrun --map-auto`. The build sandbox has neither
# the namespaces nor the kernel's multicast routing, which is why the
# package itself does not run the tests.
#
# The tree is configured and compiled in an ordinary derivation (testTree)
# and copied into the VM with its timestamps, so `make check` there finds
# everything up to date and only runs the tests.
#
# Arguments:
#   ctx      shared context (nix/lib.nix)
#   mtools   troglobit's mtools (nix/mtools.nix)
#
# Returns:
#   mk        { name, cflags, ldflags, env, preCheck } -> VM run. The
#             sanitizer and valgrind runs (nix/analysis/dynamic.nix) are
#             built with it.
#   run       the plain run. Succeeds whatever the tests did, so that the
#             logs of a failing run can be read.
#   check     fails, with test-suite.log, unless `run` passed
#
# Each run leaves in $out: test/ (the per-test .log and .trs files and
# test-suite.log) and collect/ (make's exit status in make-check.rc, and
# whatever the run wrote to /tmp/collect).
#
# Usage:
#   nix build .#vm-test && cat result/test/test-suite.log
#   nix build .#vm-test.driverInteractive && ./result/bin/nixos-test-driver

{
  ctx,
  mtools,
}:

let
  inherit (ctx) pkgs lib packages;

  mk =
    {
      name,
      cflags ? "-g -O2",
      ldflags ? "",
      # Shell lines exported before `make check`.
      env ? "",
      # Shell run in the built tree, before `make check`.
      preCheck ? "",
    }:
    let
      # The configured and built tree, test programs included. --prefix= as
      # in CI: the tests run the binaries from the tree.
      testTree = ctx.mkAnalysisDrv {
        name = "test-tree-${name}";
        hardeningDisable = [ "fortify" ];
        buildPhase = ''
          runHook preBuild
          patchShebangs .
          ./autogen.sh
          ./configure --prefix= --with-systemd="$PWD/_units" \
            CFLAGS=${lib.escapeShellArg cflags} LDFLAGS=${lib.escapeShellArg ldflags}
          make -j"$NIX_BUILD_CORES"
          # Build every Automake check program while a compiler is available.
          # The VM runs the tests and checks their runtime dependencies.
          make -C test check TESTS= check_SCRIPTS=
          runHook postBuild
        '';
        installPhase = ''
          mkdir -p $out
          cp -a . $out/
        '';
      };

      # Everything the tester does, as one script: easier to read in the
      # log than Python-quoted shell.
      runner = pkgs.writeShellScript "smcroute-vm-check" ''
        set -x
        # From the store, not /run/current-system: rundir.sh mounts a tmpfs
        # on RUNSTATEDIR, and /var/run is /run on NixOS.
        export PATH=${
          lib.makeBinPath (
            packages.testTools
            ++ [
              mtools
              pkgs.gnumake
              pkgs.lsb-release
              pkgs.coreutils
              pkgs.gnugrep
              pkgs.gnused
              pkgs.findutils
              pkgs.diffutils
            ]
          )
        }:/run/wrappers/bin
        cp -a ${testTree} ~/smcroute
        chmod -R u+w ~/smcroute
        cd ~/smcroute
        ${preCheck}
        ${env}
        make -j"$(nproc)" check
        echo "$?" > /tmp/collect/make-check.rc
        exit 0
      '';
    in
    pkgs.testers.runNixOSTest {
      name = "smcroute-${name}";

      nodes.machine = _: {
        virtualisation = {
          memorySize = 4096;
          cores = 8;
          diskSize = 4096;
        };

        boot.kernelModules = [
          "ip_gre"
          "ipip"
          "dummy"
          "veth"
          "bridge"
          "8021q"
        ];

        # `unshare --map-auto` maps the user's subordinate ID range.
        users.users.tester = {
          isNormalUser = true;
          autoSubUidGidRange = true;
        };

        # The daemons log at debug level through syslog; forwarding all of
        # it to the serial console (the test framework's default) blocks
        # them long enough to fail the timing of joinlen.sh.
        services.journald.settings.Journal.MaxLevelConsole = lib.mkForce "notice";

        # World-writable, so a daemon that dropped to nobody can still
        # leave its sanitizer or valgrind log.
        systemd.tmpfiles.rules = [ "d /tmp/collect 1777 root root -" ];
      };

      testScript = ''
        machine.wait_for_unit("multi-user.target")
        machine.succeed("su - tester -c ${runner} >&2")
        machine.copy_from_machine("/home/tester/smcroute/test", "")
        machine.copy_from_machine("/tmp/collect", "")
        print(machine.succeed("grep -E '^# [A-Z]+:' /home/tester/smcroute/test/test-suite.log"))
      '';
    };

  run = mk { name = "vm-test"; };

  check = pkgs.runCommand "smcroute-vm-test-check" { } ''
    if [ "$(cat ${run}/collect/make-check.rc)" != 0 ]; then
      cat ${run}/test/test-suite.log
      echo "make check failed in the VM, see ${run}/test" >&2
      exit 1
    fi
    grep -E '^# [A-Z]+:' ${run}/test/test-suite.log | tee $out
  '';
in
{
  inherit mk run check;
}
