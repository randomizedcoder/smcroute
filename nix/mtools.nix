# nix/mtools.nix
#
# troglobit's mtools: msend, mreceive and mprobe, the multicast traffic
# generators the test suite drives (test/README.md asks for v3.3 or later).
# Not in nixpkgs, whose `mtools` is the unrelated MS-DOS disk utility.

{ pkgs }:

pkgs.stdenv.mkDerivation (finalAttrs: {
  pname = "troglobit-mtools";
  version = "3.3";

  src = pkgs.fetchFromGitHub {
    owner = "troglobit";
    repo = "mtools";
    rev = "v${finalAttrs.version}";
    hash = "sha256-hpx1IPSKB8Y/d2zstvfIIGJlv/rTHNq+A5TF0cY5Muc=";
  };

  makeFlags = [ "prefix=${placeholder "out"}" ];

  meta = {
    description = "Multicast send, receive and probe tools";
    homepage = "https://github.com/troglobit/mtools";
    license = pkgs.lib.licenses.bsd3;
    platforms = pkgs.lib.platforms.linux;
  };
})
