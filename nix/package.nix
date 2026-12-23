{ lib, buildGoModule }:

buildGoModule (finalAttrs: {
  pname = "geoip-nft";
  version = "0.1.0-rc3";

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../go.mod
      ../go.sum
      ../contrib
      (lib.fileset.fileFilter (file: file.hasExt "go") ../.)
    ];
  };
  vendorHash = "sha256-pbA/AlBz3cQYRTMnQ/qBPcinYOKokrBLNhkbRTq54gE=";

  env.CGO_ENABLED = 0;
  ldflags = [
    "-s"
    "-X main.version=${finalAttrs.version}"
  ];

  # The module uses these units too, so that both ways to install the tool run
  # it with the same limits.
  postInstall = ''
    install -Dm644 -t $out/lib/systemd/system contrib/systemd/*
    substituteInPlace $out/lib/systemd/system/*.service \
      --replace-quiet /usr/local/bin/geoip-nft $out/bin/geoip-nft
  '';

  meta = {
    description = "Keep nftables maps from address to country up to date";
    homepage = "https://github.com/rungekutta1942/geoip-nft";
    license = lib.licenses.mit;
    mainProgram = "geoip-nft";
    platforms = lib.platforms.linux;
  };
})
