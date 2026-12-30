{
  lib,
  rustPlatform,
  makeWrapper,
  ffmpeg,
}:

let
  cargo = lib.importTOML ../Cargo.toml;
in
rustPlatform.buildRustPackage {
  pname = cargo.package.name;
  inherit (cargo.package) version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../src
      ../tests
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [ makeWrapper ];
  # The acceptance tests run the binary against fakes, and make their test video with ffmpeg.
  nativeCheckInputs = [ ffmpeg ];

  # ffmpeg comes with the bridge, so the config's default `ffmpeg.path` finds it.
  postInstall = ''
    wrapProgram $out/bin/hksv-bridge --prefix PATH : ${lib.makeBinPath [ ffmpeg ]}
  '';

  meta = {
    description = "Bridges ONVIF/RTSP cameras to HomeKit, with HomeKit Secure Video";
    homepage = "https://github.com/pete-woods/hksv-bridge";
    license = lib.licenses.asl20;
    mainProgram = "hksv-bridge";
  };
}
