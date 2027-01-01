# hksv-bridge

Bridges ONVIF/RTSP cameras to Apple HomeKit, with HomeKit Secure Video.

Each camera becomes its own HomeKit accessory. The bridge talks to the cameras directly, with no
NVR, broker or Docker in between: give it a camera's address and login, and it finds the streams,
the snapshot URL and the motion events over ONVIF. Cameras without ONVIF work from their stream
URLs, and Xiongmai cameras (iCSee, XMEye) report motion over their own DVRIP protocol.

## Features

- **Live view** in the Home app, over SRTP, with the camera's audio as Opus if it has a
  microphone. It starts from the prebuffer when there is one, so the picture appears at once.
- **Snapshots** for the Home app's tiles and notifications: from the camera's snapshot URL, or
  taken from the video when it has none.
- **Motion sensor**, driven by the camera's own motion events: ONVIF, or DVRIP for Xiongmai
  cameras, held on for a configurable time after the last one. Smart detections count too
  (people, vehicles, intrusion, line crossing), and `motion_topics` picks which.
- **HomeKit Secure Video**: the last few seconds are kept in a prebuffer, and a recording sends
  that and what follows to the home hub, encoded the way the hub asks, with the camera's audio
  as AAC when Home's recording audio is on.
- **Camera on/off** from the Home app: turning the camera off ends live views and recordings and
  refuses snapshots.
- **Many cameras**, each with its own pairing, port and identity.
- **Hardware encoding** with Intel VAAPI (Quick Sync), or libx264 in software; or, with
  `transcode`, the camera's own H.264 passed through to live view and recordings, untouched
  (experimental).
- A **Nix flake** with a package and a hardened NixOS module.

The HomeKit side (pairing, the encrypted sessions, the accessory database, mDNS, the HomeKit Data
Stream) is the bridge's own, and so is live view's RTP and SRTP; ffmpeg transcodes.

## Requirements

- A camera sending H.264 or H.265: with ONVIF (Profile S for streams, events for motion), or
  any stream ffmpeg can read, with its URLs in the config and motion over DVRIP or none.
- `ffmpeg` with libx264 and AAC, or with VAAPI for an Intel GPU.
- A home hub (an Apple TV or HomePod) for HomeKit Secure Video and for viewing away from home.

## Configuration

Copy [`config.example.yml`](config.example.yml) to `/etc/hksv-bridge/config.yml` and fill in the
cameras. A minimal config:

```yaml
homekit:
  bind: "::"
  base_port: 51830
  stream_address: "[::]:51900"

ffmpeg:
  hwaccel: none   # or vaapi

cameras:
  - front:
      address: 192.168.1.20
      username: admin
      password: change-me
```

The file holds the cameras' passwords: keep it readable by root (or the service) alone.

A setup code is generated on first start and logged, unless `homekit.setup_code` sets one.
Pairing keys and other state live in the state directory, which defaults to systemd's
`STATE_DIRECTORY`, then `state_dir` in the config, then `$XDG_STATE_HOME/hksv-bridge`.

## Running

```sh
hksv-bridge --config /etc/hksv-bridge/config.yml [--state-dir DIR]
```

`--config` can also come from `HKSV_BRIDGE_CONFIG` and `--state-dir` from
`HKSV_BRIDGE_STATE_DIR`. Logging follows `RUST_LOG` (default `info`).

### Firewall

Open these to the devices running Home:

| Port                        | Protocol | For                                     |
|-----------------------------|----------|-----------------------------------------|
| 51830 onwards, one a camera | TCP      | HomeKit (`homekit.base_port`)           |
| 51900                       | TCP, UDP | HomeKit Secure Video, live view's RTCP  |
| 5353                        | UDP      | mDNS, so Home can find the cameras      |

### NixOS

```nix
{
  inputs.hksv-bridge.url = "github:pete-woods/hksv-bridge";

  outputs = { nixpkgs, hksv-bridge, ... }: {
    nixosConfigurations.example = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        hksv-bridge.nixosModules.default
        {
          services.hksv-bridge = {
            enable = true;
            configFile = "/etc/hksv-bridge/config.yml";
            openFirewall = true;
            vaapi.enable = true;
          };
        }
      ];
    };
  };
}
```

| Option          | Default          | Meaning                                                      |
|-----------------|------------------|--------------------------------------------------------------|
| `enable`        | `false`          | Run the bridge.                                              |
| `package`       | the flake's      | The package to run.                                          |
| `configFile`    |                  | The config, a path on the host (never in the Nix store).    |
| `openFirewall`  | `false`          | Open the HomeKit ports, the stream port and mDNS.            |
| `hapPorts`      | `51830`–`51839`  | The HomeKit port range to open.                              |
| `streamPort`    | `51900`          | The port of `stream_address`, opened for TCP and UDP.        |
| `vaapi.enable`  | `false`          | Install the iHD driver and give the service the GPU.         |

The service runs as a dynamic user, reads the config as a systemd credential, and keeps its
state in `/var/lib/hksv-bridge`.

## Adding a camera to Home

In the Home app choose *Add Accessory*, then *More options…*; the camera shows up by its name.
Enter the setup code from the config or the log.

Home decides what a camera can do when it is added. After an update that gives the cameras a new
capability (recording, a microphone, ...), remove the camera from Home and add it again to see
it.

## Development

```sh
cargo build
cargo fmt --check && cargo clippy --all-targets -- -D warnings
cargo test
```

The acceptance tests run the real binary against a fake ONVIF camera and an independent fake
HomeKit controller; they need `ffmpeg` with libx264, libx265 and AAC on `PATH`. `nix develop` gives a
shell with everything.

## Licence

Apache-2.0: see [LICENSE](LICENSE).

Inspired by [hksv-rtsp-bridge](https://github.com/Im-Fran/hksv-rtsp-bridge). No code is taken
from it.
