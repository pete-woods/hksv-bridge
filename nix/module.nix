self:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.hksv-bridge;
  inherit (lib) mkEnableOption mkIf mkOption types;
in
{
  options.services.hksv-bridge = {
    enable = mkEnableOption "the HomeKit camera bridge";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "hksv-bridge.packages.\${system}.default";
      description = "The hksv-bridge package.";
    };

    configFile = mkOption {
      type = types.str;
      example = "/etc/hksv-bridge/config.yml";
      description = ''
        The bridge's config file (see config.example.yml). It holds the cameras' passwords, so it
        is a path on the host, read by root and handed to the service as a systemd credential,
        and never copied into the world-readable Nix store.
      '';
    };

    openFirewall = mkOption {
      type = types.bool;
      default = false;
      description = "Open the HomeKit ports, the stream port and mDNS in the firewall.";
    };

    hapPorts = mkOption {
      type = types.submodule {
        options = {
          from = mkOption {
            type = types.port;
            default = 51830;
          };
          to = mkOption {
            type = types.port;
            default = 51839;
          };
        };
      };
      default = { };
      description = "The cameras' HomeKit ports to open: `homekit.base_port` onwards, one per camera.";
    };

    streamPort = mkOption {
      type = types.port;
      default = 51900;
      description = "The port of `homekit.stream_address`, to open for UDP and TCP.";
    };

    vaapi.enable = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Set up Intel VAAPI (Quick Sync) for ffmpeg: the iHD driver, and access to the GPU. Set
        `ffmpeg.hwaccel: vaapi` in the config file to use it.
      '';
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = !(lib.hasPrefix builtins.storeDir cfg.configFile);
        message = "services.hksv-bridge.configFile holds passwords: give a path outside the Nix store, as a string.";
      }
    ];

    hardware.graphics = mkIf cfg.vaapi.enable {
      enable = true;
      extraPackages = [ pkgs.intel-media-driver ];
    };

    systemd.services.hksv-bridge = {
      description = "HomeKit camera bridge";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      environment = {
        RUST_LOG = "info";
      }
      // lib.optionalAttrs cfg.vaapi.enable { LIBVA_DRIVER_NAME = "iHD"; };

      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} --config %d/config.yml";
        LoadCredential = "config.yml:${cfg.configFile}";
        Restart = "on-failure";
        RestartSec = 5;

        DynamicUser = true;
        StateDirectory = "hksv-bridge";
        StateDirectoryMode = "0700";
        UMask = "0077";
        SupplementaryGroups = lib.optionals cfg.vaapi.enable [
          "render"
          "video"
        ];

        # ffmpeg's arguments carry the cameras' logins and the streams' SRTP keys: keep other
        # users from reading them in /proc.
        ProtectProc = "invisible";
        ProcSubset = "pid";
        DevicePolicy = "closed";
        DeviceAllow = lib.optionals cfg.vaapi.enable [ "char-drm rw" ];
        CapabilityBoundingSet = "";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectClock = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectControlGroups = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
          "AF_NETLINK"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" ];
      };
    };

    networking.firewall = mkIf cfg.openFirewall {
      allowedTCPPortRanges = [ cfg.hapPorts ];
      allowedTCPPorts = [ cfg.streamPort ];
      allowedUDPPorts = [
        cfg.streamPort
        5353
      ];
    };
  };
}
