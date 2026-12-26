{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.geoip-nft;
  toml = pkgs.formats.toml { };
  unchecked = toml.generate "geoip-nft.toml" cfg.settings;

  # A mistake in the settings fails the build, not the service.
  configFile = pkgs.runCommand "geoip-nft.toml" { } ''
    ${lib.getExe cfg.package} check -config ${unchecked}
    cp ${unchecked} $out
  '';

  droplist = cfg.settings.droplist or { } ? source;
in
{
  options.services.geoip-nft = {
    enable = lib.mkEnableOption "nftables maps from address to country";
    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalMD "the package of this repository";
      description = "The geoip-nft package.";
    };
    settings = lib.mkOption {
      inherit (toml) type;
      default = { };
      example.countries = [
        "AQ"
        "NO"
      ];
      description = "The configuration file; see example.toml.";
    };
    definesFile = lib.mkOption {
      type = lib.types.path;
      readOnly = true;
      default = pkgs.runCommand "geoip-nft-defines.nft" { } ''
        ${lib.getExe cfg.package} defines -config ${configFile} > $out
      '';
      defaultText = lib.literalMD "generated from `settings`";
      description = "File to include in the ruleset. It defines a name for every country, such as `$NO`.";
    };
    startAt = lib.mkOption {
      type = lib.types.str;
      default = "weekly";
      description = "When to fetch, as a systemd calendar expression.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.etc."geoip-nft.toml".source = configFile;
    environment.systemPackages = [ cfg.package ];
    systemd.packages = [ cfg.package ];

    systemd.services.geoip-nft-fetch.serviceConfig.ExecStartPost = [
      "" # Replace the path that only exists on other distributions.
      "+-${config.systemd.package}/bin/systemctl restart geoip-nft-load.service"
    ];
    systemd.services.geoip-nft-accept-change.serviceConfig.ExecStartPost = [
      ""
      "+-${config.systemd.package}/bin/systemctl restart geoip-nft-load.service"
    ];

    systemd.services.geoip-nft-load = {
      wantedBy = [
        "multi-user.target"
        "nftables.service"
      ];
      path = [ pkgs.nftables ];
      restartTriggers = [ configFile ];
      serviceConfig.ReadWritePaths = lib.optional (cfg.settings ? metrics_file) (
        dirOf cfg.settings.metrics_file
      );
    };

    systemd.timers.geoip-nft-fetch = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = [
          ""
          cfg.startAt
        ];
      };
    };

    # Gives a new machine its data at once. It has to be a timer of its own,
    # because the random delay of the weekly timer would apply here too.
    systemd.timers.geoip-nft-first-fetch = {
      description = "Fetch address ranges by country when there are none yet";
      wantedBy = [ "timers.target" ];
      unitConfig.ConditionPathExists = "!/var/lib/geoip-nft/ranges.csv";
      timerConfig = {
        OnActiveSec = "10s";
        AccuracySec = "1s";
        Unit = "geoip-nft-fetch.service";
      };
    };

    systemd.services.geoip-nft-fetch-droplist = lib.mkIf droplist {
      serviceConfig.ExecStartPost = [
        ""
        "+-${config.systemd.package}/bin/systemctl restart geoip-nft-load-droplist.service"
      ];
    };

    systemd.services.geoip-nft-load-droplist = lib.mkIf droplist {
      wantedBy = [
        "multi-user.target"
        "nftables.service"
      ];
      path = [ pkgs.nftables ];
      restartTriggers = [ configFile ];
      serviceConfig.ReadWritePaths = lib.optional (cfg.settings.droplist ? metrics_file) (
        dirOf cfg.settings.droplist.metrics_file
      );
    };

    systemd.timers.geoip-nft-fetch-droplist = lib.mkIf droplist { wantedBy = [ "timers.target" ]; };

    systemd.timers.geoip-nft-first-fetch-droplist = lib.mkIf droplist {
      description = "Fetch the list of networks to block when there is none yet";
      wantedBy = [ "timers.target" ];
      unitConfig.ConditionPathExists = "!/var/lib/geoip-nft/droplist.txt";
      timerConfig = {
        OnActiveSec = "10s";
        AccuracySec = "1s";
        Unit = "geoip-nft-fetch-droplist.service";
      };
    };
  };
}
