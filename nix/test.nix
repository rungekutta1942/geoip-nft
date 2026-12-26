# Runs the module on a machine that takes a local web server for DB-IP, so the
# real units run with their real limits: download, load, reload and rejection.
{
  testers,
  runCommand,
  writeText,
  openssl,
  module,
}:

let
  host = "download.db-ip.com";
  dropHost = "www.spamhaus.org";

  certificate = runCommand "certificate" { nativeBuildInputs = [ openssl ]; } ''
    mkdir $out
    openssl req -x509 -newkey rsa:3072 -nodes -days 36500 -subj /CN=${host} \
      -addext subjectAltName=DNS:${host},DNS:${dropHost} -keyout $out/key.pem -out $out/cert.pem
  '';

  # Norway (578) has 1.0.0.0/8 and 2001:db8::/32.
  world = writeText "world.csv" ''
    0.0.0.0,0.255.255.255,ZZ
    1.0.0.0,1.255.255.255,NO
    2.0.0.0,255.255.255.255,ZZ
    ::,2001:db7:ffff:ffff:ffff:ffff:ffff:ffff,ZZ
    2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,NO
    2001:db9::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ZZ
  '';

  drop4 = writeText "drop_v4.json" ''
    {"cidr":"198.51.100.0/24","sblid":"SBL1","rir":"arin"}
    {"cidr":"203.0.113.0/24","sblid":"SBL2","rir":"arin"}
    {"type":"metadata","timestamp":1774915200,"size":1,"records":2,"copyright":"(c) Example","terms":"https://example.com/"}
  '';
  drop6 = writeText "drop_v6.json" ''
    {"cidr":"2001:db8:bad::/48","sblid":"SBL3","rir":"ripencc"}
    {"type":"metadata","timestamp":1774915200,"size":1,"records":1,"copyright":"(c) Example","terms":"https://example.com/"}
  '';
in
testers.runNixOSTest {
  name = "geoip-nft";

  nodes.machine = { config, ... }: {
    imports = [ module ];

    services.geoip-nft = {
      enable = true;
      settings = {
        countries = [ "NO" ];
        metrics_file = "/var/lib/metrics/geoip-nft.prom";
        droplist = {
          source = "spamhaus-drop";
          exclude = [ "203.0.113.0/25" ];
          metrics_file = "/var/lib/metrics/geoip-nft-droplist.prom";
        };
      };
    };
    # The test starts each later fetch itself.
    systemd.timers.geoip-nft-fetch.enable = false;
    systemd.timers.geoip-nft-fetch-droplist.enable = false;
    systemd.tmpfiles.rules = [
      "d /var/lib/metrics"
      "C /srv/world.csv.gz - - - - ${runCommand "world.csv.gz" { } "gzip < ${world} > $out"}"
      "C /srv/drop/drop_v4.json 0644 - - - ${drop4}"
      "C /srv/drop/drop_v6.json 0644 - - - ${drop6}"
    ];

    networking.nftables.enable = true;
    networking.nftables.ruleset = ''
      include "${config.services.geoip-nft.definesFile}"
      table inet filter {
        map geoip4 { type ipv4_addr : mark; flags interval; }
        map geoip6 { type ipv6_addr : mark; flags interval; }
        set droplist4 { type ipv4_addr; flags interval; }
        set droplist6 { type ipv6_addr; flags interval; }
        chain input {
          type filter hook input priority filter;
          meta mark set ip saddr map @geoip4
          meta mark $NO counter drop
        }
      }
    '';

    networking.hosts."127.0.0.1" = [
      host
      dropHost
    ];
    security.pki.certificateFiles = [ "${certificate}/cert.pem" ];
    services.nginx = {
      enable = true;
      virtualHosts.${host} = {
        onlySSL = true;
        sslCertificate = "${certificate}/cert.pem";
        sslCertificateKey = "${certificate}/key.pem";
        root = "/srv";
        locations."/free/".extraConfig = "rewrite ^ /world.csv.gz break;";
      };
      virtualHosts.${dropHost} = {
        onlySSL = true;
        sslCertificate = "${certificate}/cert.pem";
        sslCertificateKey = "${certificate}/key.pem";
        root = "/srv";
      };
    };
  };

  testScript = ''
    def publish(edit):
        machine.succeed(f"sed '{edit}' ${world} | gzip > /srv/world.csv.gz")

    def assert_loaded(ipv4):
        machine.succeed(f"nft list map inet filter geoip4 | grep -F '{ipv4} : 0x00000242'")
        machine.succeed("nft list map inet filter geoip6 | grep -F '2001:db8::/32 : 0x00000242'")

    def assert_droplist(*networks):
        for network in networks:
            name = "droplist6" if ":" in network else "droplist4"
            machine.succeed(f"nft list set inet filter {name} | grep -wF '{network}'")

    machine.wait_for_unit("nginx.service")
    machine.wait_for_unit("multi-user.target")

    with subtest("the ruleset can name a country"):
        machine.succeed("nft list chain inet filter input | grep 'meta mark 0x00000242 .* drop'")

    with subtest("a new machine fetches by itself and fills the maps"):
        machine.wait_until_succeeds("systemctl is-active geoip-nft-load.service", timeout=60)
        assert_loaded("1.0.0.0/8")
        machine.succeed("grep -F 'geoip_nft_ranges{country=\"NO\",family=\"ipv4\"} 1' /var/lib/metrics/geoip-nft.prom")

    for action in ["reload", "restart"]:
        with subtest(f"a ruleset {action} fills the maps again"):
            machine.succeed("nft flush map inet filter geoip4")
            machine.succeed(f"systemctl {action} nftables.service")
            machine.wait_until_succeeds("nft list map inet filter geoip4 | grep 0x00000242", timeout=20)
            assert_loaded("1.0.0.0/8")
            machine.wait_until_succeeds("nft list set inet filter droplist4 | grep 198.51.100.0/24", timeout=20)

    with subtest("the droplist is loaded without the excluded network"):
        assert_droplist("198.51.100.0/24", "203.0.113.128/25", "2001:db8:bad::/48")
        machine.fail("nft get element inet filter droplist4 '{ 203.0.113.1 }'")
        machine.succeed("grep -F 'geoip_nft_droplist_networks{family=\"ipv4\"} 2' /var/lib/metrics/geoip-nft-droplist.prom")

    with subtest("a rejected droplist changes neither the sets nor the maps"):
        machine.succeed("sed -i '1d' /srv/drop/drop_v4.json")
        machine.fail("systemctl start geoip-nft-fetch-droplist.service")
        machine.succeed("systemctl show -p ActiveState --value geoip-nft-fetch-droplist.service | grep failed")
        machine.succeed("journalctl -u geoip-nft-fetch-droplist.service | grep '1 networks, but the metadata says 2'")
        assert_droplist("198.51.100.0/24", "2001:db8:bad::/48")
        assert_loaded("1.0.0.0/8")

    with subtest("a new droplist replaces the old one"):
        machine.succeed("sed -i 's/\"records\":2/\"records\":1/' /srv/drop/drop_v4.json")
        machine.succeed("systemctl start geoip-nft-fetch-droplist.service")
        assert_droplist("203.0.113.128/25", "2001:db8:bad::/48")
        machine.fail("nft list set inet filter droplist4 | grep 198.51.100.0/24")

    with subtest("rejected data changes nothing and is not retried"):
        publish("s/1.255.255.255,NO/1.127.255.255,NO\\n1.128.0.0,1.255.255.255,ZZ/")
        machine.fail("systemctl start geoip-nft-fetch.service")
        machine.succeed("systemctl show -p ActiveState --value geoip-nft-fetch.service | grep failed")
        machine.succeed("journalctl -u geoip-nft-fetch.service | grep 'NO ipv4 went from 16777216 to 8388608'")
        assert_loaded("1.0.0.0/8")

    with subtest("the operator can accept the change"):
        machine.succeed("systemctl start geoip-nft-accept-change.service")
        assert_loaded("1.0.0.0/9")
        machine.succeed("systemctl start geoip-nft-fetch.service")

    with subtest("a ruleset without the maps fails the load, not the fetch"):
        machine.succeed("nft delete table inet filter")
        machine.succeed("systemctl start geoip-nft-fetch.service")
        machine.succeed("systemctl is-failed geoip-nft-load.service")
        machine.succeed("systemctl restart nftables.service")
        machine.wait_until_succeeds("nft list map inet filter geoip4 | grep 0x00000242", timeout=20)

    with subtest("a failed download is retried"):
        machine.succeed("systemctl stop nginx.service")
        machine.fail("systemctl start geoip-nft-fetch.service")
        machine.succeed("systemctl show -p SubState --value geoip-nft-fetch.service | grep auto-restart")
        machine.fail("systemctl start geoip-nft-fetch-droplist.service")
        machine.succeed("systemctl show -p SubState --value geoip-nft-fetch-droplist.service | grep auto-restart")
        assert_droplist("203.0.113.128/25")

    machine.succeed("systemctl restart geoip-nft-load.service")
    for unit in ["geoip-nft-fetch", "geoip-nft-load", "geoip-nft-fetch-droplist", "geoip-nft-load-droplist"]:
        machine.succeed(f"systemctl show -p Nice --value {unit}.service | grep -x 10")
        print(machine.succeed(f"systemd-analyze security --no-pager {unit}.service | tail -1"))
  '';
}
