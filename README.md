# geoip-nft

Keeps nftables maps from address to country up to date, so that a ruleset can match on the country of a packet. The data is the free [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) database of DB-IP.

The tool only fills the maps. What happens to a country is up to your ruleset.

## How it works

| Command | Needs | Does |
|---|---|---|
| `geoip-nft fetch` | internet access, no privileges | downloads the data, checks it and stores it as `ranges.csv` |
| `geoip-nft load` | `CAP_NET_ADMIN`, no internet access | checks `ranges.csv` again and replaces the content of the maps in one transaction |

The two run as separate services. `load` writes the nftables commands itself, from parsed addresses and numbers, so neither a bad download nor a compromised `fetch` can add a rule to the firewall. The worst that either can do is to put addresses in the wrong country.

`fetch` refuses the new data, and keeps the old, when:

- a line is not two addresses and a country code, or ranges overlap
- any address, IPv4 or IPv6, is missing from the list
- a country in your configuration has no addresses
- a country in your configuration gained or lost more than 20% of its addresses since the last fetch; small changes, such as fewer than 65,536 IPv4 addresses, are always accepted

## The ruleset

In the maps, a country is its ISO 3166 number. `geoip-nft defines` prints a name for the number of each country in your configuration, so that your rules can use `$NO` instead of 578:

```sh
geoip-nft defines | sudo tee /etc/geoip-nft-defines.nft
```

Include that file, declare the maps, and use them where you want:

```
include "/etc/geoip-nft-defines.nft"

define blocked-countries = { $AQ, $NO }

table inet filter {
	map geoip4 {
		type ipv4_addr : mark
		flags interval
	}
	map geoip6 {
		type ipv6_addr : mark
		flags interval
	}

	chain input {
		type filter hook input priority filter; policy accept;
		ct state new meta mark set ip saddr map @geoip4
		ct state new meta mark set ip6 saddr map @geoip6
		ct state new meta mark $blocked-countries counter drop
	}
}
```

The maps are empty until the first `load`, and a packet from an address that is not in a map keeps the mark it had. This example therefore lets everything through when there is no data.

A country that is not in your configuration has no name. If a rule uses it anyway, nft refuses the ruleset, instead of loading a rule that can never match.

## Install

### Debian and other distributions with systemd

Download the archive for your machine (`amd64` or `arm64`) and `SHA256SUMS` from the [releases page](https://github.com/rungekutta1942/geoip-nft/releases), then:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf geoip-nft-linux-amd64.tar.gz
cd geoip-nft-linux-amd64
sudo install -m 755 geoip-nft /usr/local/bin/geoip-nft
sudo install -m 644 example.toml /etc/geoip-nft.toml     # then set your countries
sudo install -m 644 systemd/* /etc/systemd/system/
geoip-nft check
geoip-nft defines | sudo tee /etc/geoip-nft-defines.nft  # then include it in your ruleset

sudo systemctl daemon-reload
sudo systemctl enable geoip-nft-load.service
sudo systemctl enable --now geoip-nft-fetch.timer
sudo systemctl start geoip-nft-fetch.service
```

The ruleset must be loaded by `nftables.service`. A restart or reload of that service empties the maps, and `geoip-nft-load.service` then fills them again. After `nft -f` by hand, run `systemctl restart geoip-nft-load.service` yourself.

### NixOS

```nix
{
  inputs.geoip-nft.url = "github:rungekutta1942/geoip-nft/v0.1.0";

  # In the configuration of the machine:
  imports = [ inputs.geoip-nft.nixosModules.default ];
  services.geoip-nft = {
    enable = true;
    settings.countries = [ "AQ" "NO" ];
  };
}
```

`settings` takes everything in `example.toml`. A mistake there fails the build. The file with the country names is `config.services.geoip-nft.definesFile`:

```nix
networking.nftables.ruleset = ''
  include "${config.services.geoip-nft.definesFile}"
  ...
'';
```

## Configuration

See [`example.toml`](example.toml) for every setting and its default. `geoip-nft countries` lists every country that you can choose, with its code, number and name. After a change, run `geoip-nft check` and `systemctl restart geoip-nft-load.service`. A new country needs no new download. If you changed the countries or their numbers, also write the file with the country names again, and test the ruleset with `nft -c -f /etc/nftables.conf` before you load it.

## When a change is refused

The service fails, the old data stays in use, and the log names each country with its old and new size:

```
NO ipv4 went from 16777216 to 8388608 addresses, more than the limit of 20%
```

If the change is real, accept it with `systemctl start geoip-nft-accept-change.service`. It downloads the data again and skips only this check.

Large changes do happen, mostly in IPv6 and in countries with few addresses. The floors `min_change_ipv4` and `min_change_ipv6` keep small countries from tripping the limit.

## Monitoring

With `metrics_file` set, each load writes a file for node_exporter's textfile collector:

| Metric | Meaning |
|---|---|
| `geoip_nft_fetched_timestamp_seconds` | when the loaded data was fetched |
| `geoip_nft_ranges{country,family}` | ranges in the map |
| `geoip_nft_size{country,family}` | addresses (IPv4) or /48 networks (IPv6) in the map |

`load` can write only where its service allows it. On NixOS the module takes care of that. Elsewhere, run `sudo systemctl edit geoip-nft-load.service` and add the directory of `metrics_file`, which must exist:

```ini
[Service]
ReadWritePaths=/var/lib/prometheus/node-exporter
```

A refused or failed fetch leaves the timestamp as it was, so one alert on its age covers both.

## Adding a data source

A source is a Go type with two methods, `download` and `parse`, listed in `sources` in `source.go`. Everything after that is shared.

## Development

```sh
go test ./...
nix flake check    # also runs the services in a virtual machine
```

A tag such as `v0.1.0` builds a release. Set the same version in `nix/package.nix` first.

## Licence

The code is under the [MIT licence](LICENSE). The data that it downloads is by [DB-IP](https://db-ip.com), under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), which asks for attribution.
