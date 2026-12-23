# geoip-nft

Lets an nftables ruleset match on the country of a packet. It works in two steps:

1. **`geoip-nft fetch`** downloads the list of addresses by country from DB-IP, checks it, and stores it in a local file.
2. **`geoip-nft load`** reads that file and puts the countries you chose into two maps in the running firewall, one for IPv4 and one for IPv6.

Your ruleset declares the maps, which start out empty, and decides what happens to each country. The tool only fills them. An update replaces what is in the maps while the firewall runs, without a reload of the ruleset.

The data is the free [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) database of DB-IP, which has a new version every month.

## How it works

| | `fetch` | `load` |
|---|---|---|
| Runs | every week | after each fetch, at boot, and when the ruleset is loaded again |
| Reads | the DB-IP download | `/var/lib/geoip-nft/ranges.csv` |
| Writes | `/var/lib/geoip-nft/ranges.csv`, with every country | the nftables maps, with the countries in your configuration |
| Internet access | yes | no |
| Privileges | none | `CAP_NET_ADMIN`, to change the firewall |

Both are the same program, run as two services with different rights. The one that handles data from the internet cannot change the firewall, and the one that changes the firewall has no internet access. All that passes between them is a list of addresses and country codes.

`load` does not trust that list. It checks every line again and writes the nftables commands itself, so whatever is in the file, it cannot add a rule to your firewall. At worst, addresses end up in the wrong country. The maps are replaced in one transaction, so they are never half filled.

`fetch` refuses the new data, and keeps the old, when:

- a line is not two addresses and a country code, or ranges overlap
- any address, IPv4 or IPv6, is missing from the list
- a country in your configuration has no addresses
- a country in your configuration gained or lost more than 20% of its addresses since the last fetch; small changes, such as fewer than 65,536 IPv4 addresses, are always accepted

## Install

### Debian and other distributions with systemd

1. Download the archive for your machine (`amd64` or `arm64`) and `SHA256SUMS` from the [releases page](https://github.com/rungekutta1942/geoip-nft/releases). Check it and install the files:

   ```sh
   sha256sum --check --ignore-missing SHA256SUMS
   tar -xzf geoip-nft-linux-amd64.tar.gz
   cd geoip-nft-linux-amd64
   sudo install -m 755 geoip-nft /usr/local/bin/geoip-nft
   sudo install -m 644 example.toml /etc/geoip-nft.toml
   sudo install -m 644 systemd/* /etc/systemd/system/
   sudo systemctl daemon-reload
   ```

2. Set your countries in `/etc/geoip-nft.toml`, and check the file:

   ```sh
   geoip-nft check
   ```

3. Write the file with the country names. The services do not do this. Repeat it only when you change the countries or their numbers:

   ```sh
   geoip-nft defines | sudo tee /etc/geoip-nft-defines.nft
   ```

4. Add the maps and your rules to `/etc/nftables.conf`, as shown under [The ruleset](#the-ruleset). Test it, then load it:

   ```sh
   sudo nft -c -f /etc/nftables.conf
   sudo systemctl enable nftables.service
   sudo systemctl reload-or-restart nftables.service
   ```

5. Start the services. The first fetch also fills the maps:

   ```sh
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

## The ruleset

In the maps, a country is its ISO 3166 number. The file `/etc/geoip-nft-defines.nft` gives each number a name, so that your rules can say `$NO` and not 578. Include it, declare the maps, and use them where you want:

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

## Configuration

The configuration file is `/etc/geoip-nft.toml`. On NixOS the module writes it from `settings`. The only setting that you must choose is the list of countries:

```toml
countries = ["AQ", "NO"]
```

See [`example.toml`](example.toml) for every setting and its default. To use another file, give its path with `-config`, for example `geoip-nft check -config test.toml`.

`geoip-nft countries` lists every country that you can choose, with its code, number and name. After a change, run `geoip-nft check` and `systemctl restart geoip-nft-load.service`. A new country needs no new download. If you changed the countries or their numbers, do step 3 of the installation again, and test the ruleset with `sudo nft -c -f /etc/nftables.conf`. On NixOS a rebuild does all of this.

## When a change is refused

The service fails, the old data stays in use, and the log names each country with its old and new size:

```
NO ipv4 went from 16777216 to 8388608 addresses, more than the limit of 20%
```

If the change is real, accept it with `systemctl start geoip-nft-accept-change.service`. It downloads the data again and skips only this check.

Large changes do happen, mostly in IPv6 and in countries with few addresses. The floors `min_change_ipv4` and `min_change_ipv6` keep small countries from tripping the limit.

## Monitoring with Prometheus (optional)

The tool works without this section. It is for those who use [Prometheus](https://prometheus.io) and want an alert when the data gets old, because the firewall keeps working on old data without any other sign than a failed service.

Set `metrics_file`, and each load writes the numbers below to that file. [node_exporter](https://github.com/prometheus/node_exporter), the usual Prometheus agent on a Linux machine, publishes every `.prom` file in one directory, so put the file there. The examples use `/var/lib/prometheus/node-exporter`, which is the directory of the Debian package `prometheus-node-exporter`. For another installation, look at its `--collector.textfile.directory` option.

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
