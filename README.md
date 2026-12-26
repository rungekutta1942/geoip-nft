# geoip-nft

Populates nftables maps with the IP address ranges of selected countries, so that a ruleset can block or allow traffic by country. The data comes from [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite), a free database that DB-IP publishes monthly.

`geoip-nft fetch` downloads and validates the database, and stores the ranges of all countries in `/var/lib/geoip-nft/ranges.csv`. `geoip-nft load` reads that file and loads the ranges of the configured countries into two maps in the running ruleset, one for IPv4 and one for IPv6. The full database contains several hundred thousand ranges, so loading only the countries in use saves kernel memory and load time.

Both commands run as low-priority systemd services. The fetch runs weekly, and the load runs after each fetch, at boot and whenever `nftables.service` is reloaded. Each run takes a few seconds and uses up to about 300 MB of memory.

`geoip-nft` can also populate two nftables sets with the networks of the Spamhaus DROP list, as described under [Droplist](#droplist).

`geoip-nft` does not create any filter rules. It requires a custom ruleset loaded by `nftables.service`, and is not compatible with ufw or firewalld, which generate their own rulesets.

## Data accuracy

The mapping of addresses to countries is determined entirely by DB-IP. `geoip-nft` loads the ranges unmodified and cannot detect incorrect entries. DB-IP describes the free database as a subset of its commercial one, with reduced coverage and accuracy, so some addresses will have no country or the wrong one. Expect a country-based rule to block some legitimate traffic and to miss some of the traffic it targets.

Country blocking is also easy to bypass with a VPN. Use it to reduce unwanted traffic, not as a replacement for other security measures.

## Installation on Debian

Download the package for your architecture (`amd64` or `arm64`) from the [releases page](https://github.com/rungekutta1942/geoip-nft/releases) and install it:

```sh
sudo apt install ./geoip-nft_*_amd64.deb
```

Edit `/etc/geoip-nft.toml` and set `countries` to all countries that your rules reference. `geoip-nft countries` prints every ISO 3166-1 country code, and `geoip-nft check` validates the configuration file.

Next, add the maps and your rules to `/etc/nftables.conf` as described under [nftables ruleset](#nftables-ruleset). Validate the file before loading it, and make sure that the rules cannot lock you out:

```sh
sudo nft -c -f /etc/nftables.conf
sudo systemctl enable nftables.service
sudo systemctl reload-or-restart nftables.service
```

Then enable the services and run the first fetch, which also loads the data:

```sh
sudo systemctl enable geoip-nft-load.service
sudo systemctl enable --now geoip-nft-fetch.timer
sudo systemctl start geoip-nft-fetch.service
```

Verify that the log reports the number of loaded ranges and that the map is populated:

```sh
sudo journalctl -u geoip-nft-fetch -u geoip-nft-load -n 20
sudo nft list map inet filter geoip4 | head
```

To upgrade, install the newer package in the same way. If apt prompts about `/etc/geoip-nft.toml`, answer `N` to keep your version.

Before removing the package, delete the `include` line and all rules that use the country names from `/etc/nftables.conf`. `apt purge` deletes the included file, and the ruleset would then fail to load at the next boot.

## Installation on other distributions

The requirements are systemd and nftables. Download the archive for your architecture and `SHA256SUMS` from the [releases page](https://github.com/rungekutta1942/geoip-nft/releases), install the files as shown below, and then continue with the configuration steps for Debian.

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf geoip-nft-linux-amd64.tar.gz
cd geoip-nft-linux-amd64
sudo install -m 755 geoip-nft /usr/local/bin/geoip-nft
sudo install -m 644 example.toml /etc/geoip-nft.toml
sudo install -m 644 geoip-nft-defines.nft /etc/geoip-nft-defines.nft
sudo install -m 644 systemd/* /etc/systemd/system/
sudo systemctl daemon-reload
```

To upgrade, repeat these steps without installing `example.toml`, which would overwrite your configuration. Then run `sudo systemctl restart geoip-nft-load.service`.

## Installation on NixOS

Add the flake as an input:

```nix
inputs.geoip-nft.url = "github:rungekutta1942/geoip-nft/v0.1.1";
```

Import the module in the machine's configuration and select the countries. `settings` accepts the same keys as [`example.toml`](example.toml) and is validated at build time.

```nix
imports = [ inputs.geoip-nft.nixosModules.default ];

services.geoip-nft = {
  enable = true;
  settings.countries = [ "AQ" "NO" ];
};

networking.nftables.ruleset = ''
  include "${config.services.geoip-nft.definesFile}"
  # your tables
'';
```

## nftables ruleset

The maps identify each country by its ISO 3166-1 numeric code. `/etc/geoip-nft-defines.nft` defines a symbolic name for each code, so that rules can use `$NO` instead of 578. On NixOS, include `definesFile` as shown above.

The following example drops new connections from two countries. It is not a complete firewall, so copy the relevant parts into your existing table and chain.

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

If your table is not `inet filter`, set its family and name under `[nftables]` in the configuration. On a router, forwarded traffic passes through the `forward` chain, which needs the same rules.

The maps are empty until the first load, and briefly after each ruleset reload. During that time, rules that block specific countries have no effect, while rules that only allow specific countries block all traffic. If you use an allow list, accept your own management access in an earlier rule. Private addresses such as `10.0.0.0/8` also need an earlier rule, because they have no country and are never in the maps.

A rule that references a country missing from `countries` never matches, and `nft` does not warn about it.

The example stores the numeric country code in the packet mark. If the source address is not in a map, the packet keeps its existing mark. If you also use packet marks for other purposes, such as policy routing, choose values that do not collide with the country codes.

After loading a ruleset manually with `nft -f`, run `sudo systemctl restart geoip-nft-load.service` to repopulate the maps.

## Droplist

[Spamhaus DROP](https://www.spamhaus.org/drop/) (Don't Route Or Peer) lists networks that are hijacked or controlled by criminal operations, and Spamhaus recommends dropping all traffic to and from them. The list is independent of the country maps and covers less than 0.5% of the IPv4 address space.

To enable the droplist, set its source in the configuration file:

```toml
[droplist]
source = "spamhaus-drop"
```

Declare the two sets in the same table as the maps. The following example drops new connections in both directions on a router whose internet interface is `wan0`:

```
table inet filter {
	set droplist4 {
		type ipv4_addr
		flags interval
	}
	set droplist6 {
		type ipv6_addr
		flags interval
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "wan0" ct state new ip saddr @droplist4 counter drop
		iifname "wan0" ct state new ip6 saddr @droplist6 counter drop
		oifname "wan0" ct state new ip daddr @droplist4 counter drop
		oifname "wan0" ct state new ip6 daddr @droplist6 counter drop
	}
}
```

Connections to the router itself pass through the `input` chain, which needs the two `saddr` rules as well. A match on a `daddr` rule can indicate a compromised device in the local network, so consider logging these packets. To measure the effect before blocking anything, omit `drop`, and the rules only count the matching connections.

The droplist is fetched and loaded by its own systemd units, so a failure in one list does not delay updates of the other:

| | Country maps | Droplist |
|---|---|---|
| Fetch | `geoip-nft-fetch.timer`, weekly | `geoip-nft-fetch-droplist.timer`, daily |
| State file in `/var/lib/geoip-nft` | `ranges.csv` | `droplist.txt` |
| Load | `geoip-nft-load.service` | `geoip-nft-load-droplist.service` |
| Target | `geoip4`, `geoip6` | `droplist4`, `droplist6` |

Both load services run after the respective fetch, at boot and whenever `nftables.service` is reloaded.

Reload the ruleset, enable the units, and run the first fetch, which also loads the sets:

```sh
sudo systemctl reload nftables.service
sudo systemctl enable geoip-nft-load-droplist.service
sudo systemctl enable --now geoip-nft-fetch-droplist.timer
sudo systemctl start geoip-nft-fetch-droplist.service
```

On NixOS, the module enables the units and runs the first fetch if `settings.droplist.source` is set.

Verify that the set is populated:

```sh
sudo nft list set inet filter droplist4 | head
```

The timer fetches the list once a day. `fetch-droplist` rejects the download and keeps the existing `/var/lib/geoip-nft/droplist.txt` in the following cases:

- An entry is malformed or is not a public network.
- The number of networks differs from the number stated in the metadata of the list.
- A network is larger than an IPv4 /8 or an IPv6 /20.
- The networks cover more than 1.6% of the IPv4 address space in total, or more than the equivalent of an IPv6 /20.

To keep a listed network reachable, add it to `exclude` under `[droplist]` and run `sudo systemctl restart geoip-nft-load-droplist.service`. An excluded network can also be a part of a listed one.

## Configuration

The configuration file is `/etc/geoip-nft.toml`. All settings and their defaults are documented in [`example.toml`](example.toml). The maps only contain the configured countries, so reload the data after changing `countries`:

```sh
geoip-nft check
sudo systemctl restart geoip-nft-load.service
```

A new fetch is not necessary, because `ranges.csv` and the file with the symbolic names already cover all countries. If you assign a custom value to a country under `[marks]`, regenerate the names with `geoip-nft defines | sudo tee /etc/geoip-nft-defines.nft` and reload the ruleset.

## Rejected updates

`fetch` rejects the new data and keeps the existing file if the download contains malformed lines, overlapping ranges or gaps in the address space. It also rejects the data if a configured country is missing, or if its number of addresses has changed by more than 20% since the last fetch. In the latter case, the log shows the numbers:

```
NO ipv4 went from 16777216 to 8388608 addresses, more than the limit of 20%
```

Legitimate changes of this size do occur, mostly in IPv6. To accept the change, run `sudo systemctl start geoip-nft-accept-change.service`, which repeats the fetch without the size check. Changes smaller than 65,536 IPv4 addresses or 16 IPv6 /32 networks are always accepted, so that a single reassigned network does not trigger the limit for a small country. All three limits are configurable under `[limits]`.

## Security

`fetch` processes data from the internet, so it runs unprivileged and cannot modify the firewall. `load` requires `CAP_NET_ADMIN` to update nftables, but has no network access. It parses and validates `ranges.csv` again and generates the nftables commands from the parsed values. A tampered file could therefore assign addresses to the wrong country, but could not inject rules. Both maps are updated in a single atomic transaction. `fetch-droplist` and `load-droplist` are separated in the same way.

## Prometheus metrics

If fetches keep failing, the firewall continues to use the old data without any visible symptom. To detect this with Prometheus, export the metrics through the textfile collector of [node_exporter](https://github.com/prometheus/node_exporter) and set up an alert.

Set `metrics_file` to a path ending in `.prom` in the collector's directory. The droplist requires a separate file, which is set with `metrics_file` under `[droplist]`. The Debian package of node_exporter uses `/var/lib/prometheus/node-exporter`, and other installations set the directory with `--collector.textfile.directory`. The systemd unit does not permit writes to that directory by default. The NixOS module adds the permission automatically, and on other distributions you add it with `sudo systemctl edit geoip-nft-load.service`, and with the same command for `geoip-nft-load-droplist.service`:

```ini
[Service]
ReadWritePaths=/var/lib/prometheus/node-exporter
```

| Metric | Description |
|---|---|
| `geoip_nft_fetched_timestamp_seconds` | Time when the loaded data was fetched |
| `geoip_nft_ranges{country,family}` | Number of ranges in the map |
| `geoip_nft_size{country,family}` | Number of IPv4 addresses or IPv6 /48 networks in the map |
| `geoip_nft_droplist_fetched_timestamp_seconds` | Time when the loaded droplist was fetched |
| `geoip_nft_droplist_networks{family}` | Number of networks in the droplist set |

Base the alerts on the age of the two timestamps, which stop advancing when fetches fail or are rejected.

## Development

```sh
go test ./...
nix flake check    # also runs the services in a virtual machine
```

To add a data source, implement the `source` interface (`download` and `parse`) and register the type in `sources` in `source.go`. To make a release, set the version in `nix/package.nix` and push a matching tag, such as `v0.1.1`.

## Licence

The code is licensed under the [MIT licence](LICENSE). The data is published by DB-IP under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), which requires attribution to [DB-IP](https://db-ip.com). The droplist is published by [The Spamhaus Project](https://www.spamhaus.org/drop/terms/), which requires attribution and that the date and the copyright text remain with the data. `fetch-droplist` stores both in the header of `droplist.txt`.
