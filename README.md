# geoip-nft

Fills nftables maps with the address ranges of the countries you pick, so that your ruleset can block or allow traffic by country. The ranges come from [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite), a free database that DB-IP publishes every month.

`geoip-nft fetch` downloads the database, checks it and saves the ranges of every country in `/var/lib/geoip-nft/ranges.csv`. `geoip-nft load` reads that file and puts only the countries from your configuration into two maps in the running firewall, one for IPv4 and one for IPv6. The whole database has several hundred thousand ranges, and loading them all would cost kernel memory and time for countries that no rule uses.

Both are systemd services that run at low priority. The fetch is weekly, and the load runs after each fetch, at boot and whenever `nftables.service` is reloaded. Each needs up to about 300 MB of memory for the few seconds it takes.

You write the rules that use the maps, so you need a ruleset of your own that `nftables.service` loads. ufw and firewalld generate their rules themselves and won't work with this.

## Limits of the data

Which country an address belongs to is decided entirely by DB-IP. `geoip-nft` loads their ranges unchanged and has no way of telling whether one is wrong. DB-IP describes the free database as a subset of their commercial one, with reduced coverage and accuracy, so expect some addresses to have no country or the wrong one. Your rules will then block visitors you meant to allow, or let in some you meant to block.

Anyone can also get around a country block with a VPN. Blocking by country cuts down on unwanted traffic, but it doesn't replace the rest of your protection.

## Installing on Debian

Download the package for your machine (`amd64` or `arm64`) from the [releases page](https://github.com/rungekutta1942/geoip-nft/releases) and install it:

```sh
sudo apt install ./geoip-nft_*_amd64.deb
```

Edit `/etc/geoip-nft.toml` and set `countries` to every country your rules will mention. `geoip-nft countries` prints the codes, and `geoip-nft check` tells you if the file has a mistake.

Next, add the maps and your rules to `/etc/nftables.conf` as described under [Writing the rules](#writing-the-rules). Test the file before you load it, and check that the rules can't lock you out:

```sh
sudo nft -c -f /etc/nftables.conf
sudo systemctl enable nftables.service
sudo systemctl reload-or-restart nftables.service
```

Then start the services, which fetches and loads the data for the first time:

```sh
sudo systemctl enable geoip-nft-load.service
sudo systemctl enable --now geoip-nft-fetch.timer
sudo systemctl start geoip-nft-fetch.service
```

The log should now say how many ranges were loaded, and the map should have content:

```sh
sudo journalctl -u geoip-nft-fetch -u geoip-nft-load -n 20
sudo nft list map inet filter geoip4 | head
```

To upgrade, install the newer package in the same way. If apt asks about `/etc/geoip-nft.toml`, answer `N` to keep your version.

Before you remove the package, take the `include` line and the rules that use the country names out of `/etc/nftables.conf`. `apt purge` deletes the file with the names, and without it your firewall would not load at the next boot.

## Installing on other distributions

You need systemd and nftables. Download the archive for your machine and `SHA256SUMS` from the [releases page](https://github.com/rungekutta1942/geoip-nft/releases), then install the files and continue as on Debian:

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

To upgrade, do the same but skip `example.toml`, because it would overwrite your configuration. Finish with `sudo systemctl restart geoip-nft-load.service`.

## Installing on NixOS

Add the flake as an input:

```nix
inputs.geoip-nft.url = "github:rungekutta1942/geoip-nft/v0.1.0";
```

In the configuration of the machine, import the module and choose your countries. `settings` takes the same keys as [`example.toml`](example.toml), and a mistake there fails the build.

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

## Writing the rules

The maps store each country as its ISO 3166 number. `/etc/geoip-nft-defines.nft` gives those numbers names, which is why the rules below can say `$NO` instead of 578. On NixOS, include `definesFile` as shown above.

This drops new connections from two countries. Copy the parts you need into the table and chain you already have, since the example is not a complete firewall.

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

If your table has another name than `inet filter`, set it under `[nftables]` in the configuration. On a router, traffic to the machines behind it goes through the `forward` chain and needs the same rules there.

The maps are empty until the first load, and for a moment after every reload of the ruleset. A rule that blocks countries lets everyone in during that time. A rule that only admits certain countries shuts everyone out, so accept your own access in an earlier rule. The same goes for private addresses such as `10.0.0.0/8`, which have no country and are never in the maps.

A rule for a country that is missing from `countries` never matches, and nft gives no warning about it.

The example keeps the country in the packet mark, and a packet whose address isn't in a map keeps the mark it already had. If you also use marks for routing, pick numbers that don't collide with the country numbers.

After loading a ruleset by hand with `nft -f`, run `sudo systemctl restart geoip-nft-load.service` to fill the maps again.

## Changing the configuration

The configuration is in `/etc/geoip-nft.toml`, and [`example.toml`](example.toml) lists every setting with its default. The maps only hold the countries you have listed there, so after adding one you have to load again:

```sh
geoip-nft check
sudo systemctl restart geoip-nft-load.service
```

You don't need a new fetch, because `ranges.csv` already has every country, and so does the file with the names. If you assign your own number to a country under `[marks]`, write the names again with `geoip-nft defines | sudo tee /etc/geoip-nft-defines.nft` and reload the ruleset.

## When a fetch is refused

`fetch` keeps the old data and fails if the new file has a malformed line, overlapping ranges or any address missing. It also refuses a file where one of your countries has disappeared, or has gained or lost more than 20% of its addresses since the last fetch. When the size is the problem, the log shows the numbers:

```
NO ipv4 went from 16777216 to 8388608 addresses, more than the limit of 20%
```

Changes that large do happen, mostly in IPv6. If you believe the new numbers, run `sudo systemctl start geoip-nft-accept-change.service`, which fetches again without this one check. Changes below 65,536 IPv4 addresses or 16 IPv6 /32 networks always pass, so that a small country doesn't trip the limit when one network moves. All three limits can be changed under `[limits]`.

## Security

`fetch` handles data from the internet, so it runs without privileges and can't change the firewall. `load` needs `CAP_NET_ADMIN` for nftables but has no internet access. It parses every line of `ranges.csv` again and builds the nftables commands from the result, which means that a tampered file can put addresses in the wrong country but can't add a rule. The maps are replaced in a single transaction.

## Monitoring with Prometheus

Skip this if you don't use Prometheus. If you do, set up an alert for fetches that keep failing, because the firewall itself carries on with the old data.

Set `metrics_file` to a file in the directory where your [node_exporter](https://github.com/prometheus/node_exporter) looks for `.prom` files. Debian's package uses `/var/lib/prometheus/node-exporter`, and other installations set it with `--collector.textfile.directory`. The service may only write where it is told to, so on anything but NixOS you also need `sudo systemctl edit geoip-nft-load.service` with:

```ini
[Service]
ReadWritePaths=/var/lib/prometheus/node-exporter
```

| Metric | Meaning |
|---|---|
| `geoip_nft_fetched_timestamp_seconds` | when the loaded data was fetched |
| `geoip_nft_ranges{country,family}` | number of ranges in the map |
| `geoip_nft_size{country,family}` | IPv4 addresses or IPv6 /48 networks in the map |

Alert on the age of the timestamp. It stops moving when fetches fail or are refused.

## Development

```sh
go test ./...
nix flake check    # also runs the services in a virtual machine
```

To add a data source, write a Go type with a `download` and a `parse` method and list it in `sources` in `source.go`. For a release, set the version in `nix/package.nix` and push a tag such as `v0.1.0`.

## Licence

The code is under the [MIT licence](LICENSE). DB-IP publishes the data under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), which requires attribution to [DB-IP](https://db-ip.com).
