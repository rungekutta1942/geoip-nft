# geoip-nft

Lets your nftables firewall match on country, so that you can block or allow traffic by where an address is. It works in two steps:

1. **`geoip-nft fetch`** downloads the list of addresses by country from DB-IP, checks it, and stores it in a local file.
2. **`geoip-nft load`** reads that file and puts the countries you chose into two maps in the running firewall, one for IPv4 and one for IPv6.

Both run as services, so the maps stay up to date without a reload of your ruleset.

It is not a firewall by itself. Your ruleset declares the maps and decides what happens to each country. The tool only fills them.

**You need** a Linux machine with systemd, and a firewall that you write yourself as an nftables ruleset, loaded by `nftables.service`. It is not made for ufw or firewalld, which write their own rules.

**What to expect:** the data is the free [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) database of DB-IP, which has a new version every month. Addresses are sometimes listed under the wrong country, and anyone can use a VPN in another one. Blocking by country cuts down on unwanted traffic, but does not replace other protection.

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
   geoip-nft defines | sudo tee /etc/geoip-nft-defines.nft >/dev/null
   sudo systemctl daemon-reload
   ```

2. Set `countries` in `/etc/geoip-nft.toml` to every country that your rules will use. `geoip-nft countries` lists the codes. Then check the file:

   ```sh
   geoip-nft check
   ```

3. Add the maps and your rules to `/etc/nftables.conf`, as shown under [The ruleset](#the-ruleset). Make sure that the rules cannot lock you out. Test the file, then load it:

   ```sh
   sudo nft -c -f /etc/nftables.conf
   sudo systemctl enable nftables.service
   sudo systemctl reload-or-restart nftables.service
   ```

4. Start the services. The first fetch also fills the maps:

   ```sh
   sudo systemctl enable geoip-nft-load.service
   sudo systemctl enable --now geoip-nft-fetch.timer
   sudo systemctl start geoip-nft-fetch.service
   ```

5. See if it worked. The log says how many ranges were loaded, and the map has content:

   ```sh
   sudo journalctl -u geoip-nft-fetch -u geoip-nft-load -n 20
   sudo nft list map inet filter geoip4 | head
   ```

A restart or reload of `nftables.service` empties the maps, and `geoip-nft-load.service` then fills them again. If you load the ruleset with `nft -f` by hand, run `sudo systemctl restart geoip-nft-load.service` afterwards.

**To upgrade,** repeat step 1 without the line that installs `example.toml`, because that would replace your configuration. Then run `sudo systemctl restart geoip-nft-load.service`.

### NixOS

Add the flake as an input:

```nix
inputs.geoip-nft.url = "github:rungekutta1942/geoip-nft/v0.1.0";
```

Then, in the configuration of the machine:

```nix
imports = [ inputs.geoip-nft.nixosModules.default ];

services.geoip-nft = {
  enable = true;
  settings.countries = [ "AQ" "NO" ];
};
```

`settings` takes everything in [`example.toml`](example.toml). A mistake there fails the build. Write your rules as shown under [The ruleset](#the-ruleset), but include the file with the country names like this:

```nix
networking.nftables.ruleset = ''
  include "${config.services.geoip-nft.definesFile}"
  ...
'';
```

## The ruleset

In the maps, a country is its ISO 3166 number. The file `/etc/geoip-nft-defines.nft`, which you wrote during the installation, gives the number of every country a name, so that your rules can say `$NO` and not 578.

This example drops new connections from two countries. It is not a complete firewall: add the parts to the table and chain that you have.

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

Good to know when you write your rules:

- **Table name:** if your table is not `inet filter`, set its name under `[nftables]` in the configuration.
- **Routers:** traffic to machines behind the firewall passes the `forward` chain, not `input`.
- **Local addresses:** private networks such as `10.0.0.0/8` belong to no country, so they are never in the maps.
- **Empty maps:** the maps are empty until `load` has run, also for a moment after each reload of the ruleset. Rules that block countries then let everything through. Rules that allow only some countries then block everyone, so accept what you must not lose, such as your own access, in a rule before them.
- **Countries must be in the configuration:** a rule for a country that is not under `countries` never matches, and nft does not warn about it.
- **Packet marks:** the example stores the country in the packet mark. An address that is not in a map keeps the mark it had. If you use marks for something else, such as routing, make sure that the numbers do not clash.

## Configuration

The configuration file is `/etc/geoip-nft.toml`. On NixOS the module writes it from `settings`. The only setting that you must choose is the list of countries:

```toml
countries = ["AQ", "NO"]
```

See [`example.toml`](example.toml) for every setting and its default. To use another file, give its path with `-config`, for example `geoip-nft check -config test.toml`.

After a change, run these two commands. A new country needs no new download. On NixOS a rebuild does all of this.

```sh
geoip-nft check
sudo systemctl restart geoip-nft-load.service
```

If you set a number yourself under `[marks]`, run the `geoip-nft defines` command from the installation again and reload the ruleset. Nothing else changes that file.

## When new data is refused

`fetch` refuses the new data when:

- a line is not two addresses and a country code, or ranges overlap
- any address, IPv4 or IPv6, is missing from the list
- a country in your configuration has no addresses
- a country in your configuration gained or lost more than 20% of its addresses since the last fetch; small changes, such as fewer than 65,536 IPv4 addresses, are always accepted

The service then fails, the old data stays in use, and the log says why. For a large change it names each country with its old and new size:

```
NO ipv4 went from 16777216 to 8388608 addresses, more than the limit of 20%
```

If you think that such a change is real, accept it with `sudo systemctl start geoip-nft-accept-change.service`. It downloads the data again and skips only this check. You can change the limit under `[limits]`.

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
