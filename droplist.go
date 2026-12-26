package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Bounds for a droplist, all far above the size of a real one. They keep a
// faulty list from blocking a large part of the internet.
const (
	maxDroplistBytes = 16 << 20
	maxDroplistIPv4  = 1 << 26 // addresses, 1.6% of the address space
	maxDroplistIPv6  = 1 << 28 // /48 networks, as many as in a /20
	minPrefixIPv4    = 8
	minPrefixIPv6    = 20
)

// spamhausDrop is the DROP list ("Don't Route Or Peer") of Spamhaus. It contains
// networks that are hijacked or leased by criminal operations. Spamhaus asks
// for attribution, for the date and the copyright text to stay with the data, and
// for no more than one download per day.
type spamhausDrop struct {
	client  *http.Client
	baseURL string
}

var droplistSources = map[string]spamhausDrop{
	"spamhaus-drop": {client: httpClient, baseURL: "https://www.spamhaus.org/drop"},
}

// download returns the networks of both address families and the attribution.
func (s spamhausDrop) download(ctx context.Context) ([]netip.Prefix, string, error) {
	var all []netip.Prefix
	var attribution string
	for _, file := range []struct {
		name string
		is4  bool
	}{{"drop_v4.json", true}, {"drop_v6.json", false}} {
		address, err := url.JoinPath(s.baseURL, file.name)
		if err != nil {
			return nil, "", err
		}
		body, err := get(ctx, s.client, address)
		if err != nil {
			return nil, "", err
		}
		networks, metadata, err := parseSpamhaus(body, file.is4)
		body.Close()
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", file.name, err)
		}
		all = append(all, networks...)
		// The two files change independently, so the older date applies to the
		// list as a whole.
		date := time.Unix(metadata.Timestamp, 0).UTC().Format(time.DateOnly)
		if attribution == "" || date < attribution[:len(date)] {
			attribution = date + " " + metadata.Copyright + " " + metadata.Terms
		}
	}
	return all, "Spamhaus DROP, " + attribution, nil
}

// spamhausRecord is one line of a DROP file: a network or, on the last line, the
// metadata.
type spamhausRecord struct {
	CIDR string `json:"cidr"`

	Type      string `json:"type"`
	Timestamp int64  `json:"timestamp"`
	Records   int    `json:"records"`
	Copyright string `json:"copyright"`
	Terms     string `json:"terms"`
}

func parseSpamhaus(r io.Reader, is4 bool) ([]netip.Prefix, spamhausRecord, error) {
	limited := &io.LimitedReader{R: r, N: maxDroplistBytes}
	decoder := json.NewDecoder(limited)
	var networks []netip.Prefix
	var metadata spamhausRecord
	for number := 1; ; number++ {
		var record spamhausRecord
		err := decoder.Decode(&record)
		if limited.N == 0 {
			return nil, metadata, rejectedError{fmt.Errorf("larger than %d bytes", maxDroplistBytes)}
		}
		if err == io.EOF {
			break
		}
		if errors.As(err, new(*json.SyntaxError)) || errors.As(err, new(*json.UnmarshalTypeError)) {
			return nil, metadata, rejectedError{fmt.Errorf("record %d: %w", number, err)}
		}
		if err != nil {
			return nil, metadata, err
		}
		if metadata.Type != "" {
			return nil, metadata, rejectedError{errors.New("records after the metadata")}
		}
		if record.Type == "metadata" {
			metadata = record
			continue
		}
		network, err := parseNetwork(record.CIDR)
		if err == nil && network.Addr().Is4() != is4 {
			err = errors.New("wrong address family")
		}
		if err != nil {
			return nil, metadata, rejectedError{fmt.Errorf("record %d: %w", number, err)}
		}
		networks = append(networks, network)
	}
	switch {
	case metadata.Type == "":
		return nil, metadata, rejectedError{errors.New("no metadata at the end, so the file may be incomplete")}
	case metadata.Records != len(networks):
		return nil, metadata, rejectedError{fmt.Errorf("%d networks, but the metadata says %d", len(networks), metadata.Records)}
	case len(networks) == 0:
		return nil, metadata, rejectedError{errors.New("no networks")}
	}
	return networks, metadata, nil
}

// Address ranges that a public list has no reason to contain. Blocking one of
// them could cut off the local network.
var reservedIPv4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

// globalIPv6 is the only part of the IPv6 address space with public addresses.
var globalIPv6 = netip.MustParsePrefix("2000::/3")

// parseNetwork parses a network of a droplist. Its errors do not contain the
// text, for the reason given at parseRanges.
func parseNetwork(text string) (netip.Prefix, error) {
	network, err := netip.ParsePrefix(text)
	switch {
	case err != nil:
		return network, errors.New("not a network")
	case network != network.Masked():
		return network, errors.New("host bits are set")
	case network.Addr().Is4():
		if network.Bits() < minPrefixIPv4 {
			return network, fmt.Errorf("network larger than a /%d", minPrefixIPv4)
		}
		if slices.ContainsFunc(reservedIPv4, network.Overlaps) {
			return network, errors.New("not a public network")
		}
	default:
		if !globalIPv6.Contains(network.Addr()) {
			return network, errors.New("not a public network")
		}
		if network.Bits() < minPrefixIPv6 {
			return network, fmt.Errorf("network larger than a /%d", minPrefixIPv6)
		}
	}
	return network, nil
}

// normalize sorts the networks and removes those that another one contains,
// because nftables rejects overlapping elements.
func normalize(networks []netip.Prefix) []netip.Prefix {
	networks = slices.Clone(networks)
	slices.SortFunc(networks, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	var out []netip.Prefix
	for _, n := range networks {
		if len(out) == 0 || !out[len(out)-1].Overlaps(n) {
			out = append(out, n)
		}
	}
	return out
}

// checkTotal returns an error if the networks together cover too many addresses.
// The networks must not overlap.
func checkTotal(networks []netip.Prefix) error {
	var ipv4, ipv6 float64
	for _, n := range networks {
		if n.Addr().Is4() {
			ipv4 += math.Exp2(float64(32 - n.Bits()))
		} else {
			ipv6 += math.Exp2(float64(48 - n.Bits()))
		}
	}
	if ipv4 > maxDroplistIPv4 {
		return fmt.Errorf("%.0f IPv4 addresses, more than the limit of %d", ipv4, maxDroplistIPv4)
	}
	if ipv6 > maxDroplistIPv6 {
		return fmt.Errorf("%.0f IPv6 /48 networks, more than the limit of %d", ipv6, maxDroplistIPv6)
	}
	return nil
}

func fetchDroplist(ctx context.Context, c *Config, stdout io.Writer) error {
	if c.Droplist.Source == "" {
		return errNoDroplist
	}
	networks, from, err := droplistSources[c.Droplist.Source].download(ctx)
	if err != nil {
		return err
	}
	networks = normalize(networks)
	if err := checkTotal(networks); err != nil {
		return rejectedError{err}
	}
	err = replaceFile(c.droplistFile(), func(w io.Writer) {
		// %q keeps a line break in the downloaded text from ending the comment.
		fmt.Fprintf(w, "# Written by geoip-nft from %q\n", from)
		for _, n := range networks {
			fmt.Fprintln(w, n)
		}
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%d networks from %q\n", len(networks), from)
	return nil
}

var errNoDroplist = errors.New("source is not set under [droplist] in the configuration")

// readDroplist reads the file that fetchDroplist wrote, and returns when that was.
func readDroplist(path string) ([]netip.Prefix, time.Time, error) {
	f, written, err := openStateFile(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer f.Close()

	var networks []netip.Prefix
	limited := &io.LimitedReader{R: f, N: maxDroplistBytes}
	lines := bufio.NewScanner(limited)
	for number := 1; lines.Scan(); number++ {
		if strings.HasPrefix(lines.Text(), "#") {
			continue
		}
		network, err := parseNetwork(lines.Text())
		if err != nil {
			return nil, time.Time{}, rejectedError{fmt.Errorf("%s: line %d: %w", path, number, err)}
		}
		networks = append(networks, network)
	}
	if err := lines.Err(); err != nil {
		return nil, time.Time{}, fmt.Errorf("%s: %w", path, err)
	}
	if limited.N == 0 {
		return nil, time.Time{}, rejectedError{fmt.Errorf("%s: larger than %d bytes", path, maxDroplistBytes)}
	}
	networks = normalize(networks)
	if err := checkTotal(networks); err != nil {
		return nil, time.Time{}, rejectedError{fmt.Errorf("%s: %w", path, err)}
	}
	return networks, written, nil
}

func loadDroplist(ctx context.Context, c *Config, dryRun bool, stdout, stderr io.Writer) error {
	if c.Droplist.Source == "" {
		return errNoDroplist
	}
	networks, fetched, err := readDroplist(c.droplistFile())
	if err != nil {
		return err
	}
	for _, excluded := range c.Droplist.Exclude {
		var rest []netip.Prefix
		for _, n := range networks {
			rest = append(rest, subtract(n, excluded)...)
		}
		networks = rest
	}

	var script bytes.Buffer
	counts := map[string]int{}
	for _, set := range []struct {
		name, family string
		is4          bool
	}{{c.Droplist.Set4, "ipv4", true}, {c.Droplist.Set6, "ipv6", false}} {
		target := fmt.Sprintf("%s %s %s", c.Nftables.Family, c.Nftables.Table, set.name)
		fmt.Fprintf(&script, "flush set %s\n", target)
		var elements []string
		for _, n := range networks {
			if n.Addr().Is4() == set.is4 {
				elements = append(elements, n.String())
			}
		}
		if len(elements) > 0 {
			fmt.Fprintf(&script, "add element %s {\n%s\n}\n", target, strings.Join(elements, ",\n"))
		}
		counts[set.family] = len(elements)
	}
	if dryRun {
		_, err := script.WriteTo(stdout)
		return err
	}
	if err := runNft(ctx, c, &script, stdout, stderr); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "loaded %d IPv4 and %d IPv6 networks to drop, data of %s\n",
		counts["ipv4"], counts["ipv6"], fetched.Format(time.DateOnly))

	if c.Droplist.MetricsFile == "" {
		return nil
	}
	err = replaceFile(c.Droplist.MetricsFile, func(w io.Writer) {
		fmt.Fprintf(w, "# HELP geoip_nft_droplist_fetched_timestamp_seconds When the loaded droplist was fetched.\n"+
			"# TYPE geoip_nft_droplist_fetched_timestamp_seconds gauge\ngeoip_nft_droplist_fetched_timestamp_seconds %d\n", fetched.Unix())
		fmt.Fprint(w, "# HELP geoip_nft_droplist_networks Networks in the nftables set.\n# TYPE geoip_nft_droplist_networks gauge\n")
		for _, family := range []string{"ipv4", "ipv6"} {
			fmt.Fprintf(w, "geoip_nft_droplist_networks{family=%q} %d\n", family, counts[family])
		}
	})
	if err != nil {
		return fmt.Errorf("the sets are loaded, but not the metrics: %w", err)
	}
	return nil
}

// subtract returns the parts of network that are outside excluded.
func subtract(network, excluded netip.Prefix) []netip.Prefix {
	if !network.Overlaps(excluded) {
		return []netip.Prefix{network}
	}
	if excluded.Bits() <= network.Bits() {
		return nil
	}
	// The excluded network lies in one half of this one.
	bits := network.Bits() + 1
	low := netip.PrefixFrom(network.Addr(), bits)
	upper := network.Addr().AsSlice()
	upper[(bits-1)/8] |= 0x80 >> ((bits - 1) % 8)
	addr, _ := netip.AddrFromSlice(upper)
	return append(subtract(low, excluded), subtract(netip.PrefixFrom(addr, bits), excluded)...)
}
