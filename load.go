package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"slices"
	"strings"
	"time"
)

func load(ctx context.Context, c *Config, dryRun bool, stdout, stderr io.Writer) error {
	ranges, fetched, err := readList(c.rangesFile())
	if err != nil {
		return err
	}
	if err := checkPresent(ranges, c.Countries); err != nil {
		return rejectedError{err}
	}
	var script bytes.Buffer
	loaded, err := writeScript(&script, c, ranges)
	if err != nil {
		return err
	}
	if dryRun {
		_, err := script.WriteTo(stdout)
		return err
	}

	if err := runNft(ctx, c, &script, stdout, stderr); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "loaded %d ranges for %s, data of %s\n",
		len(loaded), strings.Join(c.Countries, " "), fetched.Format(time.DateOnly))

	if c.MetricsFile != "" {
		if err := writeMetrics(c, fetched, loaded); err != nil {
			return fmt.Errorf("the maps are loaded, but not the metrics: %w", err)
		}
	}
	return nil
}

// runNft runs a script as one transaction, so the maps and sets are never seen
// empty, and a failure leaves the old content in place.
func runNft(ctx context.Context, c *Config, script io.Reader, stdout, stderr io.Writer) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = script
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %w; does table %s %s in the ruleset declare the maps and sets?", err, c.Nftables.Family, c.Nftables.Table)
	}
	return nil
}

// writeScript writes the nftables commands that replace the content of the
// maps, and returns the ranges it used. Everything in the script is a name that
// the configuration check has passed, a parsed address or a number.
func writeScript(w io.Writer, c *Config, ranges []Range) ([]Range, error) {
	marks := map[string]uint32{}
	for _, cc := range c.Countries {
		m, err := c.mark(cc)
		if err != nil {
			return nil, err
		}
		marks[cc] = m
	}

	var all []Range
	b := bufio.NewWriter(w)
	for _, m := range []struct {
		name string
		is4  bool
	}{{c.Nftables.Map4, true}, {c.Nftables.Map6, false}} {
		if m.name == "" {
			continue
		}
		target := fmt.Sprintf("%s %s %s", c.Nftables.Family, c.Nftables.Table, m.name)
		fmt.Fprintf(b, "flush map %s\n", target)
		selected := selectRanges(ranges, marks, m.is4)
		all = append(all, selected...)
		for i, r := range selected {
			if i == 0 {
				fmt.Fprintf(b, "add element %s {\n", target)
			}
			if r.Start == r.End {
				fmt.Fprintf(b, "%s : %d,\n", r.Start, marks[r.Country])
			} else {
				fmt.Fprintf(b, "%s-%s : %d,\n", r.Start, r.End, marks[r.Country])
			}
		}
		if len(selected) > 0 {
			fmt.Fprintln(b, "}")
		}
	}
	return all, b.Flush()
}

// writeDefines writes a name for the number of every country, for use in the
// ruleset. It does not depend on the configured countries, so the file stays
// valid when they change.
func writeDefines(w io.Writer, c *Config) error {
	b := bufio.NewWriter(w)
	for _, country := range isoCountries {
		if _, ok := c.Marks[country.code]; !ok {
			fmt.Fprintf(b, "define %s = %d # %s\n", country.code, country.number, country.name)
		}
	}
	for _, cc := range slices.Sorted(maps.Keys(c.Marks)) {
		fmt.Fprintf(b, "define %s = %d # set under [marks]\n", cc, c.Marks[cc])
	}
	return b.Flush()
}

// selectRanges returns the ranges of one family that belong to the wanted
// countries. It joins neighbours of the same country, which keeps the map small.
func selectRanges(ranges []Range, wanted map[string]uint32, is4 bool) []Range {
	var out []Range
	for _, r := range ranges {
		if _, ok := wanted[r.Country]; !ok || r.Start.Is4() != is4 {
			continue
		}
		if n := len(out); n > 0 && out[n-1].Country == r.Country && out[n-1].End.Next() == r.Start {
			out[n-1].End = r.End
			continue
		}
		out = append(out, r)
	}
	return out
}

func writeMetrics(c *Config, fetched time.Time, loaded []Range) error {
	counts := map[sizeKey]int{}
	for _, r := range loaded {
		counts[sizeKey{r.Country, r.Start.Is4()}]++
	}
	totals := sizes(loaded)
	return replaceFile(c.MetricsFile, func(w io.Writer) {
		fmt.Fprintf(w, "# HELP geoip_nft_fetched_timestamp_seconds When the loaded data was fetched.\n"+
			"# TYPE geoip_nft_fetched_timestamp_seconds gauge\ngeoip_nft_fetched_timestamp_seconds %d\n", fetched.Unix())
		perCountry := func(name, help string, value func(sizeKey) float64) {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
			for _, cc := range c.Countries {
				for _, is4 := range []bool{true, false} {
					k := sizeKey{cc, is4}
					fmt.Fprintf(w, "%s{country=%q,family=%q} %.0f\n", name, cc, k.family(), value(k))
				}
			}
		}
		perCountry("geoip_nft_ranges", "Ranges in the nftables map.", func(k sizeKey) float64 { return float64(counts[k]) })
		perCountry("geoip_nft_size", "Addresses (IPv4) or /48 networks (IPv6) in the nftables map.", func(k sizeKey) float64 { return totals[k] })
	})
}
