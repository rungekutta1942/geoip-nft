package main

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
)

// Config is the configuration file.
type Config struct {
	// Source is the name of the data source, a key of sources.
	Source string
	// BaseURL replaces the address that the source downloads from, up to the name
	// of the file. Empty keeps the source's own.
	BaseURL string
	// Countries are the ISO 3166 two-letter codes that go into the maps.
	Countries []string
	// StateDir holds the checked ranges. fetch writes there and load reads.
	StateDir string
	// MetricsFile is written by load, for node_exporter's textfile collector.
	// Empty turns it off.
	MetricsFile string

	Limits   Limits
	Nftables Nftables
	Droplist Droplist

	// Marks sets or overrides the number that a country gets in the maps.
	Marks map[string]uint32
}

// Limits decide when new data differs too much from the data in use.
type Limits struct {
	// MaxChangePercent is the largest accepted change in the number of
	// addresses of one country in one address family. 0 turns the check off.
	MaxChangePercent float64
	// Smaller changes than these are always accepted. Without them, one network
	// that moves would trip the limit for a country with few addresses.
	MinChangeIPv4 float64 // in addresses
	MinChangeIPv6 float64 // in /48 networks
}

// Nftables names the maps to fill. The ruleset must declare them.
type Nftables struct {
	Family string
	Table  string
	Map4   string
	Map6   string
}

// Droplist configures a second list: networks to block regardless of their country.
type Droplist struct {
	// Source is the name of the list, a key of droplistSources. Empty turns the
	// droplist off.
	Source string
	// Set4 and Set6 are the sets to fill, in the table of Nftables.
	Set4, Set6 string
	// Exclude holds networks that are never put in the sets.
	Exclude []netip.Prefix
	// MetricsFile is like Config.MetricsFile. The two are separate files because
	// the lists are loaded at different times.
	MetricsFile string
}

func defaultConfig() Config {
	return Config{
		Source:   "dbip-lite",
		StateDir: "/var/lib/geoip-nft",
		Limits: Limits{
			MaxChangePercent: 20,
			MinChangeIPv4:    65536,
			MinChangeIPv6:    1048576,
		},
		Nftables: Nftables{Family: "inet", Table: "filter", Map4: "geoip4", Map6: "geoip6"},
		Droplist: Droplist{Set4: "droplist4", Set6: "droplist6"},
		Marks:    map[string]uint32{},
	}
}

func readConfig(path string) (*Config, error) {
	c := defaultConfig()
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("configuration: %w", err)
	}
	err = parseTOML(string(text), map[string]any{
		"source":       &c.Source,
		"base_url":     &c.BaseURL,
		"countries":    &c.Countries,
		"state_dir":    &c.StateDir,
		"metrics_file": &c.MetricsFile,

		"limits.max_change_percent": &c.Limits.MaxChangePercent,
		"limits.min_change_ipv4":    &c.Limits.MinChangeIPv4,
		"limits.min_change_ipv6":    &c.Limits.MinChangeIPv6,

		"nftables.family": &c.Nftables.Family,
		"nftables.table":  &c.Nftables.Table,
		"nftables.map4":   &c.Nftables.Map4,
		"nftables.map6":   &c.Nftables.Map6,

		"droplist.source":       &c.Droplist.Source,
		"droplist.set4":         &c.Droplist.Set4,
		"droplist.set6":         &c.Droplist.Set6,
		"droplist.exclude":      &c.Droplist.Exclude,
		"droplist.metrics_file": &c.Droplist.MetricsFile,

		"marks.*": c.Marks,
	})
	if err != nil {
		return nil, fmt.Errorf("configuration: %s: %w", path, err)
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("configuration: %s: %w", path, err)
	}
	return &c, nil
}

var (
	countryCode = regexp.MustCompile(`^[A-Z]{2}$`)
	// These names are written into the nftables commands.
	nftName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

func (c *Config) validate() error {
	if _, ok := sources[c.Source]; !ok {
		return fmt.Errorf("unknown source %q", c.Source)
	}
	if c.BaseURL != "" {
		u, err := url.Parse(c.BaseURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("base_url must be a plain https address, such as https://example.com/geoip")
		}
	}
	if len(c.Countries) == 0 {
		return errors.New("countries is empty")
	}
	for cc := range c.Marks {
		if !countryCode.MatchString(cc) {
			return fmt.Errorf("marks: %q is not a two-letter country code in upper case", cc)
		}
	}
	seen := map[string]bool{}
	for _, cc := range c.Countries {
		if !countryCode.MatchString(cc) {
			return fmt.Errorf("countries: %q is not a two-letter country code in upper case", cc)
		}
		if seen[cc] {
			return fmt.Errorf("countries: %s is listed twice", cc)
		}
		seen[cc] = true
		if _, err := c.mark(cc); err != nil {
			return err
		}
	}
	if !filepath.IsAbs(c.StateDir) {
		return errors.New("state_dir must be an absolute path")
	}
	for _, file := range []string{c.MetricsFile, c.Droplist.MetricsFile} {
		if file != "" && (!filepath.IsAbs(file) || filepath.Ext(file) != ".prom") {
			return errors.New("metrics_file must be an absolute path that ends in .prom")
		}
	}
	if c.MetricsFile != "" && c.MetricsFile == c.Droplist.MetricsFile {
		return errors.New("droplist: metrics_file must differ from the top-level metrics_file")
	}
	switch c.Nftables.Family {
	case "inet", "ip", "ip6", "netdev", "bridge":
	default:
		return fmt.Errorf("nftables: unknown family %q", c.Nftables.Family)
	}
	if !nftName.MatchString(c.Nftables.Table) {
		return fmt.Errorf("nftables: %q is not a valid table name", c.Nftables.Table)
	}
	if c.Nftables.Map4 == "" && c.Nftables.Map6 == "" {
		return errors.New("nftables: map4 and map6 are both empty")
	}
	for _, name := range []string{c.Nftables.Map4, c.Nftables.Map6} {
		if name != "" && !nftName.MatchString(name) {
			return fmt.Errorf("nftables: %q is not a valid map name", name)
		}
	}
	if c.Nftables.Map4 == c.Nftables.Map6 {
		return errors.New("nftables: map4 and map6 must be different maps")
	}
	if c.Droplist.Source != "" {
		if _, ok := droplistSources[c.Droplist.Source]; !ok {
			return fmt.Errorf("droplist: unknown source %q", c.Droplist.Source)
		}
	}
	for _, name := range []string{c.Droplist.Set4, c.Droplist.Set6} {
		if !nftName.MatchString(name) {
			return fmt.Errorf("droplist: %q is not a valid set name", name)
		}
	}
	if c.Droplist.Set4 == c.Droplist.Set6 {
		return errors.New("droplist: set4 and set6 must be different sets")
	}
	return nil
}

// mark returns the number that stands for a country in the maps.
func (c *Config) mark(cc string) (uint32, error) {
	if m, ok := c.Marks[cc]; ok {
		return m, nil
	}
	if m, ok := isoNumeric[cc]; ok {
		return m, nil
	}
	return 0, fmt.Errorf("countries: %s has no ISO 3166 number; set one under [marks]", cc)
}

func (c *Config) rangesFile() string { return filepath.Join(c.StateDir, "ranges.csv") }

func (c *Config) droplistFile() string { return filepath.Join(c.StateDir, "droplist.txt") }
