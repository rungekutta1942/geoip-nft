package main

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"

	"github.com/BurntSushi/toml"
)

// Config is the configuration file.
type Config struct {
	// Source is the name of the data source, a key of sources.
	Source string `toml:"source"`
	// BaseURL replaces the address that the source downloads from, up to the name
	// of the file. Empty keeps the source's own.
	BaseURL string `toml:"base_url"`
	// Countries are the ISO 3166 two-letter codes that go into the maps.
	Countries []string `toml:"countries"`
	// StateDir holds the checked ranges. fetch writes there and load reads.
	StateDir string `toml:"state_dir"`
	// MetricsFile is written by load, for node_exporter's textfile collector.
	// Empty turns it off.
	MetricsFile string `toml:"metrics_file"`

	Limits   Limits   `toml:"limits"`
	Nftables Nftables `toml:"nftables"`

	// Marks sets or overrides the number that a country gets in the maps.
	Marks map[string]uint32 `toml:"marks"`
}

// Limits decide when new data differs too much from the data in use.
type Limits struct {
	// MaxChangePercent is the largest accepted change in the number of
	// addresses of one country in one address family. 0 turns the check off.
	MaxChangePercent float64 `toml:"max_change_percent"`
	// Smaller changes than these are always accepted. Without them, one network
	// that moves would trip the limit for a country with few addresses.
	MinChangeIPv4 float64 `toml:"min_change_ipv4"` // in addresses
	MinChangeIPv6 float64 `toml:"min_change_ipv6"` // in /48 networks
}

// Nftables names the maps to fill. The ruleset must declare them.
type Nftables struct {
	Family string `toml:"family"`
	Table  string `toml:"table"`
	Map4   string `toml:"map4"`
	Map6   string `toml:"map6"`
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
	}
}

func readConfig(path string) (*Config, error) {
	c := defaultConfig()
	meta, err := toml.DecodeFile(path, &c)
	if err != nil {
		return nil, fmt.Errorf("configuration: %w", err)
	}
	// A misspelled key would otherwise leave its default in force in silence.
	if extra := meta.Undecoded(); len(extra) > 0 {
		return nil, fmt.Errorf("configuration: %s: unknown key %q", path, extra[0].String())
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
	if c.MetricsFile != "" && (!filepath.IsAbs(c.MetricsFile) || filepath.Ext(c.MetricsFile) != ".prom") {
		return errors.New("metrics_file must be an absolute path that ends in .prom")
	}
	if c.Limits.MaxChangePercent < 0 || c.Limits.MinChangeIPv4 < 0 || c.Limits.MinChangeIPv6 < 0 {
		return errors.New("limits must not be negative")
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
