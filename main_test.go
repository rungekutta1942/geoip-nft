package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// world covers every address, with 1.0.0.0/8 and 2001:db8::/32 in AA and
// 2.0.0.0/8 in BB.
const world = `0.0.0.0,0.255.255.255,ZZ
1.0.0.0,1.255.255.255,AA
2.0.0.0,2.255.255.255,BB
3.0.0.0,255.255.255.255,ZZ
::,2001:db7:ffff:ffff:ffff:ffff:ffff:ffff,ZZ
2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,AA
2001:db9::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ZZ
`

var testTime = time.Date(2026, 3, 31, 12, 0, 0, 0, time.UTC)

type setup struct {
	dir, config string
}

func newSetup(t *testing.T, extra string) setup {
	t.Helper()
	s := setup{dir: t.TempDir()}
	s.config = filepath.Join(s.dir, "config.toml")
	write(t, s.config, `countries = ["AA", "BB"]
state_dir = "`+s.dir+`"
metrics_file = "`+s.dir+`/geoip.prom"
`+extra+`
[marks]
AA = 1
BB = 2
`)
	return s
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (s setup) run(args ...string) (int, string) {
	var out bytes.Buffer
	args = append(args[:1:1], append([]string{"-config", s.config}, args[1:]...)...)
	status := run(context.Background(), args, &out, &out)
	return status, out.String()
}

func (s setup) fetch(t *testing.T, csv string, args ...string) (int, string) {
	t.Helper()
	path := filepath.Join(s.dir, "input.csv")
	write(t, path, csv)
	return s.run(append([]string{"fetch", "-file", path}, args...)...)
}

func (s setup) stored(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.dir, "ranges.csv"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFetchThenLoad(t *testing.T) {
	s := newSetup(t, "")
	if status, out := s.fetch(t, world); status != 0 {
		t.Fatalf("fetch: %d %s", status, out)
	}
	status, out := s.run("load", "-dry-run")
	want := `flush map inet filter geoip4
add element inet filter geoip4 {
1.0.0.0-1.255.255.255 : 1,
2.0.0.0-2.255.255.255 : 2,
}
flush map inet filter geoip6
add element inet filter geoip6 {
2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff : 1,
}
`
	if status != 0 || out != want {
		t.Errorf("load: %d\n%s", status, out)
	}
}

func TestDefines(t *testing.T) {
	s := newSetup(t, "")
	write(t, s.config, "countries = [\"NO\"]\n[marks]\nSE = 1\nXK = 9999\n")
	status, out := s.run("defines")
	if status != 0 || strings.Count(out, "\n") != len(isoCountries)+1 {
		t.Errorf("status %d: %s", status, out)
	}
	for _, line := range []string{
		"define NO = 578 # Norway\n",
		"define DK = 208 # Denmark\n",
		"define SE = 1 # set under [marks]\n",
		"define XK = 9999 # set under [marks]\n",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("no line %q", line)
		}
	}
	if strings.Contains(out, "define SE = 752") {
		t.Error("SE is defined twice")
	}
}

func TestCountriesNeedsNoConfig(t *testing.T) {
	var out bytes.Buffer
	status := run(context.Background(), []string{"countries"}, &out, &out)
	if status != 0 || !strings.Contains(out.String(), "NO  578  Norway\n") || !strings.Contains(out.String(), "AQ   10  Antarctica\n") {
		t.Errorf("status %d: %s", status, out.String())
	}
}

func TestFetchRejectsBadData(t *testing.T) {
	const aa = "1.0.0.0,1.255.255.255,AA"
	for name, line := range map[string]string{
		"nftables text in an address": "1.0.0.0,1.255.255.255 : 1 } ; add rule inet filter input accept,AA",
		"nftables text in a country":  "1.0.0.0,1.255.255.255,AA } ; flush ruleset",
		"missing field":               "1.0.0.0,AA",
		"extra field":                 aa + ",x",
		"empty line":                  "",
		"lower case country":          "1.0.0.0,1.255.255.255,aa",
		"reversed":                    "1.255.255.255,1.0.0.0,AA",
		"mixed families":              "1.0.0.0,2001:db8::,AA",
		"IPv6 zone":                   "fe80::1%eth0,fe80::2%eth0,AA",
		"gap":                         "1.0.0.1,1.255.255.255,AA",
		"overlap":                     "0.255.255.255,1.255.255.255,AA",
		"overlong line":               strings.Repeat("1", 100_000),
	} {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t, "")
			if status, out := s.fetch(t, world); status != 0 {
				t.Fatal(out)
			}
			before := s.stored(t)
			status, out := s.fetch(t, strings.Replace(world, aa, line, 1))
			if status != exitRejected {
				t.Errorf("status %d: %s", status, out)
			}
			if s.stored(t) != before {
				t.Error("the earlier data was replaced")
			}
		})
	}
	for name, csv := range map[string]string{
		"empty":           "",
		"end is missing":  strings.TrimSuffix(world, "2001:db9::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ZZ\n"),
		"no IPv4":         world[strings.Index(world, "::,"):],
		"country is gone": strings.ReplaceAll(world, "BB", "ZZ"),
	} {
		t.Run(name, func(t *testing.T) {
			if status, out := newSetup(t, "").fetch(t, csv); status != exitRejected {
				t.Errorf("status %d: %s", status, out)
			}
		})
	}
}

func TestChangeLimit(t *testing.T) {
	// AA loses half of its IPv4 addresses.
	halved := strings.Replace(world, "1.0.0.0,1.255.255.255,AA", "1.0.0.0,1.127.255.255,AA\n1.128.0.0,1.255.255.255,ZZ", 1)
	// AA loses all of its IPv6 addresses.
	noIPv6 := strings.Replace(world, "ffff,AA", "ffff,ZZ", 1)

	for name, tc := range map[string]struct {
		limits, csv string
		args        []string
		status      int
		message     string
	}{
		"over the limit":     {csv: halved, status: exitRejected, message: "AA ipv4 went from 16777216 to 8388608 addresses"},
		"accepted by hand":   {csv: halved, args: []string{"-accept-change"}},
		"under the limit":    {csv: halved, limits: "[limits]\nmax_change_percent = 50"},
		"below the floor":    {csv: halved, limits: "[limits]\nmin_change_ipv4 = 8388608"},
		"turned off":         {csv: halved, limits: "[limits]\nmax_change_percent = 0"},
		"IPv6 floor":         {csv: noIPv6},
		"IPv6 without floor": {csv: noIPv6, limits: "[limits]\nmin_change_ipv6 = 0", status: exitRejected, message: "AA ipv6 went from 65536 to 0 /48 networks"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t, tc.limits)
			if status, out := s.fetch(t, world); status != 0 {
				t.Fatal(out)
			}
			before := s.stored(t)
			status, out := s.fetch(t, tc.csv, tc.args...)
			if status != tc.status || !strings.Contains(out, tc.message) {
				t.Errorf("status %d: %s", status, out)
			}
			if replaced := s.stored(t) != before; replaced != (tc.status == 0) {
				t.Errorf("replaced: %v", replaced)
			}
		})
	}
}

func TestLoadRejectsBadFile(t *testing.T) {
	s := newSetup(t, "")
	if status, out := s.fetch(t, world); status != 0 {
		t.Fatal(out)
	}
	path := filepath.Join(s.dir, "ranges.csv")
	good := s.stored(t)

	const secret = "secret-text"
	write(t, path, good+secret+"\n")
	if status, out := s.run("load", "-dry-run"); status != exitRejected || strings.Contains(out, secret) {
		t.Errorf("bad line: status %d: %s", status, out)
	}

	write(t, path, secret+"\n"+good)
	if status, out := s.run("load", "-dry-run"); status == 0 || strings.Contains(out, secret) {
		t.Errorf("bad header: status %d: %s", status, out)
	}

	other := filepath.Join(s.dir, "other")
	write(t, other, good)
	os.Remove(path)
	if err := os.Symlink(other, path); err != nil {
		t.Fatal(err)
	}
	if status, _ := s.run("load", "-dry-run"); status == 0 {
		t.Error("load followed a symbolic link")
	}
}

func TestFetchReplacesUnusableFile(t *testing.T) {
	s := newSetup(t, "")
	write(t, filepath.Join(s.dir, "ranges.csv"), "damaged\n")
	if status, out := s.fetch(t, world); status != 0 {
		t.Fatalf("status %d: %s", status, out)
	}
	if !strings.Contains(s.stored(t), "1.0.0.0,1.255.255.255,AA\n") {
		t.Error("the damaged file was kept")
	}
}

// fakeNft puts a program named nft on the path that keeps its input.
func fakeNft(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

func TestLoadWritesMetrics(t *testing.T) {
	s := newSetup(t, "")
	if status, out := s.fetch(t, world); status != 0 {
		t.Fatal(out)
	}
	metrics := filepath.Join(s.dir, "geoip.prom")

	fakeNft(t, "exit 1\n")
	if status, _ := s.run("load"); status != exitFailure {
		t.Errorf("nft failed, but load returned %d", status)
	}
	if _, err := os.Stat(metrics); err == nil {
		t.Error("metrics were written although nft failed")
	}

	fakeNft(t, "cat >/dev/null\n")
	if status, out := s.run("load"); status != 0 {
		t.Fatalf("status %d: %s", status, out)
	}
	b, err := os.ReadFile(metrics)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`geoip_nft_ranges{country="AA",family="ipv4"} 1`,
		`geoip_nft_size{country="AA",family="ipv4"} 16777216`,
		`geoip_nft_size{country="AA",family="ipv6"} 65536`,
		`geoip_nft_ranges{country="BB",family="ipv6"} 0`,
	} {
		if !strings.Contains(string(b), line+"\n") {
			t.Errorf("no line %q in\n%s", line, b)
		}
	}
}

func TestSelectRangesJoinsNeighbours(t *testing.T) {
	ranges, err := parseRanges(strings.NewReader("1.0.0.0,1.0.0.255,AA\n1.0.1.0,1.0.1.255,AA\n1.0.2.0,1.0.2.0,BB\n1.0.4.0,1.0.4.255,AA\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := selectRanges(ranges, map[string]uint32{"AA": 1}, true)
	if len(got) != 2 || got[0].End.String() != "1.0.1.255" || got[1].Start.String() != "1.0.4.0" {
		t.Errorf("%v", got)
	}
}

func TestSize(t *testing.T) {
	for line, want := range map[string]float64{
		"0.0.0.0,255.255.255.255,AA":                               1 << 32,
		"1.2.3.4,1.2.3.4,AA":                                       1,
		"::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,AA":            1 << 48,
		"2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,AA":     1 << 16,
		"2001:db8::,2001:db8::7fff:ffff:ffff:ffff,AA":              1.0 / (1 << 17),
		"2001:db8::8000:0:0:0,2001:db8:0:1:7fff:ffff:ffff:ffff,AA": 1.0 / (1 << 16),
	} {
		ranges, err := parseRanges(strings.NewReader(line))
		if err != nil {
			t.Fatal(err)
		}
		if got := ranges[0].size(); got != want {
			t.Errorf("%s: %g, want %g", line, got, want)
		}
	}
}

func TestDownload(t *testing.T) {
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	z.Write([]byte(world))
	z.Close()

	for name, tc := range map[string]struct {
		files map[string][]byte
		fails bool
	}{
		"this month":               {files: map[string][]byte{"2026-03": packed.Bytes()}},
		"falls back to last month": {files: map[string][]byte{"2026-02": packed.Bytes()}},
		"nothing recent":           {files: map[string][]byte{"2026-01": packed.Bytes()}, fails: true},
		"cut off":                  {files: map[string][]byte{"2026-03": packed.Bytes()[:packed.Len()/2]}, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for month, body := range tc.files {
					if r.URL.Path == "/dbip-country-lite-"+month+".csv.gz" {
						w.Write(body)
						return
					}
				}
				http.NotFound(w, r)
			}))
			defer server.Close()
			sources["test"] = dbipLite{client: server.Client(), baseURL: server.URL}
			defer delete(sources, "test")

			c := defaultConfig()
			c.Source, c.Countries, c.StateDir = "test", []string{"AA"}, t.TempDir()
			err := fetch(context.Background(), &c, fetchOptions{now: testTime}, &bytes.Buffer{})
			if (err != nil) != tc.fails {
				t.Fatalf("error: %v", err)
			}
			// A failed download is worth a retry, so it is not "rejected".
			if _, rejected := err.(rejectedError); rejected {
				t.Errorf("rejected: %v", err)
			}
		})
	}
}

func TestBaseURL(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mirror/dbip-country-lite-2026-03.csv.gz" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(world))
	}))
	defer server.Close()
	sources["test"] = dbipLite{client: server.Client(), baseURL: server.URL + "/not-here"}
	defer delete(sources, "test")

	for _, base := range []string{server.URL + "/mirror", server.URL + "/mirror/"} {
		c := defaultConfig()
		c.Source, c.BaseURL, c.Countries, c.StateDir = "test", base, []string{"AA"}, t.TempDir()
		if err := fetch(context.Background(), &c, fetchOptions{now: testTime}, &bytes.Buffer{}); err != nil {
			t.Errorf("%s: %v", base, err)
		}
	}
}

func TestRedirectAwayFromHTTPS(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	if httpClient.CheckRedirect(req, nil) == nil {
		t.Error("a redirect to http was accepted")
	}
}

func TestConfigErrors(t *testing.T) {
	for name, content := range map[string]string{
		"no countries":       ``,
		"lower case country": `countries = ["se"]`,
		"country twice":      `countries = ["SE", "SE"]`,
		"unknown number":     `countries = ["XK"]`,
		"unknown key":        `country = ["SE"]`,
		"unknown source":     "source = \"x\"\ncountries = [\"SE\"]",
		"plain http":         "base_url = \"http://example.com\"\ncountries = [\"SE\"]",
		"no scheme":          "base_url = \"example.com/geoip\"\ncountries = [\"SE\"]",
		"password in URL":    "base_url = \"https://a:b@example.com\"\ncountries = [\"SE\"]",
		"query in URL":       "base_url = \"https://example.com/?a=b\"\ncountries = [\"SE\"]",
		"relative state dir": "state_dir = \"x\"\ncountries = [\"SE\"]",
		"nftables text":      "countries = [\"SE\"]\n[nftables]\nmap4 = \"x; flush ruleset\"",
		"same map twice":     "countries = [\"SE\"]\n[nftables]\nmap4 = \"x\"\nmap6 = \"x\"",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "c.toml")
			write(t, path, content)
			if _, err := readConfig(path); err == nil {
				t.Error("accepted")
			}
		})
	}
	path := filepath.Join(t.TempDir(), "c.toml")
	write(t, path, "base_url = \"https://example.com/geoip\"\ncountries = [\"SE\", \"XK\"]\n[marks]\nXK = 9999")
	c, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := c.mark("SE"); m != 752 {
		t.Errorf("SE is %d", m)
	}
}
