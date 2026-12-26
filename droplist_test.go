package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	drop4 = `{"cidr":"198.51.100.0/24","sblid":"SBL1","rir":"arin"}
{"cidr":"192.0.2.0/25","sblid":"SBL2","rir":"arin"}
{"cidr":"192.0.2.0/24","sblid":"SBL3","rir":"arin"}
{"type":"metadata","timestamp":1774915200,"size":1,"records":3,"copyright":"(c) Example","terms":"https://example.com/"}
`
	drop6 = `{"cidr":"2001:db8::/32","sblid":"SBL4","rir":"ripencc"}
{"type":"metadata","timestamp":1774828800,"size":1,"records":1,"copyright":"(c) Example","terms":"https://example.com/"}
`
)

// dropSetup configures a droplist that is downloaded from a local server. The
// server answers with status 404 for an empty file.
func dropSetup(t *testing.T, extra string) (s setup, files map[string]string) {
	t.Helper()
	files = map[string]string{"/drop_v4.json": drop4, "/drop_v6.json": drop6}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if files[r.URL.Path] == "" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, files[r.URL.Path])
	}))
	t.Cleanup(server.Close)
	droplistSources["test"] = spamhausDrop{client: server.Client(), baseURL: server.URL}
	t.Cleanup(func() { delete(droplistSources, "test") })
	return newSetup(t, "[droplist]\nsource = \"test\"\n"+extra), files
}

func (s setup) droplist(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.dir, "droplist.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDroplist(t *testing.T) {
	s, _ := dropSetup(t, "")
	if status, out := s.run("fetch-droplist"); status != 0 {
		t.Fatalf("status %d: %s", status, out)
	}
	want := `# Written by geoip-nft from "Spamhaus DROP, 2026-03-30 (c) Example https://example.com/"
192.0.2.0/24
198.51.100.0/24
2001:db8::/32
`
	if got := s.droplist(t); got != want {
		t.Errorf("got\n%s", got)
	}

	want = `flush set inet filter droplist4
add element inet filter droplist4 {
192.0.2.0/24,
198.51.100.0/24
}
flush set inet filter droplist6
add element inet filter droplist6 {
2001:db8::/32
}
`
	if status, out := s.run("load-droplist", "-dry-run"); status != 0 || out != want {
		t.Errorf("status %d:\n%s", status, out)
	}
}

func TestDroplistExclude(t *testing.T) {
	s, _ := dropSetup(t, "exclude = [\"198.51.100.128/26\", \"2001:db8::/32\"]\n")
	if status, out := s.run("fetch-droplist"); status != 0 {
		t.Fatal(out)
	}
	want := `flush set inet filter droplist4
add element inet filter droplist4 {
192.0.2.0/24,
198.51.100.0/25,
198.51.100.192/26
}
flush set inet filter droplist6
`
	if status, out := s.run("load-droplist", "-dry-run"); status != 0 || out != want {
		t.Errorf("status %d:\n%s", status, out)
	}
}

func TestSubtract(t *testing.T) {
	for _, tc := range []struct{ network, excluded, want string }{
		{"192.0.2.0/24", "198.51.100.0/24", "[192.0.2.0/24]"},
		{"192.0.2.0/24", "192.0.0.0/16", "[]"},
		{"192.0.2.0/24", "192.0.2.0/24", "[]"},
		{"192.0.2.0/30", "192.0.2.2/32", "[192.0.2.0/31 192.0.2.3/32]"},
		{"2001:db8::/32", "2001:db8:8000::/34", "[2001:db8::/33 2001:db8:c000::/34]"},
	} {
		got := subtract(netip.MustParsePrefix(tc.network), netip.MustParsePrefix(tc.excluded))
		if fmt.Sprint(got) != tc.want {
			t.Errorf("%s without %s: got %v, want %s", tc.network, tc.excluded, got, tc.want)
		}
	}
	// Every address outside the excluded one stays covered, exactly once.
	parts := subtract(netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.0.2.77/32"))
	for addr := netip.MustParseAddr("192.0.2.0"); addr.String() != "192.0.3.0"; addr = addr.Next() {
		n := 0
		for _, p := range parts {
			if p.Contains(addr) {
				n++
			}
		}
		if want := addr.String() != "192.0.2.77"; (n == 1) != want || n > 1 {
			t.Errorf("%s is in %d parts", addr, n)
		}
	}
}

func TestFetchDroplistRejectsBadData(t *testing.T) {
	const network = `"198.51.100.0/24"`
	var large strings.Builder
	for i := 1; i < 6; i++ {
		fmt.Fprintf(&large, "{\"cidr\":\"%d.0.0.0/8\"}\n", i)
	}
	large.WriteString(`{"type":"metadata","records":5}`)

	for name, tc := range map[string]struct {
		data    string
		message string
	}{
		"nftables text":       {strings.Replace(drop4, network, `"198.51.100.0/24 } ; flush ruleset"`, 1), "not a network"},
		"single address":      {strings.Replace(drop4, network, `"198.51.100.0"`, 1), "not a network"},
		"no network":          {strings.Replace(drop4, `"cidr":"198.51.100.0/24",`, "", 1), "not a network"},
		"host bits":           {strings.Replace(drop4, network, `"198.51.100.1/24"`, 1), "host bits"},
		"IPv6":                {strings.Replace(drop4, network, `"2001:db8::/32"`, 1), "wrong address family"},
		"mapped IPv4":         {strings.Replace(drop4, network, `"::ffff:198.51.100.0/120"`, 1), "not a public network"},
		"private network":     {strings.Replace(drop4, network, `"192.168.1.0/24"`, 1), "not a public network"},
		"around a private":    {strings.Replace(drop4, network, `"172.0.0.0/8"`, 1), "not a public network"},
		"everything":          {strings.Replace(drop4, network, `"0.0.0.0/0"`, 1), "larger than a /8"},
		"too many addresses":  {large.String(), "more than the limit"},
		"missing record":      {drop4[strings.Index(drop4, "\n")+1:], "2 networks, but the metadata says 3"},
		"missing metadata":    {drop4[:strings.LastIndex(drop4, `{"type"`)], "no metadata"},
		"data after metadata": {drop4 + `{"cidr":"203.0.113.0/24"}`, "after the metadata"},
		"empty list":          {`{"type":"metadata","records":0}`, "no networks"},
		"HTML":                {"<html>", "record 1"},
		"wrong type":          {`{"cidr":1}`, "record 1"},
		"too long":            {strings.Repeat(" ", maxDroplistBytes+1), "larger than"},
	} {
		t.Run(name, func(t *testing.T) {
			s, files := dropSetup(t, "")
			if status, out := s.run("fetch-droplist"); status != 0 {
				t.Fatal(out)
			}
			before := s.droplist(t)
			files["/drop_v4.json"] = tc.data
			status, out := s.run("fetch-droplist")
			if status != exitRejected || !strings.Contains(out, tc.message) {
				t.Errorf("status %d: %s", status, out)
			}
			if s.droplist(t) != before {
				t.Error("the earlier data was replaced")
			}
		})
	}
}

func TestFetchDroplistFailure(t *testing.T) {
	// Another attempt can succeed after these, so the data does not count as
	// rejected.
	for name, data := range map[string]string{
		"not found": "",
		"cut off":   drop6[:len(drop6)/2],
	} {
		t.Run(name, func(t *testing.T) {
			s, files := dropSetup(t, "")
			files["/drop_v6.json"] = data
			if status, out := s.run("fetch-droplist"); status != exitFailure {
				t.Errorf("status %d: %s", status, out)
			}
			if _, err := os.Stat(filepath.Join(s.dir, "droplist.txt")); err == nil {
				t.Error("half a list was stored")
			}
		})
	}
}

func TestDroplistAttributionIsOneLine(t *testing.T) {
	s, files := dropSetup(t, "")
	files["/drop_v6.json"] = strings.Replace(drop6, "(c) Example", `(c)\n203.0.113.0/24`, 1)
	if status, out := s.run("fetch-droplist"); status != 0 {
		t.Fatal(out)
	}
	if lines := strings.Split(s.droplist(t), "\n"); slices.Contains(lines, "203.0.113.0/24") {
		t.Errorf("text from the metadata became a network: %q", lines)
	}
}

func TestLoadDroplistRejectsBadFile(t *testing.T) {
	s, _ := dropSetup(t, "")
	const secret = "secret-text"
	path := filepath.Join(s.dir, "droplist.txt")
	for _, content := range []string{secret + "\n", "192.0.2.0/24\n" + secret, "10.0.0.0/8\n", "\n"} {
		write(t, path, content)
		if status, out := s.run("load-droplist", "-dry-run"); status != exitRejected || strings.Contains(out, secret) {
			t.Errorf("%q: status %d: %s", content, status, out)
		}
	}
	other := filepath.Join(s.dir, "other")
	write(t, other, "192.0.2.0/24\n")
	os.Remove(path)
	if err := os.Symlink(other, path); err != nil {
		t.Fatal(err)
	}
	if status, _ := s.run("load-droplist", "-dry-run"); status == 0 {
		t.Error("load followed a symbolic link")
	}
}

func TestLoadDroplistMetrics(t *testing.T) {
	s, _ := dropSetup(t, "")
	metrics := filepath.Join(s.dir, "droplist.prom")
	write(t, s.config, strings.Replace(readFile(t, s.config), "[droplist]", "[droplist]\nmetrics_file = \""+metrics+"\"", 1))
	if status, out := s.run("fetch-droplist"); status != 0 {
		t.Fatal(out)
	}

	fakeNft(t, "exit 1\n")
	if status, _ := s.run("load-droplist"); status != exitFailure {
		t.Errorf("nft failed, but the status is %d", status)
	}
	if _, err := os.Stat(metrics); err == nil {
		t.Error("metrics were written although nft failed")
	}

	fakeNft(t, "cat >/dev/null\n")
	if status, out := s.run("load-droplist"); status != 0 {
		t.Fatalf("status %d: %s", status, out)
	}
	for _, line := range []string{`geoip_nft_droplist_networks{family="ipv4"} 2`, `geoip_nft_droplist_networks{family="ipv6"} 1`} {
		if got := readFile(t, metrics); !strings.Contains(got, line+"\n") {
			t.Errorf("no line %q in\n%s", line, got)
		}
	}
}

func TestDroplistIsOptional(t *testing.T) {
	s := newSetup(t, "")
	for _, command := range []string{"fetch-droplist", "load-droplist"} {
		if status, out := s.run(command); status != exitFailure || !strings.Contains(out, "source is not set") {
			t.Errorf("%s: status %d: %s", command, status, out)
		}
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
