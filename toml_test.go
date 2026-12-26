package main

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

type tomlValues struct {
	text     string
	number   float64
	list     []string
	networks []netip.Prefix
	marks    map[string]uint32
}

func parseTestTOML(text string) (tomlValues, error) {
	v := tomlValues{marks: map[string]uint32{}}
	err := parseTOML(text, map[string]any{
		"text": &v.text, "number": &v.number, "list": &v.list, "table.networks": &v.networks, "marks.*": v.marks,
	})
	return v, err
}

func TestParseTOML(t *testing.T) {
	v, err := parseTestTOML(`
# comment
number = 1_000.5 # comment
list = [ # comment
  "a", 'b',
  "c#", # comment
]
text = "a # \"b\" \\ = å" # comment

[table] # comment
networks = ["192.0.2.0/24", "2001:db8::/32"]
[marks]
XK = 9999
`)
	if err != nil {
		t.Fatal(err)
	}
	want := `a # "b" \ = å 1000.5 [a b c#] [192.0.2.0/24 2001:db8::/32] map[XK:9999]`
	if got := fmt.Sprintf("%v %v %v %v %v", v.text, v.number, v.list, v.networks, v.marks); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestParseTOMLErrors(t *testing.T) {
	for text, want := range map[string]string{
		"\nother = 1":                            `line 2: unknown setting "other"`,
		"XK = 1":                                 `unknown setting "XK"`,
		"[table]\nnumber = 1":                    `line 2: unknown setting "table.number"`,
		"[table\n":                               "table name without",
		"number":                                 "expected",
		"number = ":                              "not a non-negative decimal number",
		"number = \"1\"":                         "not a non-negative decimal number",
		"number = -1":                            "not a non-negative decimal number",
		"number = 0x10":                          "not a non-negative decimal number",
		"number = inf":                           "not a non-negative decimal number",
		"number = 1\nnumber = 2":                 "line 2: number is set more than once",
		"list = \"a\"":                           "not an array",
		"list = [\"a\"":                          "not an array",
		"list = [\"a\"\n\"b\"]":                  "not a string",
		"list = [\"a,b\"]":                       "not a string",
		"list = [\"a\",,\"b\"]":                  "not a string",
		"list = [1]":                             "not a string",
		"text = a":                               "not a string",
		`text = "a`:                              "not a string",
		`text = 'a' 'b'`:                         "not a string",
		`text = """a"""`:                         "not a string",
		"[table]\nnetworks = [\"192.0.2.1\"]":    "not a network",
		"[table]\nnetworks = [\"192.0.2.1/24\"]": "not a network",
		"[marks]\nXK = 1.5":                      "not an integer",
		"[marks]\nXK = 4294967296":               "larger than 4294967295",
		"[marks]\nXK = 1\nXK = 2":                "set more than once",
	} {
		if _, err := parseTestTOML(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got error %v, want one with %q", text, err, want)
		}
	}
}

// The example must stay valid, also with every commented-out setting in force.
func TestExampleConfig(t *testing.T) {
	example := readFile(t, "example.toml")
	path := t.TempDir() + "/c.toml"
	write(t, path, example)
	if _, err := readConfig(path); err != nil {
		t.Error(err)
	}
	var all strings.Builder
	for line := range strings.Lines(example) {
		if setting, ok := strings.CutPrefix(line, "# "); ok && !strings.HasPrefix(setting, " ") {
			if name, _, ok := strings.Cut(setting, " = "); ok && !strings.Contains(name, " ") {
				line = setting
			}
		}
		all.WriteString(line)
	}
	write(t, path, all.String())
	c, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Droplist.Source == "" || c.MetricsFile == "" || c.Marks["XK"] == 0 {
		t.Errorf("the settings were not all uncommented: %+v", c)
	}
}
