package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"time"
)

// A source delivers address ranges. To add one, write a type with these methods
// and list it in sources.
type source interface {
	// download returns the raw data and a description of where it came from. An
	// empty baseURL stands for the source's own address.
	download(ctx context.Context, baseURL string, now time.Time) (io.ReadCloser, string, error)
	// parse turns the raw data into ranges and applies the checks that only this
	// source allows.
	parse(io.Reader) ([]Range, error)
}

var sources = map[string]source{
	"dbip-lite": dbipLite{client: httpClient, baseURL: "https://download.db-ip.com/free"},
}

var httpClient = &http.Client{
	Timeout: 5 * time.Minute,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("redirected away from https")
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	},
}

// dbipLite is the free IP to Country Lite database of DB-IP, which has one file
// for each month. The licence is CC BY 4.0 and asks for attribution.
type dbipLite struct {
	client  *http.Client
	baseURL string
}

var errNotFound = errors.New("not found")

func (s dbipLite) download(ctx context.Context, baseURL string, now time.Time) (io.ReadCloser, string, error) {
	if baseURL == "" {
		baseURL = s.baseURL
	}
	// The first of the month minus one month is always the previous month. Other
	// days are not safe: 31 March minus one month is 3 March.
	now = now.UTC()
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)

	// The file of a new month appears some hours into the first day.
	for _, month := range []time.Time{first, first.AddDate(0, -1, 0)} {
		name := "dbip-country-lite-" + month.Format("2006-01") + ".csv.gz"
		address, err := url.JoinPath(baseURL, name)
		if err != nil {
			return nil, "", err
		}
		body, err := get(ctx, s.client, address)
		if errors.Is(err, errNotFound) {
			continue
		}
		return body, "DB-IP (https://db-ip.com), CC BY 4.0, " + name, err
	}
	return nil, "", errors.New("DB-IP has no file for this month or the month before")
}

func get(ctx context.Context, client *http.Client, address string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "geoip-nft/"+version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("%s: %w", address, errNotFound)
		}
		return nil, fmt.Errorf("%s: %s", address, resp.Status)
	}
	return resp.Body, nil
}

func (s dbipLite) parse(r io.Reader) ([]Range, error) {
	ranges, err := parseRanges(r)
	if err != nil {
		return nil, err
	}
	// DB-IP lists every address, with the code ZZ where there is no country, so
	// a hole means that something is missing.
	if err := checkComplete(ranges); err != nil {
		return nil, rejectedError{err}
	}
	return ranges, nil
}

type fetchOptions struct {
	file         string
	acceptChange bool
	now          time.Time
}

func fetch(ctx context.Context, c *Config, opts fetchOptions, stdout io.Writer) error {
	src := sources[c.Source]
	var raw io.ReadCloser
	var from string
	var err error
	if opts.file != "" {
		raw, err = os.Open(opts.file)
		from = "a local file"
	} else {
		raw, from, err = src.download(ctx, c.BaseURL, opts.now)
	}
	if err != nil {
		return err
	}
	defer raw.Close()

	plain, err := gunzip(raw)
	if err != nil {
		return err
	}
	ranges, err := src.parse(plain)
	if err != nil {
		return err
	}
	if err := checkPresent(ranges, c.Countries); err != nil {
		return rejectedError{err}
	}

	old, _, err := readList(c.rangesFile())
	switch {
	case errors.Is(err, os.ErrNotExist):
		fmt.Fprintln(stdout, "no earlier data to compare with")
	case err != nil:
		// load cannot use this file either, so it must not block its own
		// replacement.
		fmt.Fprintf(stdout, "the earlier data is not usable and is replaced: %v\n", err)
	default:
		if err := checkChange(old, ranges, c.Countries, c.Limits); err != nil {
			if !opts.acceptChange {
				return rejectedError{fmt.Errorf("%w\nthe earlier data stays in use; to accept the change, run fetch with -accept-change", err)}
			}
			fmt.Fprintf(stdout, "accepted: %v\n", err)
		}
	}

	if err := writeList(c.rangesFile(), from, ranges); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%d ranges from %s\n", len(ranges), from)
	return nil
}

// gunzip unpacks gzip data and passes other data through.
func gunzip(r io.Reader) (io.Reader, error) {
	b := bufio.NewReader(r)
	if magic, err := b.Peek(2); err != nil || magic[0] != 0x1f || magic[1] != 0x8b {
		return b, nil
	}
	return gzip.NewReader(b)
}

// checkChange compares how many addresses each country has. It names every
// country over the limit, because the reader has to judge all of them at once.
func checkChange(before, after []Range, countries []string, l Limits) error {
	if l.MaxChangePercent == 0 {
		return nil
	}
	var errs []error
	old, new := sizes(before), sizes(after)
	for _, cc := range countries {
		for _, is4 := range []bool{true, false} {
			k := sizeKey{cc, is4}
			floor := l.MinChangeIPv6
			if is4 {
				floor = l.MinChangeIPv4
			}
			change := math.Abs(new[k] - old[k])
			// A country that had no addresses has no percentage. It is new to
			// the data, and the floor alone decides.
			over := old[k] == 0 || change*100 > l.MaxChangePercent*old[k]
			if change > floor && over {
				errs = append(errs, fmt.Errorf("%s %s went from %.0f to %.0f %s, more than the limit of %g%%",
					cc, k.family(), old[k], new[k], k.unit(), l.MaxChangePercent))
			}
		}
	}
	return errors.Join(errs...)
}
