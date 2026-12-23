package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Range is a run of addresses that belong to one country. Both ends are
// included and are of the same address family.
type Range struct {
	Start, End netip.Addr
	Country    string
}

// List is a set of ranges and where they came from. The ranges of each family
// are in ascending order and do not overlap.
type List struct {
	Source  string
	Fetched time.Time
	Ranges  []Range
}

const (
	fileHeader    = "# geoip-nft ranges v1"
	sourcePrefix  = "# source: "
	fetchedPrefix = "# fetched: "

	// Far above the size of a real list. It bounds the memory that a hostile
	// file can take.
	maxListBytes = 512 << 20
)

// errTooLarge is returned for input over maxListBytes.
var errTooLarge = fmt.Errorf("more than %d bytes", maxListBytes)

// parseRanges reads lines of "start,end,country". The first bad line is an
// error, because a list with one bad line cannot be trusted on the others.
//
// Errors give the line number but never the text: load runs as root on a file
// that an unprivileged service can replace with a link to any other file, and
// the text would end up in the log.
func parseRanges(r io.Reader) ([]Range, error) {
	var ranges []Range
	var last4, last6 netip.Addr
	limited := &io.LimitedReader{R: r, N: maxListBytes + 1}
	scanner := bufio.NewScanner(limited)
	line := 0
	for scanner.Scan() {
		line++
		text := scanner.Text()
		if strings.HasPrefix(text, "#") {
			continue
		}
		rng, problem := parseRange(text)
		if problem != "" {
			// When reading fails, the scanner still delivers the part of the line
			// that it has. The line is not at fault then.
			if err := scanner.Err(); err != nil {
				return nil, err
			}
			return nil, rejectedError{fmt.Errorf("line %d: %s", line, problem)}
		}
		last := &last6
		if rng.Start.Is4() {
			last = &last4
		}
		if last.IsValid() && !last.Less(rng.Start) {
			return nil, rejectedError{fmt.Errorf("line %d: overlaps an earlier range or is out of order", line)}
		}
		*last = rng.End
		ranges = append(ranges, rng)
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, rejectedError{fmt.Errorf("line %d: too long", line+1)}
		}
		return nil, err
	}
	if limited.N == 0 {
		return nil, rejectedError{errTooLarge}
	}
	return ranges, nil
}

func parseRange(text string) (r Range, problem string) {
	fields := strings.Split(text, ",")
	if len(fields) != 3 {
		return r, "not three fields"
	}
	start, err1 := netip.ParseAddr(fields[0])
	end, err2 := netip.ParseAddr(fields[1])
	if err1 != nil || err2 != nil || start.Zone() != "" || end.Zone() != "" {
		return r, "not an address"
	}
	if start.Is4() != end.Is4() {
		return r, "mixes IPv4 and IPv6"
	}
	if end.Less(start) {
		return r, "ends before it starts"
	}
	if !countryCode.MatchString(fields[2]) {
		return r, "not a two-letter country code"
	}
	return Range{start, end, strings.Clone(fields[2])}, ""
}

// checkComplete returns an error unless the ranges cover every address of both
// families.
func checkComplete(ranges []Range) error {
	next := map[bool]netip.Addr{true: netip.IPv4Unspecified(), false: netip.IPv6Unspecified()}
	for _, r := range ranges {
		is4 := r.Start.Is4()
		if r.Start != next[is4] {
			return fmt.Errorf("no country for the addresses from %s", next[is4])
		}
		// Next returns the zero Addr after the last address of the family.
		next[is4] = r.End.Next()
	}
	for _, addr := range next {
		if addr.IsValid() {
			return fmt.Errorf("no country for the addresses from %s", addr)
		}
	}
	return nil
}

// size returns the number of addresses for IPv4, and of /48 networks for IPv6.
func (r Range) size() float64 {
	if r.Start.Is4() {
		a, b := r.Start.As4(), r.End.As4()
		return bigEndian(b[:]) - bigEndian(a[:]) + 1
	}
	// Subtract the bytes before the conversion to float64, which would lose the
	// low bits of two large and nearly equal numbers.
	a, b := r.Start.As16(), r.End.As16()
	size := 1.0
	for i := range a {
		size += (float64(b[i]) - float64(a[i])) * math.Exp2(float64(8*(15-i)))
	}
	return size / math.Exp2(80)
}

func bigEndian(b []byte) float64 {
	n := 0.0
	for _, x := range b {
		n = n*256 + float64(x)
	}
	return n
}

// sizeKey names one country in one address family.
type sizeKey struct {
	country string
	is4     bool
}

func (k sizeKey) family() string {
	if k.is4 {
		return "ipv4"
	}
	return "ipv6"
}

func (k sizeKey) unit() string {
	if k.is4 {
		return "addresses"
	}
	return "/48 networks"
}

func sizes(ranges []Range) map[sizeKey]float64 {
	m := map[sizeKey]float64{}
	for _, r := range ranges {
		m[sizeKey{r.Country, r.Start.Is4()}] += r.size()
	}
	return m
}

// checkPresent returns an error if a country has no addresses at all.
func checkPresent(ranges []Range, countries []string) error {
	m := sizes(ranges)
	for _, cc := range countries {
		if m[sizeKey{cc, true}]+m[sizeKey{cc, false}] == 0 {
			return fmt.Errorf("no addresses for %s", cc)
		}
	}
	return nil
}

// readList reads a list that writeList wrote.
func readList(path string) (*List, error) {
	// Without O_NONBLOCK, opening a named pipe would wait forever.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}

	r := bufio.NewReader(f)
	var header [3]string
	for i := range header {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return nil, fmt.Errorf("%s has no valid header", path)
		}
		header[i] = strings.TrimSuffix(string(line), "\n")
	}
	source, ok1 := strings.CutPrefix(header[1], sourcePrefix)
	stamp, ok2 := strings.CutPrefix(header[2], fetchedPrefix)
	fetched, err := time.Parse(time.RFC3339, stamp)
	if header[0] != fileHeader || !ok1 || !ok2 || err != nil {
		return nil, fmt.Errorf("%s has no valid header", path)
	}
	ranges, err := parseRanges(r)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &List{Source: source, Fetched: fetched, Ranges: ranges}, nil
}

func writeList(path string, l *List) error {
	return replaceFile(path, func(w io.Writer) error {
		fmt.Fprintf(w, "%s\n%s%s\n%s%s\n", fileHeader, sourcePrefix, l.Source, fetchedPrefix, l.Fetched.UTC().Format(time.RFC3339))
		for _, r := range l.Ranges {
			if _, err := fmt.Fprintf(w, "%s,%s,%s\n", r.Start, r.End, r.Country); err != nil {
				return err
			}
		}
		return nil
	})
}

// replaceFile writes a new file beside path and renames it into place, so that
// a reader sees the old content or the new content and never a part of it.
func replaceFile(path string, write func(io.Writer) error) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	w := bufio.NewWriter(f)
	if err := write(w); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	// CreateTemp makes the file private, and other users read it.
	if err := f.Chmod(0o644); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
