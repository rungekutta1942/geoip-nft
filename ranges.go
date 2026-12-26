package main

import (
	"bufio"
	"encoding/binary"
	"encoding/csv"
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

// maxListBytes is far above the size of a real list. It bounds the memory that a
// hostile file can take.
const maxListBytes = 512 << 20

// parseRanges reads records of "start,end,country". The ranges of each family
// must be in ascending order and must not overlap. The first bad record is an
// error, because a list with one bad record cannot be trusted on the others.
//
// Errors give the line number but never the text: load runs as root on a file
// that an unprivileged service can replace, and the text would end up in the
// log.
func parseRanges(r io.Reader) ([]Range, error) {
	limited := &io.LimitedReader{R: r, N: maxListBytes}
	records := csv.NewReader(limited)
	records.Comment = '#'
	records.FieldsPerRecord = 3
	records.ReuseRecord = true

	var ranges []Range
	var last4, last6 netip.Addr
	for {
		record, err := records.Read()
		if limited.N == 0 {
			return nil, rejectedError{fmt.Errorf("larger than %d bytes", maxListBytes)}
		}
		if err == io.EOF {
			return ranges, nil
		}
		if errors.As(err, new(*csv.ParseError)) {
			return nil, rejectedError{err}
		}
		if err != nil {
			return nil, err
		}

		line, _ := records.FieldPos(0)
		rng, err := parseRange(record)
		if err != nil {
			return nil, rejectedError{fmt.Errorf("line %d: %w", line, err)}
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
}

func parseRange(record []string) (Range, error) {
	start, err1 := netip.ParseAddr(record[0])
	end, err2 := netip.ParseAddr(record[1])
	switch {
	case err1 != nil || err2 != nil || start.Zone() != "" || end.Zone() != "":
		return Range{}, errors.New("not an address")
	case start.Is4() != end.Is4():
		return Range{}, errors.New("mixes IPv4 and IPv6")
	case end.Less(start):
		return Range{}, errors.New("ends before it starts")
	case !countryCode.MatchString(record[2]):
		return Range{}, errors.New("not a two-letter country code")
	}
	return Range{start, end, strings.Clone(record[2])}, nil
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
	a, b := r.Start.AsSlice(), r.End.AsSlice()
	if r.Start.Is4() {
		return float64(binary.BigEndian.Uint32(b)-binary.BigEndian.Uint32(a)) + 1
	}
	// The two halves of an address are its /64 network and the host in it.
	networks := float64(binary.BigEndian.Uint64(b) - binary.BigEndian.Uint64(a))
	hosts := float64(binary.BigEndian.Uint64(b[8:])) - float64(binary.BigEndian.Uint64(a[8:])) + 1
	return (networks + hosts/math.Exp2(64)) / math.Exp2(16)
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

// readList reads a file that writeList wrote, and returns when that was.
func readList(path string) ([]Range, time.Time, error) {
	f, written, err := openStateFile(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer f.Close()
	ranges, err := parseRanges(f)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%s: %w", path, err)
	}
	return ranges, written, nil
}

// openStateFile opens a file that fetch wrote, and returns when that was. The file
// belongs to an unprivileged service, which must not be able to point load to
// another file or to a named pipe that never opens.
func openStateFile(path string) (*os.File, time.Time, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, time.Time{}, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err != nil {
		f.Close()
		return nil, time.Time{}, err
	}
	return f, info.ModTime(), nil
}

func writeList(path, source string, ranges []Range) error {
	return replaceFile(path, func(w io.Writer) {
		fmt.Fprintf(w, "# Written by geoip-nft from %s\n", source)
		for _, r := range ranges {
			fmt.Fprintf(w, "%s,%s,%s\n", r.Start, r.End, r.Country)
		}
	})
}

// replaceFile writes a new file beside path and renames it into place, so that
// a reader sees the old content or the new content and never a part of it.
func replaceFile(path string, write func(io.Writer)) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	// After a successful rename there is nothing left to remove.
	defer os.Remove(f.Name())
	defer f.Close()

	// A bufio.Writer keeps the first error and returns it from Flush.
	w := bufio.NewWriter(f)
	write(w)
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
	return os.Rename(f.Name(), path)
}
