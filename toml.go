package main

import (
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
)

// parseTOML stores the settings in text in the variables that fields points to.
// The name of a setting in a table is "table.key", and "table.*" stands for all
// keys of a table.
//
// Only the parts of TOML that the configuration file needs are supported: tables,
// decimal numbers, strings on one line and arrays of strings. Anything else is an
// error, so a valid TOML file never gets another meaning here.
func parseTOML(text string, fields map[string]any) error {
	table := ""
	seen := make(map[string]bool)
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		number := i + 1
		line := strings.TrimSpace(stripComment(lines[i]))
		if line == "" {
			continue
		}
		if name, ok := strings.CutPrefix(line, "["); ok {
			name, ok = strings.CutSuffix(name, "]")
			if !ok {
				return fmt.Errorf("line %d: table name without \"]\"", number)
			}
			table = strings.TrimSpace(name) + "."
			continue
		}

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("line %d: expected \"name = value\"", number)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		// An array can continue on the following lines.
		for strings.HasPrefix(value, "[") && !strings.HasSuffix(value, "]") && i+1 < len(lines) {
			i++
			value += " " + strings.TrimSpace(stripComment(lines[i]))
			value = strings.TrimSpace(value)
		}

		name := table + key
		if seen[name] {
			return fmt.Errorf("line %d: %s is set more than once", number, name)
		}
		seen[name] = true
		var err error
		if field, ok := fields[name]; ok {
			err = assign(field, value)
		} else if all, ok := fields[table+"*"].(map[string]uint32); ok {
			var n float64
			n, err = parseNumber(value, math.MaxUint32)
			if err == nil && n != math.Trunc(n) {
				err = fmt.Errorf("%s is not an integer", value)
			}
			all[key] = uint32(n)
		} else {
			return fmt.Errorf("line %d: unknown setting %q", number, name)
		}
		if err != nil {
			return fmt.Errorf("line %d: %s: %w", number, name, err)
		}
	}
	return nil
}

// stripComment removes a comment from the end of a line. A "#" in a string does
// not start a comment.
func stripComment(line string) string {
	var quote rune // the character that ends the current string, or 0 outside of one
	escaped := false
	for i, c := range line {
		switch {
		case quote == 0 && c == '#':
			return line[:i]
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case escaped:
			escaped = false
		case quote == '"' && c == '\\': // strings in single quotes have no escapes
			escaped = true
		case c == quote:
			quote = 0
		}
	}
	return line
}

// assign parses value according to the type of the variable that field points to.
func assign(field any, value string) (err error) {
	switch field := field.(type) {
	case *string:
		*field, err = parseString(value)
	case *float64:
		*field, err = parseNumber(value, math.MaxFloat64)
	case *[]string:
		*field, err = parseArray(value)
	case *[]netip.Prefix:
		var texts []string
		if texts, err = parseArray(value); err != nil {
			return err
		}
		*field = nil
		for _, text := range texts {
			network, err := netip.ParsePrefix(text)
			if err != nil || network != network.Masked() {
				return fmt.Errorf("%q is not a network such as \"192.0.2.0/24\"", text)
			}
			*field = append(*field, network)
		}
	default:
		return fmt.Errorf("unsupported type %T", field)
	}
	return err
}

// parseString parses a string in double or single quotes. Escape sequences are
// only interpreted in double quotes, as TOML defines.
func parseString(value string) (string, error) {
	if inner, ok := strings.CutPrefix(value, "'"); ok {
		inner, ok = strings.CutSuffix(inner, "'")
		if ok && !strings.Contains(inner, "'") {
			return inner, nil
		}
	} else if strings.HasPrefix(value, `"`) {
		// Go accepts every escape sequence of TOML 1.0, and a few more.
		if s, err := strconv.Unquote(value); err == nil {
			return s, nil
		}
	}
	return "", fmt.Errorf("%s is not a string in quotes", value)
}

// parseNumber parses a decimal number from 0 to max.
func parseNumber(value string, max float64) (float64, error) {
	// ParseFloat also accepts forms that TOML does not have or that have no use
	// here, such as "0x1p4" and "inf".
	digits := strings.ReplaceAll(value, "_", "")
	n, err := strconv.ParseFloat(digits, 64)
	if err != nil || strings.Trim(digits, "0123456789.") != "" {
		return 0, fmt.Errorf("%s is not a non-negative decimal number", value)
	}
	if n > max {
		return 0, fmt.Errorf("%s is larger than %.0f", value, max)
	}
	return n, nil
}

// parseArray parses an array of strings. A comma in a string is an error, because
// no setting needs one.
func parseArray(value string) ([]string, error) {
	inner, ok := strings.CutPrefix(value, "[")
	if ok {
		inner, ok = strings.CutSuffix(inner, "]")
	}
	if !ok {
		return nil, fmt.Errorf("%s is not an array such as [\"a\", \"b\"]", value)
	}
	texts := []string{}
	// TOML allows a comma after the last element.
	inner = strings.TrimSuffix(strings.TrimSpace(inner), ",")
	if inner == "" {
		return texts, nil
	}
	for element := range strings.SplitSeq(inner, ",") {
		text, err := parseString(strings.TrimSpace(element))
		if err != nil {
			return nil, err
		}
		texts = append(texts, text)
	}
	return texts, nil
}
