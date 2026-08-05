package site24x7

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// timeParser converts the strptime-style dateFormat from the logTypeConfig
// into a Go time layout and produces Site24x7 timestamps (unix milliseconds).
type timeParser struct {
	unix      bool // dateFormat == "unix" (seconds)
	unixMS    bool // dateFormat contains "unix" but isn't plain "unix" (already ms)
	layout    string
	hasYear   bool
	hasZone   bool
	location  *time.Location // from logTypeConfig "timezone" when format has no %z
}

var strptimeToGo = []struct{ from, to string }{
	{"%Y", "2006"},
	{"%y", "06"},
	{"%m", "01"},
	{"%b", "Jan"},
	{"%B", "January"},
	{"%d", "02"},
	{"%e", "_2"},
	{"%a", "Mon"},
	{"%A", "Monday"},
	{"%H", "15"},
	{"%I", "03"},
	{"%M", "04"},
	{"%S", "05"},
	{"%p", "PM"},
	{"%z", "-0700"},
	{"%Z", "MST"},
	{"%j", "002"},
	{"%T", "15:04:05"},
	{"%%", "%"},
}

func newTimeParser(cfg *LogTypeConfig) (*timeParser, error) {
	format := cfg.DateFormat
	p := &timeParser{}

	if strings.Contains(format, "unix") {
		if format == "unix" {
			p.unix = true
		} else {
			p.unixMS = true
		}
		return p, nil
	}

	// Go's time.Parse accepts a fractional second in the input immediately
	// after the seconds field even when the layout omits it, so %f/%N/%L
	// (and a preceding dot) can simply be dropped from the layout.
	for _, frac := range []string{".%f", ".%N", ".%L", ",%f", ",%N", ",%L", "%f", "%N", "%L"} {
		format = strings.ReplaceAll(format, frac, "")
	}

	p.hasYear = strings.Contains(format, "%Y") || strings.Contains(format, "%y")
	p.hasZone = strings.Contains(format, "%z") || strings.Contains(format, "%Z")

	layout := format
	for _, m := range strptimeToGo {
		layout = strings.ReplaceAll(layout, m.from, m.to)
	}
	if strings.Contains(layout, "%") {
		return nil, fmt.Errorf("unsupported directive in dateFormat %q", cfg.DateFormat)
	}
	if !p.hasYear {
		layout += " 2006"
	}
	p.layout = layout

	p.location = time.UTC
	if !p.hasZone && cfg.Timezone != "" {
		if loc, err := parseFixedZone(cfg.Timezone); err == nil {
			p.location = loc
		}
	}
	return p, nil
}

// parseFixedZone turns "+0530" / "-08:00" into a fixed *time.Location.
func parseFixedZone(tz string) (*time.Location, error) {
	s := strings.ReplaceAll(strings.TrimSpace(tz), ":", "")
	if len(s) != 5 || (s[0] != '+' && s[0] != '-') {
		return nil, fmt.Errorf("invalid timezone %q", tz)
	}
	hrs, err1 := strconv.Atoi(s[1:3])
	mins, err2 := strconv.Atoi(s[3:5])
	if err1 != nil || err2 != nil {
		return nil, fmt.Errorf("invalid timezone %q", tz)
	}
	offset := hrs*3600 + mins*60
	if s[0] == '-' {
		offset = -offset
	}
	return time.FixedZone("S247"+tz, offset), nil
}

// timestampMillis parses the value of the dateField. Returns 0 when the value
// cannot be parsed (caller falls back to the Fluent Bit record time).
func (p *timeParser) timestampMillis(value string) int64 {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}

	if p.unix || p.unixMS {
		n, err := strconv.ParseInt(strings.SplitN(value, ".", 2)[0], 10, 64)
		if err != nil {
			return 0
		}
		if p.unix {
			return n * 1000
		}
		return n
	}

	if !p.hasYear {
		value += " " + strconv.Itoa(time.Now().Year())
	}

	t, err := time.ParseInLocation(p.layout, value, p.location)
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}
