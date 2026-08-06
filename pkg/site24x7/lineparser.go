package site24x7

import (
	"encoding/json"
	"fmt"
	"time"
)

// lineParser parses raw (non-JSON) log lines using the "regex" from the
// logTypeConfig, mirroring parse_lines in fluent-plugin-site24x7. Lines that
// don't match the regex and carry no timestamp (per "dateRegex") are treated
// as continuations (stack traces) and appended to the previous event's
// message field.
type lineParser struct {
	re         *regexpWrapper
	dateRe     *regexpWrapper
	messageKey string // last named group in the regex, as in the Fluentd plugin
}

// regexpWrapper narrows the regexp API used here (eases testing/readability).
type regexpWrapper struct {
	names []string
	match func(string) []string
	test  func(string) bool
}

func newLineParser(cfg *LogTypeConfig) (*lineParser, error) {
	if cfg.Regex == "" {
		return nil, nil
	}
	re, err := compilePattern(cfg.Regex)
	if err != nil {
		return nil, fmt.Errorf("log_type_config has an unsupported line regex (RE2 required): %w", err)
	}

	lp := &lineParser{
		re: &regexpWrapper{
			names: re.SubexpNames(),
			match: re.FindStringSubmatch,
			test:  re.MatchString,
		},
	}
	for _, name := range re.SubexpNames() {
		if name != "" {
			lp.messageKey = name
		}
	}

	if cfg.DateRegex != "" {
		if dre, err := compilePattern(cfg.DateRegex); err == nil {
			lp.dateRe = &regexpWrapper{test: dre.MatchString}
		}
	}
	return lp, nil
}

// parse returns the named captures of the line, or nil when it doesn't match.
func (lp *lineParser) parse(line string) map[string]string {
	match := lp.re.match(line)
	if match == nil {
		return nil
	}
	fields := make(map[string]string, len(match))
	for i, name := range lp.re.names {
		if i > 0 && name != "" && i < len(match) {
			fields[name] = match[i]
		}
	}
	return fields
}

// looksLikeNewEntry reports whether a non-matching line still carries a
// timestamp — meaning it is a malformed new entry, not a continuation.
func (lp *lineParser) looksLikeNewEntry(line string) bool {
	return lp.dateRe != nil && lp.dateRe.test(line)
}

// rawLine extracts the raw log line from a Fluent Bit record: the value of a
// single log/message string field (tail input without a parser), or the whole
// record serialized as JSON as a fallback (like the Fluentd plugin's format()).
func rawLine(obj map[string]interface{}) (string, bool) {
	if len(obj) == 1 {
		for _, k := range []string{"log", "message"} {
			if s, ok := obj[k].(string); ok {
				return s, true
			}
		}
	}
	// Structured records in regex mode are treated as already parsed.
	return "", false
}

// buildFromLine feeds one raw line into the stitching state machine.
// It may return a completed previous event (nil otherwise); the newest
// matching line is always held until the next line or the hold timer
// proves it complete.
func (c *Client) buildFromLine(line string, ts time.Time) Event {
	if line == "" {
		return nil
	}
	c.heldMu.Lock()
	defer c.heldMu.Unlock()

	if fields := c.lineParser.parse(line); fields != nil {
		completed := c.finishHeldLocked()
		held := Event{}
		for k, v := range fields {
			held[k] = v
		}
		c.held, c.heldTS, c.heldAt = held, ts, time.Now()
		return completed
	}

	// Continuation line: append to the held event's message field.
	if c.held != nil && c.lineParser.messageKey != "" && !c.lineParser.looksLikeNewEntry(line) {
		if prev, ok := c.held[c.lineParser.messageKey].(string); ok {
			c.held[c.lineParser.messageKey] = prev + "\n" + line
			c.heldAt = time.Now()
		}
	}
	return nil
}

// finishHeldLocked finalizes and returns the held event (caller holds heldMu).
func (c *Client) finishHeldLocked() Event {
	if c.held == nil {
		return nil
	}
	event, ts := c.held, c.heldTS
	c.held = nil
	return c.finalize(event, ts)
}

// holdFlusher ships a held line that has seen no continuation for 30 seconds
// (equivalent to the Fluentd plugin's log_the_holded_line timer).
const holdTimeout = 30 * time.Second

func (c *Client) holdFlusher() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		c.heldMu.Lock()
		var event Event
		if c.held != nil && time.Since(c.heldAt) >= holdTimeout {
			event = c.finishHeldLocked()
		}
		c.heldMu.Unlock()
		if event != nil {
			c.SendEvents([]Event{event})
		}
	}
}

// marshalRecord renders a structured record as a JSON line (Fluentd plugin
// fallback for regex log types receiving structured input).
func marshalRecord(obj map[string]interface{}) string {
	b, err := json.Marshal(obj)
	if err != nil {
		return ""
	}
	return string(b)
}
