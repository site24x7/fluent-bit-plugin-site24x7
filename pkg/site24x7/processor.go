package site24x7

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"regexp"
	"strings"
)

// generalPattern means "the whole value" in masking/hashing configs.
const generalPattern = "(.*)"

type maskRule struct {
	re          *regexp.Regexp
	general     bool
	replacement string
}

type hashRule struct {
	re      *regexp.Regexp
	general bool
}

type filterRule struct {
	re    *regexp.Regexp
	match bool
}

// processor applies the Log Profile's masking, hashing, derived-field, and
// filter configuration to events, mirroring fluent-plugin-site24x7's
// data_collector pipeline (mask → hash → derive → filter → drop ignored).
type processor struct {
	masking map[string]maskRule
	hashing map[string]hashRule
	derived map[string][]*regexp.Regexp
	filters map[string]filterRule
	ignored []string
}

// compilePattern compiles a pattern from the logTypeConfig. Python/Ruby-style
// named groups ((?P<n>) and (?<n>)) are normalized to Go's (?P<n>) syntax.
func compilePattern(pattern string) (*regexp.Regexp, error) {
	normalized := strings.ReplaceAll(pattern, "(?P<", "(?<")
	normalized = strings.ReplaceAll(normalized, "(?<", "(?P<")
	return regexp.Compile(normalized)
}

func newProcessor(cfg *LogTypeConfig) *processor {
	p := &processor{
		masking: map[string]maskRule{},
		hashing: map[string]hashRule{},
		derived: map[string][]*regexp.Regexp{},
		filters: map[string]filterRule{},
		ignored: cfg.IgnoredFields,
	}

	for field, rule := range cfg.MaskingConfig {
		re, err := compilePattern(rule.Regex)
		if err != nil {
			log.Printf("[out_site24x7] ignoring invalid masking regex for %q: %v", field, err)
			continue
		}
		p.masking[field] = maskRule{re: re, general: rule.Regex == generalPattern, replacement: rule.String}
	}

	for field, rule := range cfg.HashingConfig {
		re, err := compilePattern(rule.Regex)
		if err != nil {
			log.Printf("[out_site24x7] ignoring invalid hashing regex for %q: %v", field, err)
			continue
		}
		p.hashing[field] = hashRule{re: re, general: rule.Regex == generalPattern}
	}

	for field, patterns := range cfg.DerivedConfig {
		for _, pattern := range patterns {
			// The console double-escapes derived patterns (the Fluentd plugin
			// applies gsub('\\\\','\\')); normalize before compiling.
			re, err := compilePattern(strings.ReplaceAll(pattern, `\\`, `\`))
			if err != nil {
				log.Printf("[out_site24x7] ignoring invalid derived regex for %q: %v", field, err)
				continue
			}
			p.derived[field] = append(p.derived[field], re)
		}
	}

	for field, rule := range cfg.FilterConfig {
		if len(rule.Values) == 0 {
			continue
		}
		parts := make([]string, 0, len(rule.Values))
		for _, v := range rule.Values {
			if rule.Exact {
				v = `\A(?:` + v + `)\z`
			}
			parts = append(parts, v)
		}
		re, err := compilePattern(strings.Join(parts, "|"))
		if err != nil {
			log.Printf("[out_site24x7] ignoring invalid filter for %q: %v", field, err)
			continue
		}
		p.filters[field] = filterRule{re: re, match: rule.Match}
	}
	return p
}

// apply mutates the event in place. Returns false when the event must be
// dropped because a filter did not match.
func (p *processor) apply(event Event) bool {
	p.applyMasking(event)
	p.applyHashing(event)
	p.applyDerived(event)
	if !p.filtersMatched(event) {
		return false
	}
	for _, field := range p.ignored {
		delete(event, field)
	}
	return true
}

func (p *processor) applyMasking(event Event) {
	for field, rule := range p.masking {
		value, ok := event[field].(string)
		if !ok {
			continue
		}
		if rule.general {
			event[field] = rule.replacement
			continue
		}
		event[field] = replaceGroups(rule.re, value, func(string) string { return rule.replacement })
	}
}

func (p *processor) applyHashing(event Event) {
	for field, rule := range p.hashing {
		value, ok := event[field].(string)
		if !ok {
			continue
		}
		if rule.general {
			event[field] = sha256Hex(value)
			continue
		}
		event[field] = replaceGroups(rule.re, value, sha256Hex)
	}
}

func (p *processor) applyDerived(event Event) {
	for field, regexes := range p.derived {
		value, ok := event[field].(string)
		if !ok {
			continue
		}
		for _, re := range regexes {
			match := re.FindStringSubmatch(value)
			if match == nil {
				continue
			}
			for i, name := range re.SubexpNames() {
				if i > 0 && name != "" {
					event[name] = match[i]
				}
			}
			break
		}
	}
}

func (p *processor) filtersMatched(event Event) bool {
	for field, rule := range p.filters {
		matched := false
		if value, ok := lookup(event, field); ok {
			matched = rule.re.MatchString(stringify(value))
		}
		// match=true: keep only matching events; match=false: drop matches.
		if rule.match != matched {
			return false
		}
	}
	return true
}

// replaceGroups rewrites value by replacing capture group 1 of every match
// (or the whole match when the pattern has no groups) with repl(matched text).
func replaceGroups(re *regexp.Regexp, value string, repl func(string) string) string {
	locations := re.FindAllStringSubmatchIndex(value, -1)
	if locations == nil {
		return value
	}
	var b strings.Builder
	last := 0
	for _, loc := range locations {
		start, end := loc[0], loc[1]
		if len(loc) >= 4 && loc[2] >= 0 {
			start, end = loc[2], loc[3]
		}
		if start < last {
			continue
		}
		b.WriteString(value[last:start])
		b.WriteString(repl(value[start:end]))
		last = end
	}
	b.WriteString(value[last:])
	return b.String()
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
