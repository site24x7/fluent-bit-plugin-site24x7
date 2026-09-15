package site24x7

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// JSONPathEntry maps a source field in the incoming record ("key", possibly
// dotted for nested lookups) to a field name of the Site24x7 Log Type ("name").
type JSONPathEntry struct {
	Name string `json:"name"`
	Key  string `json:"key"`
	Type string `json:"type"`
}

// MaskRuleConfig masks the part of the field matched by Regex (capture group 1)
// with String.
type MaskRuleConfig struct {
	Regex  string `json:"regex"`
	String string `json:"string"`
}

// HashRuleConfig replaces the part of the field matched by Regex (capture
// group 1) with its SHA-256 hex digest.
type HashRuleConfig struct {
	Regex string `json:"regex"`
}

// FilterRuleConfig keeps or drops events based on a field value.
// Match=true keeps only matching events; Match=false drops matching events.
type FilterRuleConfig struct {
	Values []string `json:"values"`
	Match  bool     `json:"match"`
	Exact  bool     `json:"exact"`
}

// LogTypeConfig is the decoded form of the base64url string copied from the
// Site24x7 web console (Admin > AppLogs > Log Profile).
// Unknown keys are preserved in Raw for forward compatibility.
type LogTypeConfig struct {
	UploadDomain  string                      `json:"uploadDomain"`
	APIKey        string                      `json:"apiKey"`
	LogType       string                      `json:"logType"`
	DateField     string                      `json:"dateField"`
	DateFormat    string                      `json:"dateFormat"`
	Timezone      string                      `json:"timezone"`
	Regex         string                      `json:"regex"`
	DateRegex     string                      `json:"dateRegex"`
	JSONPath      []JSONPathEntry             `json:"jsonPath"`
	MaskingConfig map[string]MaskRuleConfig   `json:"maskingConfig"`
	HashingConfig map[string]HashRuleConfig   `json:"hashingConfig"`
	FilterConfig  map[string]FilterRuleConfig `json:"filterConfig"`
	DerivedConfig map[string][]string         `json:"derivedConfig"`
	IgnoredFields []string                    `json:"ignored_fields"`

	Raw map[string]json.RawMessage `json:"-"`
}

// DecodeLogTypeConfig decodes the base64url-encoded (unpadded) logTypeConfig
// string, matching the Fluentd plugin's base64_url_decode.
func DecodeLogTypeConfig(encoded string) (*LogTypeConfig, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, fmt.Errorf("log_type_config is required; copy it from Site24x7 > Admin > AppLogs > Log Profile")
	}

	// Convert base64url alphabet to standard and fix padding.
	normalized := strings.NewReplacer("-", "+", "_", "/").Replace(encoded)
	if pad := len(normalized) % 4; pad != 0 {
		normalized += strings.Repeat("=", 4-pad)
	}

	decoded, err := base64.StdEncoding.DecodeString(normalized)
	if err != nil {
		return nil, fmt.Errorf("log_type_config is not valid base64: %w", err)
	}

	cfg := &LogTypeConfig{}
	if err := json.Unmarshal(decoded, cfg); err != nil {
		return nil, fmt.Errorf("log_type_config is not valid JSON after decoding: %w", err)
	}
	if err := json.Unmarshal(decoded, &cfg.Raw); err != nil {
		return nil, fmt.Errorf("log_type_config is not a JSON object: %w", err)
	}

	if cfg.UploadDomain == "" {
		return nil, fmt.Errorf("log_type_config has no uploadDomain")
	}
	if cfg.APIKey == "" {
		return nil, fmt.Errorf("log_type_config has no apiKey")
	}
	if cfg.LogType == "" {
		return nil, fmt.Errorf("log_type_config has no logType")
	}
	return cfg, nil
}

// PluginConfig holds the raw values read from the [OUTPUT] section of the
// Fluent Bit configuration. All fields except LogTypeConfig are optional.
type PluginConfig struct {
	LogTypeConfig   string // required, base64url string from Site24x7
	HTTPProxy       string // e.g. http://user:pass@proxy:8080 (default: honor HTTP(S)_PROXY env)
	HTTPReadTimeout string // seconds, default 30
	SkipSSLVerify   string // "true" disables TLS verification (default: false — verify)
}
