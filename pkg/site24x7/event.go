package site24x7

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Event is one parsed log line ready for upload.
type Event map[string]interface{}

// normalizeRecord converts the msgpack-decoded Fluent Bit record
// (map[interface{}]interface{} with []byte strings) into plain JSON-able Go types.
func normalizeRecord(record map[interface{}]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(record))
	for k, v := range record {
		out[fmt.Sprintf("%v", k)] = normalizeValue(v)
	}
	return out
}

func normalizeValue(v interface{}) interface{} {
	switch val := v.(type) {
	case []byte:
		return string(val)
	case map[interface{}]interface{}:
		return normalizeRecord(val)
	case []interface{}:
		arr := make([]interface{}, len(val))
		for i, item := range val {
			arr[i] = normalizeValue(item)
		}
		return arr
	default:
		return v
	}
}

// lookup finds key in obj: exact match first, then case-insensitive
// (the Fluentd plugin tries key.downcase / key.capitalize).
func lookup(obj map[string]interface{}, key string) (interface{}, bool) {
	if v, ok := obj[key]; ok {
		return v, true
	}
	for k, v := range obj {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

// getJSONValue resolves a jsonPath entry against the record, supporting
// dotted keys for nested objects (parent may be a JSON string) and the
// "json-object" type which flattens an object into [{key,value}...].
func getJSONValue(obj map[string]interface{}, key, datatype string) interface{} {
	if obj == nil || key == "" {
		return nil
	}

	v, ok := lookup(obj, key)
	if !ok {
		if i := strings.Index(key, "."); i > 0 {
			parentVal, okParent := lookup(obj, key[:i])
			if !okParent {
				return nil
			}
			child := asObject(parentVal)
			if child == nil {
				return nil
			}
			return getJSONValue(child, key[i+1:], datatype)
		}
		return nil
	}

	if datatype == "json-object" {
		child := asObject(v)
		if child == nil {
			return nil
		}
		arr := make([]map[string]interface{}, 0, len(child))
		for k, val := range child {
			arr = append(arr, map[string]interface{}{"key": k, "value": stringify(val)})
		}
		return arr
	}
	return v
}

// asObject returns v as a JSON object, parsing it when it is a JSON string.
func asObject(v interface{}) map[string]interface{} {
	switch val := v.(type) {
	case map[string]interface{}:
		return val
	case string:
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(val), &m); err == nil {
			return m
		}
	}
	return nil
}

func stringify(v interface{}) string {
	switch val := v.(type) {
	case string:
		return val
	case nil:
		return ""
	default:
		if b, err := json.Marshal(val); err == nil {
			return string(b)
		}
		return fmt.Sprintf("%v", val)
	}
}

// BuildEvent converts one Fluent Bit record into a Site24x7 event:
//   - raw-line regex parsing when the logTypeConfig has a "regex" (with
//     stack-trace stitching, like the Fluentd plugin)
//   - jsonPath mapping when present
//   - resolves _zl_timestamp from the dateField (falling back to the record time)
//   - adds the s247agentuid host tag
//
// Returns nil when the record produces no usable fields (or is being held for
// possible continuation lines).
func (c *Client) BuildEvent(record map[interface{}]interface{}, ts time.Time) Event {
	if len(record) == 0 {
		return nil
	}
	obj := normalizeRecord(record)

	// Regex log type: parse the raw line in the plugin.
	if c.lineParser != nil && len(c.logtype.JSONPath) == 0 {
		if line, ok := rawLine(obj); ok {
			return c.buildFromLine(line, ts)
		}
		// Structured record for a regex log type: try its JSON form as a line.
		if event := c.buildFromLine(marshalRecord(obj), ts); event != nil {
			return event
		}
		return nil
	}

	// If the record is an unparsed single string (tail input without a parser:
	// {"log": "..."} or {"message": "..."}) and it looks like JSON, expand it
	// so jsonPath lookups work.
	if len(obj) == 1 {
		for _, k := range []string{"log", "message"} {
			if s, ok := obj[k].(string); ok {
				trimmed := strings.TrimSpace(s)
				if strings.HasPrefix(trimmed, "{") {
					if parsed := asObject(trimmed); parsed != nil {
						obj = parsed
					}
				}
				break
			}
		}
	}

	event := Event{}
	if len(c.logtype.JSONPath) > 0 {
		for _, entry := range c.logtype.JSONPath {
			key := entry.Key
			if key == "" {
				key = entry.Name
			}
			if value := getJSONValue(obj, key, entry.Type); value != nil {
				event[entry.Name] = value
			}
		}
	} else {
		for k, v := range obj {
			event[k] = v
		}
	}
	if len(event) == 0 {
		return nil
	}
	return c.finalize(event, ts)
}

// finalize resolves the timestamp, adds metadata, and runs the processing
// pipeline. Returns nil when a filter drops the event.
func (c *Client) finalize(event Event, ts time.Time) Event {
	// Timestamp resolution: dateField via dateFormat, else the record time.
	var millis int64
	if c.logtype.DateField != "" {
		if raw, ok := lookup(event, c.logtype.DateField); ok {
			millis = c.timeParser.timestampMillis(stringify(raw))
		}
	}
	if millis == 0 {
		millis = ts.UnixMilli()
	}
	event["_zl_timestamp"] = millis
	event["s247agentuid"] = c.hostname

	// Masking → hashing → derived fields → filters → ignored fields,
	// as configured in the Log Profile.
	if !c.processor.apply(event) {
		return nil
	}
	return event
}

// sizeExclusionPrefixes matches the Fluentd plugin's log_size_calculation.
var sizeExclusionPrefixes = []string{"_zl", "s247", "inode"}

// logSize returns the billable size of an event (sum of value bytes,
// excluding internal fields).
func (e Event) logSize() int {
	size := 0
	for field, value := range e {
		excluded := false
		for _, prefix := range sizeExclusionPrefixes {
			if strings.HasPrefix(field, prefix) {
				excluded = true
				break
			}
		}
		if !excluded {
			size += len(stringify(value))
		}
	}
	return size
}
