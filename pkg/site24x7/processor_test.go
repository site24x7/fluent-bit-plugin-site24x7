package site24x7

import (
	"testing"
	"time"
)

// Mirrors the UAT test config: mask module, hash the username in login
// messages, derive the order ID, drop INFO events.
func processorLogType() map[string]interface{} {
	lt := baseLogType()
	lt["dateFormat"] = "unix_ms"
	lt["jsonPath"] = []map[string]string{
		{"name": "level"}, {"name": "module"}, {"name": "time"}, {"name": "message"},
	}
	lt["maskingConfig"] = map[string]interface{}{
		"module": map[string]string{"regex": "(.*)", "string": "__MOD__"},
	}
	lt["hashingConfig"] = map[string]interface{}{
		"message": map[string]string{"regex": `login successful for\s(.*)`},
	}
	lt["derivedConfig"] = map[string]interface{}{
		"message": []string{`order\sORD-(?<message_OrderId>\d+):`},
	}
	lt["filterConfig"] = map[string]interface{}{
		"level": map[string]interface{}{"values": []string{"INFO"}, "match": false, "exact": true},
	}
	return lt
}

func buildTestEvent(t *testing.T, client *Client, level, module, message string) Event {
	t.Helper()
	return client.BuildEvent(map[interface{}]interface{}{
		"level":   []byte(level),
		"module":  []byte(module),
		"time":    []byte("1700000000123"),
		"message": []byte(message),
	}, time.Now())
}

func TestProcessorMaskHashDerive(t *testing.T) {
	client := testClient(t, processorLogType())

	// Login line: module masked, username hashed.
	event := buildTestEvent(t, client, "WARN", "auth", "User login successful for user1")
	if event == nil {
		t.Fatal("WARN event should be kept")
	}
	if event["module"] != "__MOD__" {
		t.Fatalf("masking failed: %v", event["module"])
	}
	wantHash := sha256Hex("user1")
	if event["message"] != "User login successful for "+wantHash {
		t.Fatalf("hashing failed: %v", event["message"])
	}

	// Order line: derived field extracted.
	event = buildTestEvent(t, client, "ERROR", "orders", "Failed to process order ORD-4412: timeout")
	if event == nil {
		t.Fatal("ERROR event should be kept")
	}
	if event["message_OrderId"] != "4412" {
		t.Fatalf("derived field failed: %v", event["message_OrderId"])
	}
	if event["message"] != "Failed to process order ORD-4412: timeout" {
		t.Fatalf("message should be unchanged: %v", event["message"])
	}
}

func TestProcessorFilterDropsMatches(t *testing.T) {
	client := testClient(t, processorLogType())

	// filterConfig: values [INFO], match=false, exact=true → INFO dropped.
	if event := buildTestEvent(t, client, "INFO", "billing", "Payment gateway latency above threshold"); event != nil {
		t.Fatalf("INFO event should be dropped, got %+v", event)
	}
	if event := buildTestEvent(t, client, "ERROR", "orders", "boom"); event == nil {
		t.Fatal("ERROR event should be kept")
	}
	// exact=true must not drop on substring.
	if event := buildTestEvent(t, client, "INFOX", "orders", "boom"); event == nil {
		t.Fatal("INFOX should not match exact INFO filter")
	}
}

func TestProcessorFilterKeepsMatches(t *testing.T) {
	lt := processorLogType()
	lt["filterConfig"] = map[string]interface{}{
		"level": map[string]interface{}{"values": []string{"ERROR", "WARN"}, "match": true, "exact": true},
	}
	client := testClient(t, lt)

	if event := buildTestEvent(t, client, "INFO", "m", "x"); event != nil {
		t.Fatal("INFO should be dropped by keep-filter")
	}
	if event := buildTestEvent(t, client, "WARN", "m", "x"); event == nil {
		t.Fatal("WARN should be kept by keep-filter")
	}
}

func TestProcessorIgnoredFields(t *testing.T) {
	lt := processorLogType()
	delete(lt, "filterConfig")
	lt["ignored_fields"] = []string{"module"}
	client := testClient(t, lt)

	event := buildTestEvent(t, client, "INFO", "auth", "hello")
	if event == nil {
		t.Fatal("expected event")
	}
	if _, ok := event["module"]; ok {
		t.Fatal("ignored field not removed")
	}
}

func TestCompilePatternNamedGroups(t *testing.T) {
	for _, pattern := range []string{`(?P<id>\d+)`, `(?<id>\d+)`} {
		re, err := compilePattern(pattern)
		if err != nil {
			t.Fatalf("%s: %v", pattern, err)
		}
		if m := re.FindStringSubmatch("abc 42"); m == nil || m[1] != "42" {
			t.Fatalf("%s: unexpected match %v", pattern, m)
		}
	}
}
