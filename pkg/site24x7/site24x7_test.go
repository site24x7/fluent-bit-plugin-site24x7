package site24x7

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func encodeConfig(t *testing.T, cfg map[string]interface{}) string {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// unpadded base64url, as produced by the Site24x7 console
	return strings.TrimRight(base64.URLEncoding.EncodeToString(raw), "=")
}

func testClient(t *testing.T, logtype map[string]interface{}) *Client {
	t.Helper()
	client, err := NewClient(PluginConfig{LogTypeConfig: encodeConfig(t, logtype)})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func baseLogType() map[string]interface{} {
	return map[string]interface{}{
		"uploadDomain": "logc.site24x7.com",
		"apiKey":       "test-key",
		"logType":      "TestLog",
		"dateField":    "time",
		"dateFormat":   "%Y-%m-%dT%H:%M:%S%z",
	}
}

func TestDecodeLogTypeConfig(t *testing.T) {
	cfg, err := DecodeLogTypeConfig(encodeConfig(t, baseLogType()))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UploadDomain != "logc.site24x7.com" || cfg.APIKey != "test-key" || cfg.LogType != "TestLog" {
		t.Fatalf("unexpected decode: %+v", cfg)
	}

	for _, bad := range []string{"", "!!!", encodeConfig(t, map[string]interface{}{"apiKey": "x"})} {
		if _, err := DecodeLogTypeConfig(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestTimestampFormats(t *testing.T) {
	cases := []struct {
		format string
		tz     string
		value  string
		want   int64
	}{
		{"unix", "", "1700000000", 1700000000000},
		{"unix_ms", "", "1700000000123", 1700000000123},
		{"%Y-%m-%dT%H:%M:%S%z", "", "2026-08-04T10:00:00+0000", 1785837600000},
		{"%Y-%m-%dT%H:%M:%S.%f%z", "", "2026-08-04T10:00:00.123456+0000", 1785837600123},
		// no %z in format: timezone from logTypeConfig (+0530 → 04:30 UTC)
		{"%Y-%m-%d %H:%M:%S", "+0530", "2026-08-04 10:00:00", 1785817800000},
	}
	for _, tc := range cases {
		lt := baseLogType()
		lt["dateFormat"] = tc.format
		if tc.tz != "" {
			lt["timezone"] = tc.tz
		}
		cfg, err := DecodeLogTypeConfig(encodeConfig(t, lt))
		if err != nil {
			t.Fatal(err)
		}
		tp, err := newTimeParser(cfg)
		if err != nil {
			t.Fatalf("%s: %v", tc.format, err)
		}
		if got := tp.timestampMillis(tc.value); got != tc.want {
			t.Errorf("%s(%s): got %d, want %d", tc.format, tc.value, got, tc.want)
		}
	}
}

func TestBuildEventJSONPath(t *testing.T) {
	lt := baseLogType()
	lt["dateFormat"] = "unix_ms"
	lt["jsonPath"] = []map[string]string{
		{"name": "time", "key": "timestamp"},
		{"name": "level", "key": "severity"},
		{"name": "message", "key": "msg"},
		{"name": "props", "key": "details", "type": "json-object"},
		{"name": "region", "key": "meta.region"},
	}
	client := testClient(t, lt)

	record := map[interface{}]interface{}{
		"timestamp": []byte("1700000000123"),
		"severity":  []byte("INFO"),
		"msg":       []byte("hello world"),
		"details":   map[interface{}]interface{}{"a": []byte("1")},
		"meta":      []byte(`{"region":"us-east"}`),
	}
	event := client.BuildEvent(record, time.Now())
	if event == nil {
		t.Fatal("expected event")
	}
	if event["level"] != "INFO" || event["message"] != "hello world" || event["region"] != "us-east" {
		t.Fatalf("unexpected event: %+v", event)
	}
	if event["_zl_timestamp"] != int64(1700000000123) {
		t.Fatalf("bad timestamp: %v", event["_zl_timestamp"])
	}
	if _, ok := event["s247agentuid"]; !ok {
		t.Fatal("missing s247agentuid")
	}
	props, ok := event["props"].([]map[string]interface{})
	if !ok || len(props) != 1 || props[0]["key"] != "a" || props[0]["value"] != "1" {
		t.Fatalf("bad json-object flattening: %+v", event["props"])
	}
}

func TestBuildEventUnwrapsSingleLogKey(t *testing.T) {
	lt := baseLogType()
	lt["dateFormat"] = "unix_ms"
	lt["jsonPath"] = []map[string]string{
		{"name": "message", "key": "msg"},
	}
	client := testClient(t, lt)

	record := map[interface{}]interface{}{
		"log": []byte(`{"msg": "from tail", "time": 1700000000123}`),
	}
	event := client.BuildEvent(record, time.Now())
	if event == nil || event["message"] != "from tail" {
		t.Fatalf("unexpected event: %+v", event)
	}
}

func TestBatchingLimits(t *testing.T) {
	var events []Event
	for i := 0; i < maxRecordCount+10; i++ {
		events = append(events, Event{"message": "x", "_zl_timestamp": int64(1)})
	}
	batches := batchEvents(events)
	if len(batches) != 2 || len(batches[0].events) != maxRecordCount || len(batches[1].events) != 10 {
		t.Fatalf("bad record-count batching: %d batches", len(batches))
	}

	// Oversized event gets truncated, not dropped.
	big := Event{"message": strings.Repeat("a", maxRecordSize+500)}
	batches = batchEvents([]Event{big})
	if len(batches) != 1 || len(batches[0].events) != 1 {
		t.Fatal("oversized event should be truncated and kept")
	}
	if len(batches[0].events[0]) > maxRecordSize {
		t.Fatal("event not truncated below limit")
	}
	if !strings.Contains(string(batches[0].events[0]), truncationSuffix) {
		t.Fatal("missing truncation suffix")
	}
}

func TestLogSizeExcludesInternalFields(t *testing.T) {
	e := Event{"message": "12345", "_zl_timestamp": int64(1700000000123), "s247agentuid": "host1"}
	if got := e.logSize(); got != 5 {
		t.Fatalf("logSize = %d, want 5", got)
	}
}

func TestSendEventsResponses(t *testing.T) {
	type serverBehavior struct {
		status  int
		headers map[string]string
		want    Result
	}
	cases := []serverBehavior{
		{200, map[string]string{"x-uploadid": "abc"}, ResultOK},
		{200, nil, ResultRetry}, // 200 without x-uploadid
		{500, nil, ResultRetry},
		{400, nil, ResultDrop},
		{400, map[string]string{"log_license_exceeds": "True"}, ResultDrop},
		{400, map[string]string{"invalid_account": "True"}, ResultDrop},
	}

	for i, tc := range cases {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-DeviceKey") == "" || r.Header.Get("Content-Encoding") != "gzip" ||
				r.Header.Get("X-StreamMode") != "1" || r.Header.Get("Log-Size") == "" {
				t.Errorf("case %d: missing required headers: %+v", i, r.Header)
			}
			for k, v := range tc.headers {
				w.Header().Set(k, v)
			}
			w.WriteHeader(tc.status)
		}))

		client := testClient(t, baseLogType())
		client.uploadURL = server.URL // point at the test server (http)

		got := client.SendEvents([]Event{{"message": "hello", "_zl_timestamp": int64(1)}})
		if got != tc.want {
			t.Errorf("case %d (status %d %v): got %v, want %v", i, tc.status, tc.headers, got, tc.want)
		}
		server.Close()
	}
}

func TestPauseAndDisable(t *testing.T) {
	client := testClient(t, baseLogType())

	client.pause()
	if got := client.SendEvents([]Event{{"m": "x"}}); got != ResultDrop {
		t.Fatalf("paused client should drop, got %v", got)
	}

	client.pausedUntil = time.Time{}
	client.disable("test", "invalid account")
	if got := client.SendEvents([]Event{{"m": "x"}}); got != ResultDrop {
		t.Fatalf("disabled client should drop, got %v", got)
	}
}
