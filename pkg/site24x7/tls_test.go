package site24x7

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A self-signed TLS server (httptest.NewTLSServer) stands in for a forged /
// untrusted endpoint. By default the client must refuse it; only an explicit
// skip_ssl_verify=true may accept it. Regression guard for the TLS-verification
// bypass reported against v1.0.0.
func TestTLSVerificationDefaults(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-uploadid", "test")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	events := []Event{{"message": "secret", "_zl_timestamp": int64(1)}}

	// Default config: verification on → self-signed cert rejected → retry.
	def, err := NewClient(PluginConfig{LogTypeConfig: encodeConfig(t, baseLogType())})
	if err != nil {
		t.Fatal(err)
	}
	def.uploadURL = server.URL
	if got := def.SendEvents(events); got != ResultRetry {
		t.Fatalf("default config accepted an untrusted TLS cert (got %v, want ResultRetry) — verification must be on by default", got)
	}

	// Explicit opt-out: verification off → upload succeeds.
	skip, err := NewClient(PluginConfig{LogTypeConfig: encodeConfig(t, baseLogType()), SkipSSLVerify: "true"})
	if err != nil {
		t.Fatal(err)
	}
	skip.uploadURL = server.URL
	if got := skip.SendEvents(events); got != ResultOK {
		t.Fatalf("skip_ssl_verify=true should accept the self-signed cert (got %v, want ResultOK)", got)
	}
}
