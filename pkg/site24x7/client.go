package site24x7

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Result tells the Fluent Bit engine what to do with the flushed chunk.
type Result int

const (
	ResultOK    Result = iota // chunk delivered
	ResultRetry               // transient failure: engine re-schedules the chunk
	ResultDrop                // permanent failure: chunk is discarded
)

// uploadPauseInterval matches S247_LOG_UPLOAD_CHECK_INTERVAL in the Fluentd
// plugin: after a license/limit 400, uploads pause for this long.
const uploadPauseInterval = 10 * time.Minute

// Client is one configured output instance (one [OUTPUT] section).
type Client struct {
	logtype    *LogTypeConfig
	timeParser *timeParser
	processor  *processor
	lineParser *lineParser
	httpClient *http.Client
	uploadURL  string
	hostname   string

	mu          sync.Mutex
	pausedUntil time.Time
	disabled    bool
	disabledMsg string

	// Held-line state for raw-line (regex) parsing: the newest matching line
	// waits for possible continuation lines (stack traces).
	heldMu      sync.Mutex
	held        Event
	heldTS      time.Time       // record timestamp of the held line
	heldAt      time.Time       // wall-clock time the held line last changed
	heldCreated time.Time       // wall-clock time the held line was first held
	heldMsg     strings.Builder // message + continuations; used once heldLines > 0
	heldLines   int             // continuation lines stitched so far
}

// NewClient validates the plugin configuration and builds the HTTP client.
func NewClient(cfg PluginConfig) (*Client, error) {
	logtype, err := DecodeLogTypeConfig(cfg.LogTypeConfig)
	if err != nil {
		return nil, err
	}

	tp, err := newTimeParser(logtype)
	if err != nil {
		return nil, err
	}

	readTimeout := 30 * time.Second
	if cfg.HTTPReadTimeout != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(cfg.HTTPReadTimeout)); err == nil && secs > 0 {
			readTimeout = time.Duration(secs) * time.Second
		}
	}

	// TLS certificate verification is ON by default. skip_ssl_verify=true is an
	// explicit, discouraged opt-out (e.g. transparent proxies with a private CA);
	// it disables authentication of the upload endpoint and exposes the API key
	// and log data to on-path attackers.
	skipVerify := false
	if strings.EqualFold(strings.TrimSpace(cfg.SkipSSLVerify), "true") {
		skipVerify = true
		log.Printf("[out_site24x7] WARNING: skip_ssl_verify=true — TLS certificate verification is disabled; the API key and logs can be intercepted by on-path attackers")
	}

	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: skipVerify},
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
	}
	if cfg.HTTPProxy != "" {
		proxyURL, err := url.Parse(cfg.HTTPProxy)
		if err != nil {
			return nil, fmt.Errorf("invalid http_proxy %q: %w", cfg.HTTPProxy, err)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}

	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}

	lp, err := newLineParser(logtype)
	if err != nil {
		return nil, err
	}

	c := &Client{
		logtype:    logtype,
		timeParser: tp,
		processor:  newProcessor(logtype),
		lineParser: lp,
		uploadURL:  "https://" + logtype.UploadDomain + "/upload",
		hostname:   hostname,
		httpClient: &http.Client{Transport: transport, Timeout: readTimeout},
	}
	if lp != nil {
		// Ship a held line once no continuation arrives within holdTimeout.
		go c.holdFlusher()
	}
	return c, nil
}

// LogType returns the configured Site24x7 log type name.
func (c *Client) LogType() string { return c.logtype.LogType }

// UploadURL returns the resolved upload endpoint.
func (c *Client) UploadURL() string { return c.uploadURL }

// SendEvents batches, compresses, and uploads events to Site24x7.
func (c *Client) SendEvents(events []Event) Result {
	if len(events) == 0 {
		return ResultOK
	}

	c.mu.Lock()
	if c.disabled {
		msg := c.disabledMsg
		c.mu.Unlock()
		log.Printf("[out_site24x7] dropping %d events: %s", len(events), msg)
		return ResultDrop
	}
	if now := time.Now(); now.Before(c.pausedUntil) {
		remaining := time.Until(c.pausedUntil).Round(time.Second)
		c.mu.Unlock()
		log.Printf("[out_site24x7] uploads paused for another %s (license/limit), dropping %d events", remaining, len(events))
		return ResultDrop
	}
	c.mu.Unlock()

	for _, batch := range batchEvents(events) {
		if result := c.sendBatch(batch); result != ResultOK {
			return result
		}
	}
	return ResultOK
}

func (c *Client) sendBatch(batch *uploadBatch) Result {
	payload := batch.payload()
	if payload == nil {
		return ResultDrop
	}

	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if _, err := gz.Write(payload); err != nil {
		log.Printf("[out_site24x7] gzip failed: %v", err)
		return ResultDrop
	}
	gz.Close()

	uploadID := newUploadID()
	req, err := http.NewRequest(http.MethodPost, c.uploadURL, bytes.NewReader(buf.Bytes()))
	if err != nil {
		log.Printf("[out_site24x7] building request failed: %v", err)
		return ResultDrop
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("X-DeviceKey", c.logtype.APIKey)
	req.Header.Set("X-LogType", c.logtype.LogType)
	req.Header.Set("X-StreamMode", "1")
	req.Header.Set("User-Agent", "FluentBit")
	req.Header.Set("Log-Size", strconv.Itoa(batch.logSize))
	req.Header.Set("upload-id", uploadID)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		log.Printf("[out_site24x7] [%s] error connecting to Site24x7: %v — will retry", uploadID, err)
		return ResultRetry
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusOK:
		if resp.Header.Get("x-uploadid") == "" {
			log.Printf("[out_site24x7] [%s] 200 without x-uploadid header — will retry", uploadID)
			return ResultRetry
		}
		log.Printf("[out_site24x7] [%s] uploaded %d events (%d bytes gzipped / %d log size). Upload Id: %s",
			uploadID, len(batch.events), buf.Len(), batch.logSize, resp.Header.Get("x-uploadid"))
		return ResultOK

	case resp.StatusCode == http.StatusBadRequest:
		return c.handleBadRequest(resp, uploadID)

	default:
		log.Printf("[out_site24x7] [%s] response code %d from Site24x7 — will retry", uploadID, resp.StatusCode)
		return ResultRetry
	}
}

// handleBadRequest mirrors the Fluentd plugin's handling of the diagnostic
// headers Site24x7 returns with HTTP 400.
func (c *Client) handleBadRequest(resp *http.Response, uploadID string) Result {
	header := func(name string) bool {
		return strings.EqualFold(resp.Header.Get(name), "true")
	}

	switch {
	case header("log_license_exceeds"):
		log.Printf("[out_site24x7] [%s] log license limit exceeded — pausing uploads for %s", uploadID, uploadPauseInterval)
		c.pause()
		return ResultDrop
	case header("blocked_logtype"):
		log.Printf("[out_site24x7] [%s] max upload limit reached for log type — pausing uploads for %s", uploadID, uploadPauseInterval)
		c.pause()
		return ResultDrop
	case strings.EqualFold(resp.Header.Get("api_upload_enabled"), "false"):
		return c.disable(uploadID, "API upload is not enabled for this log type")
	case header("invalid_logtype"):
		return c.disable(uploadID, "log type not present in this Site24x7 account")
	case header("invalid_account"):
		return c.disable(uploadID, "invalid Site24x7 account")
	default:
		log.Printf("[out_site24x7] [%s] upload failed with 400: %s", uploadID, resp.Status)
		return ResultDrop
	}
}

func (c *Client) pause() {
	c.mu.Lock()
	c.pausedUntil = time.Now().Add(uploadPauseInterval)
	c.mu.Unlock()
}

func (c *Client) disable(uploadID, reason string) Result {
	c.mu.Lock()
	c.disabled = true
	c.disabledMsg = reason + " — log collection stopped; fix the configuration and restart Fluent Bit"
	c.mu.Unlock()
	log.Printf("[out_site24x7] [%s] %s", uploadID, c.disabledMsg)
	return ResultDrop
}

func newUploadID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}
