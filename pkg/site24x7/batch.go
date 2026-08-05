package site24x7

import (
	"encoding/json"
	"log"
)

// Limits identical to fluent-plugin-site24x7.
const (
	maxRecordCount   = 500
	maxRecordSize    = 1_000_000 // 1 MB per event
	maxBatchSize     = 5_000_000 // 5 MB (uncompressed) per upload
	truncationSuffix = "##TRUNCATED###"
)

// uploadBatch is one HTTP payload: pre-marshaled events plus the billable size.
type uploadBatch struct {
	events  []json.RawMessage
	size    int // serialized bytes, for the 5 MB cap
	logSize int // billable size, sent in the Log-Size header
}

// payload renders the batch as a JSON array.
func (b *uploadBatch) payload() []byte {
	out, err := json.Marshal(b.events)
	if err != nil {
		return nil
	}
	return out
}

// batchEvents splits events into upload batches, truncating oversized events.
func batchEvents(events []Event) []*uploadBatch {
	var batches []*uploadBatch
	current := &uploadBatch{}

	for _, event := range events {
		raw, err := json.Marshal(event)
		if err != nil {
			log.Printf("[out_site24x7] dropping unserializable event: %v", err)
			continue
		}
		if len(raw) > maxRecordSize {
			raw = truncateEvent(event, len(raw))
			if raw == nil {
				continue
			}
		}

		if len(current.events) >= maxRecordCount || current.size+len(raw) > maxBatchSize {
			if len(current.events) > 0 {
				batches = append(batches, current)
			}
			current = &uploadBatch{}
		}
		current.events = append(current.events, raw)
		current.size += len(raw)
		current.logSize += event.logSize()
	}
	if len(current.events) > 0 {
		batches = append(batches, current)
	}
	return batches
}

// truncateEvent shrinks the largest string field so the serialized event fits
// within maxRecordSize, appending the truncation marker. Returns nil when the
// event cannot be shrunk enough.
func truncateEvent(event Event, serializedLen int) json.RawMessage {
	largestField := ""
	largestLen := 0
	for field, value := range event {
		if s, ok := value.(string); ok && len(s) > largestLen {
			largestField, largestLen = field, len(s)
		}
	}

	overflow := serializedLen - maxRecordSize + len(truncationSuffix)
	if largestField == "" || largestLen <= overflow {
		log.Printf("[out_site24x7] dropping event larger than %d bytes that has no truncatable field", maxRecordSize)
		return nil
	}

	s := event[largestField].(string)
	event[largestField] = s[:largestLen-overflow] + truncationSuffix

	raw, err := json.Marshal(event)
	if err != nil || len(raw) > maxRecordSize {
		log.Printf("[out_site24x7] dropping event still larger than %d bytes after truncation", maxRecordSize)
		return nil
	}
	return raw
}
