package detection

import (
	"fmt"
	"sync"
	"time"

	"gosentinel/parser"
)

type DNSPoisonDetector struct {
	mu sync.Mutex

	// TXID tracking
	pending map[uint16]pendingEntry

	// domain → last seen time (for repeated query detection)
	domainLastSeen map[string]time.Time

	// domain → last seen IP (for IP change detection)
	domainLastIP map[string]string

	// how fast is "too fast" for repeated queries
	repeatWindow time.Duration
}

type pendingEntry struct {
	domain    string
	timestamp time.Time
}

func NewDNSPoisonDetector() *DNSPoisonDetector {
	return &DNSPoisonDetector{
		pending:        make(map[uint16]pendingEntry),
		domainLastSeen: make(map[string]time.Time),
		domainLastIP:   make(map[string]string),
		repeatWindow:   3 * time.Second,
	}
}

func (d *DNSPoisonDetector) Process(pkt *parser.DNSPacket, sourceIP string) *Alert {
	if pkt == nil {
		return nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	// -------------------------
	// CASE 1: QUERY
	// -------------------------
	if !pkt.IsResponse {
		if pkt.QueryName == "" {
			return nil
		}

		now := time.Now()

		if last, exists := d.domainLastSeen[pkt.QueryName]; exists {
			if now.Sub(last) < d.repeatWindow {
				alert := &Alert{
					Time:     now,
					Severity: "Low",
					Type:     "DNS Behavior",
					Message: fmt.Sprintf(
						"Repeated DNS queries for %s within %v",
						pkt.QueryName,
						d.repeatWindow,
					),
					SourceIP: sourceIP,
				}

				d.domainLastSeen[pkt.QueryName] = now
				d.pending[pkt.ID] = pendingEntry{
					domain:    pkt.QueryName,
					timestamp: now,
				}

				return alert
			}
		}

		d.domainLastSeen[pkt.QueryName] = now
		d.pending[pkt.ID] = pendingEntry{
			domain:    pkt.QueryName,
			timestamp: now,
		}

		return nil
	}

	// -------------------------
	// CASE 2: RESPONSE
	// -------------------------

	entry, exists := d.pending[pkt.ID]

	if !exists {
		return &Alert{
			Time:     time.Now(),
			Severity: "High",
			Type:     "DNS Anomaly",
			Message: fmt.Sprintf(
				"DNS response with no matching query (TXID=%d)",
				pkt.ID,
			),
			SourceIP: sourceIP,
		}
	}

	delete(d.pending, pkt.ID)

	// -------------------------
	// IP CHANGE DETECTION
	// -------------------------
	if pkt.AnswerIP != "" {
		if lastIP, seen := d.domainLastIP[entry.domain]; seen {
			if lastIP != pkt.AnswerIP {
				// Update to new IP and alert
				d.domainLastIP[entry.domain] = pkt.AnswerIP
				return &Alert{
					Time:     time.Now(),
					Severity: "High",
					Type:     "DNS Poisoning",
					Message: fmt.Sprintf(
						"DNS answer IP changed for %s: was %s, now %s",
						entry.domain,
						lastIP,
						pkt.AnswerIP,
					),
					SourceIP: sourceIP,
				}
			}
		} else {
			// First time seeing this domain, learn the IP
			d.domainLastIP[entry.domain] = pkt.AnswerIP
		}
	}

	return nil
}
