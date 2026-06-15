package detection

import (
	"fmt"
	"sync"
	"time"

	"gosentinel/parser"
)

type ARPSpoofDetector struct {
	mu      sync.RWMutex
	ipToMAC map[string]string
}

func NewARPSpoofDetector() *ARPSpoofDetector {
	return &ARPSpoofDetector{
		ipToMAC: make(map[string]string),
	}
}

func (d *ARPSpoofDetector) Process(pkt *parser.ARPPacket) *Alert {
	if pkt == nil {
		return nil
	}

	ip := pkt.SenderIP.String()
	mac := pkt.SenderMAC.String()

	d.mu.Lock()
	defer d.mu.Unlock()

	knownMAC, exists := d.ipToMAC[ip]

	// First time seeing this IP
	if !exists {
		d.ipToMAC[ip] = mac
		return nil
	}

	// Same mapping as before
	if knownMAC == mac {
		return nil
	}

	// IP changed MAC address
	alert := &Alert{
		Time:     time.Now(),
		Severity: "High",
		Type:     "ARP Spoofing",
		SourceIP: ip,
		Message: fmt.Sprintf(
			"IP %s changed MAC address from %s to %s",
			ip,
			knownMAC,
			mac,
		),
	}

	// Update the table so future packets use the newest mapping
	d.ipToMAC[ip] = mac

	return alert
}

func (d *ARPSpoofDetector) GetMAC(ip string) (string, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	mac, exists := d.ipToMAC[ip]
	return mac, exists
}

func (d *ARPSpoofDetector) MappingCount() int {
	d.mu.RLock()
	defer d.mu.RUnlock()

	return len(d.ipToMAC)
}
