package parser

import (
	"fmt"
	"sync"
	"time"
)

// =============================================================
// SYN FLOOD TRACKING
// Per source IP: count SYNs and completed handshakes (SYN-ACKs)
// within a rolling window. A high SYN:complete ratio = flood.
// =============================================================

type floodState struct {
	synCount      uint64
	completeCount uint64
	windowStart   time.Time
}

// =============================================================
// SCAN TRACKING
// Per source IP -> dest IP: track distinct ports hit with SYN
// within a rolling window. Many ports = port scan.
// =============================================================

type ScanTracker struct {
	mutex sync.Mutex

	// srcIP -> dstIP -> dstPort -> timestamp
	ports map[string]map[string]map[uint16]time.Time

	// prevents repeated port scan alerts
	scanAlerted map[string]map[string]bool

	// srcIP -> flood state
	flood map[string]*floodState

	// prevents repeated flood alerts
	floodAlerted map[string]bool

	// optional global shutdown signal
	Shutdown chan struct{}
}

func NewScanTracker() *ScanTracker {
	return &ScanTracker{
		ports:        make(map[string]map[string]map[uint16]time.Time),
		scanAlerted:  make(map[string]map[string]bool),
		flood:        make(map[string]*floodState),
		floodAlerted: make(map[string]bool),
		Shutdown:     make(chan struct{}, 1),
	}
}

// Alert mirrors detection.Alert's shape without importing the detection
// package (avoids an import cycle: detection already imports parser).
type Alert struct {
	Time     time.Time
	Severity string
	Type     string
	SourceIP string
	Message  string
}

func (s *ScanTracker) ProcessPacket(packet *Packet, ts time.Time) *Alert {
	if packet == nil || packet.IPv4 == nil || packet.TCP == nil {
		return nil
	}

	srcIP := packet.IPv4.SrcIP
	dstIP := packet.IPv4.DstIP
	dstPort := packet.TCP.DstPort

	s.mutex.Lock()
	defer s.mutex.Unlock()

	// =============================================================
	// SYN FLOOD DETECTION
	// Runs on every TCP packet — SYNs increment the syn counter,
	// SYN-ACKs (completions coming back from the target) increment
	// the complete counter. We key on the *destination* IP for
	// SYN-ACKs since those are replies going back to the flooder.
	// =============================================================

	floodWindow := 10 * time.Second
	floodThreshold := 5.0 // SYN:complete ratio

	var alert *Alert

	if packet.TCP.SYN && !packet.TCP.ACK {
		// Outbound SYN — potential flood packet
		s.recordSYN(srcIP, ts, floodWindow)
		alert = s.checkFlood(srcIP, ts, floodThreshold)
	} else if packet.TCP.SYN && packet.TCP.ACK {
		// SYN-ACK response — a handshake completed from dstIP's perspective
		// The original flooder is the dst of this packet
		s.recordComplete(dstIP, ts, floodWindow)
	}

	// =============================================================
	// PORT SCAN DETECTION
	// Only pure SYNs (not SYN-ACK) count as scan probes
	// =============================================================

	if !packet.TCP.SYN || packet.TCP.ACK {
		return alert
	}

	scanWindow := 30 * time.Second

	if s.ports[srcIP] == nil {
		s.ports[srcIP] = make(map[string]map[uint16]time.Time)
	}
	if s.ports[srcIP][dstIP] == nil {
		s.ports[srcIP][dstIP] = make(map[uint16]time.Time)
	}

	// cleanup expired entries first
	for port, timestamp := range s.ports[srcIP][dstIP] {
		if ts.Sub(timestamp) > scanWindow {
			delete(s.ports[srcIP][dstIP], port)
		}
	}

	// record current port hit
	s.ports[srcIP][dstIP][dstPort] = ts

	if len(s.ports[srcIP][dstIP]) == 0 {
		delete(s.ports[srcIP], dstIP)
		if len(s.ports[srcIP]) == 0 {
			delete(s.ports, srcIP)
		}
		return alert
	}

	portCount := len(s.ports[srcIP][dstIP])

	if portCount >= 5 {
		if s.scanAlerted[srcIP] == nil {
			s.scanAlerted[srcIP] = make(map[string]bool)
		}
		if !s.scanAlerted[srcIP][dstIP] {
			s.scanAlerted[srcIP][dstIP] = true
			alert = &Alert{
				Time:     ts,
				Severity: "High",
				Type:     "Port Scan",
				SourceIP: srcIP,
				Message: fmt.Sprintf(
					"Port scan detected: %s -> %s hit %d ports within %s",
					srcIP, dstIP, portCount, scanWindow,
				),
			}
		}
	}

	return alert
}

// recordSYN increments the SYN counter for srcIP, resetting the
// window if it has expired.
func (s *ScanTracker) recordSYN(srcIP string, ts time.Time, window time.Duration) {
	state, exists := s.flood[srcIP]
	if !exists || ts.Sub(state.windowStart) > window {
		s.flood[srcIP] = &floodState{
			synCount:      1,
			completeCount: 0,
			windowStart:   ts,
		}
		// reset alert so a new flood window can alert again
		delete(s.floodAlerted, srcIP)
		return
	}
	state.synCount++
}

// recordComplete increments the completed handshake counter for srcIP.
func (s *ScanTracker) recordComplete(srcIP string, ts time.Time, window time.Duration) {
	state, exists := s.flood[srcIP]
	if !exists || ts.Sub(state.windowStart) > window {
		return
	}
	state.completeCount++
}

// checkFlood fires an alert if the SYN:complete ratio exceeds the threshold
// and enough SYNs have been seen to make the ratio meaningful.
func (s *ScanTracker) checkFlood(srcIP string, ts time.Time, threshold float64) *Alert {
	state, exists := s.flood[srcIP]
	if !exists {
		return nil
	}

	// require at least 10 SYNs before evaluating — avoids noise on startup
	if state.synCount < 10 {
		return nil
	}

	// avoid divide-by-zero: 0 completions with 10+ SYNs is worst case
	var ratio float64
	if state.completeCount == 0 {
		ratio = float64(state.synCount)
	} else {
		ratio = float64(state.synCount) / float64(state.completeCount)
	}

	if ratio >= threshold && !s.floodAlerted[srcIP] {
		s.floodAlerted[srcIP] = true
		return &Alert{
			Time:     ts,
			Severity: "Critical",
			Type:     "SYN Flood",
			SourceIP: srcIP,
			Message: fmt.Sprintf(
				"SYN flood detected: %s sent %d SYNs with %d completions (ratio %.1f:1, threshold %.1f:1) within %s",
				srcIP, state.synCount, state.completeCount, ratio, threshold, floodWindowDuration,
			),
		}
	}

	return nil
}

// floodWindowDuration mirrors the literal window used in ProcessPacket,
// kept here so checkFlood's alert message can reference it without
// threading an extra parameter through.
const floodWindowDuration = 10 * time.Second