package detection

import (
	"testing"
	"time"

	"gosentinel/parser"
)

// ─────────────────────────────────────────────────────────────────────────────
// helpers
// ─────────────────────────────────────────────────────────────────────────────

// frozenBaseline builds a simple snapshot without running a full Baseline cycle.
func frozenBaseline(meanPPS, stddevPPS float64, protoShares map[string]float64) *BaselineSnapshot {
	return &BaselineSnapshot{
		StartTime:     time.Now().Add(-60 * time.Second),
		EndTime:       time.Now(),
		TotalPackets:  1000,
		MeanPPS:       meanPPS,
		StddevPPS:     stddevPPS,
		PeakPPS:       meanPPS + 2*stddevPPS,
		ProtocolShare: protoShares,
	}
}

func defaultCfg() AnomalyConfig {
	cfg := DefaultAnomalyConfig()
	cfg.EvalWindow = 5 * time.Second
	return cfg
}

// pump sends n TCP packets into the detector spread across the window.
func pump(d *AnomalyDetector, n int, now time.Time) {
	pkt := &parser.Packet{
		IPv4: &parser.IPv4Packet{SrcIP: "10.0.0.1", Protocol: 6},
		TCP:  &parser.TCPPacket{},
	}
	for i := 0; i < n; i++ {
		// spread across 4 of the 5 window seconds so pruning doesn't eat them
		offset := time.Duration(i%4) * time.Second
		d.ObservePacket(pkt, now.Add(-offset))
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// tests
// ─────────────────────────────────────────────────────────────────────────────

func TestAnomaly_NoAlertsUnderNormalLoad(t *testing.T) {
	snap := frozenBaseline(100, 10, map[string]float64{
		ProtoTCP: 0.90,
		ProtoUDP: 0.10,
	})
	d := NewAnomalyDetector(snap, defaultCfg())

	now := time.Now()
	// 100 pps × 5s = 500 packets — exactly at mean, well inside 3σ
	pump(d, 500, now)

	alerts := d.Evaluate(now)
	for _, a := range alerts {
		if a.Type == "ANOMALY_RATE_SPIKE" {
			t.Errorf("unexpected rate spike alert at normal load: %s", a.Message)
		}
	}
}

func TestAnomaly_RateSpikeDetected(t *testing.T) {
	// baseline: 10 pps mean, 2 pps stddev → upper = 10 + 3×2 = 16 pps
	snap := frozenBaseline(10, 2, map[string]float64{ProtoTCP: 1.0})
	d := NewAnomalyDetector(snap, defaultCfg())

	now := time.Now()
	// 50 pps × 5s = 250 packets — way above 16 pps threshold
	pump(d, 250, now)

	alerts := d.Evaluate(now)

	found := false
	for _, a := range alerts {
		if a.Type == "ANOMALY_RATE_SPIKE" {
			found = true
			if a.Severity != SeverityHigh {
				t.Errorf("expected HIGH severity, got %s", a.Severity)
			}
		}
	}
	if !found {
		t.Error("expected ANOMALY_RATE_SPIKE alert, got none")
	}
}

func TestAnomaly_NewProtocolDetected(t *testing.T) {
	// baseline has only TCP
	snap := frozenBaseline(50, 5, map[string]float64{ProtoTCP: 1.0})
	d := NewAnomalyDetector(snap, defaultCfg())

	now := time.Now()
	// inject UDP packets — not in baseline
	udpPkt := &parser.Packet{
		IPv4: &parser.IPv4Packet{SrcIP: "10.0.0.2", Protocol: 17},
		UDP:  &parser.UDPPacket{},
	}
	for i := 0; i < 20; i++ {
		d.ObservePacket(udpPkt, now.Add(-time.Duration(i%4)*time.Second))
	}

	alerts := d.Evaluate(now)

	found := false
	for _, a := range alerts {
		if a.Type == "ANOMALY_NEW_PROTOCOL" {
			found = true
			if a.Severity != SeverityHigh {
				t.Errorf("expected HIGH severity for new protocol, got %s", a.Severity)
			}
		}
	}
	if !found {
		t.Error("expected ANOMALY_NEW_PROTOCOL alert, got none")
	}
}

func TestAnomaly_ProtoShiftDetected(t *testing.T) {
	// baseline: 80% TCP, 20% UDP
	snap := frozenBaseline(100, 5, map[string]float64{
		ProtoTCP: 0.80,
		ProtoUDP: 0.20,
	})
	d := NewAnomalyDetector(snap, defaultCfg())

	now := time.Now()
	tcpPkt := &parser.Packet{
		IPv4: &parser.IPv4Packet{SrcIP: "10.0.0.1", Protocol: 6},
		TCP:  &parser.TCPPacket{},
	}
	udpPkt := &parser.Packet{
		IPv4: &parser.IPv4Packet{SrcIP: "10.0.0.2", Protocol: 17},
		UDP:  &parser.UDPPacket{},
	}

	// live: ~20% TCP, ~80% UDP — a 60 pp shift for UDP
	for i := 0; i < 20; i++ {
		d.ObservePacket(tcpPkt, now.Add(-time.Duration(i%4)*time.Second))
	}
	for i := 0; i < 80; i++ {
		d.ObservePacket(udpPkt, now.Add(-time.Duration(i%4)*time.Second))
	}

	alerts := d.Evaluate(now)

	found := false
	for _, a := range alerts {
		if a.Type == "ANOMALY_PROTO_SHIFT" {
			found = true
		}
	}
	if !found {
		t.Error("expected ANOMALY_PROTO_SHIFT alert, got none")
	}
}

func TestAnomaly_ARPObservation(t *testing.T) {
	// baseline has no ARP — new protocol alert expected
	snap := frozenBaseline(10, 1, map[string]float64{ProtoTCP: 1.0})
	d := NewAnomalyDetector(snap, defaultCfg())

	now := time.Now()
	for i := 0; i < 10; i++ {
		d.ObserveARP(now.Add(-time.Duration(i%4) * time.Second))
	}

	alerts := d.Evaluate(now)

	found := false
	for _, a := range alerts {
		if a.Type == "ANOMALY_NEW_PROTOCOL" {
			found = true
		}
	}
	if !found {
		t.Error("expected ANOMALY_NEW_PROTOCOL for ARP not in baseline")
	}
}

func TestAnomaly_EmptyWindowNoAlert(t *testing.T) {
	snap := frozenBaseline(100, 10, map[string]float64{ProtoTCP: 1.0})
	d := NewAnomalyDetector(snap, defaultCfg())

	// Don't feed any packets — window is empty
	alerts := d.Evaluate(time.Now())
	if len(alerts) != 0 {
		t.Errorf("expected no alerts on empty window, got %d", len(alerts))
	}
}

func TestAnomaly_ExpiredBucketsPruned(t *testing.T) {
	snap := frozenBaseline(10, 2, map[string]float64{ProtoTCP: 1.0})
	cfg := defaultCfg()
	cfg.EvalWindow = 2 * time.Second
	d := NewAnomalyDetector(snap, cfg)

	old := time.Now().Add(-10 * time.Second) // well outside 2s window
	pkt := &parser.Packet{
		IPv4: &parser.IPv4Packet{SrcIP: "10.0.0.1", Protocol: 6},
		TCP:  &parser.TCPPacket{},
	}
	for i := 0; i < 50; i++ {
		d.ObservePacket(pkt, old)
	}

	// evaluate NOW — old buckets should be pruned → no data → no alert
	alerts := d.Evaluate(time.Now())
	for _, a := range alerts {
		if a.Type == "ANOMALY_RATE_SPIKE" {
			t.Errorf("old buckets should have been pruned: %s", a.Message)
		}
	}

	d.mu.Lock()
	remaining := len(d.windowBuckets)
	d.mu.Unlock()
	if remaining != 0 {
		t.Errorf("expected 0 buckets after pruning, got %d", remaining)
	}
}
