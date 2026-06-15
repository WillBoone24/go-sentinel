package detection

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"gosentinel/parser"
)

// ─────────────────────────────────────────────────────────────────────────────
// Day 25 — Traffic Baselining
//
// Baseline records "normal" traffic behaviour during a configurable learning
// window.  At the end of the window it freezes a snapshot that Day 26 anomaly
// detection will compare live traffic against.
//
// What is measured:
//   - Protocol distribution  (TCP / UDP / ICMP / ARP / Other — packet counts)
//   - Packet rate            (packets per second, sampled each second)
//   - Top talkers            (source IPs ranked by packet count)
//
// ─────────────────────────────────────────────────────────────────────────────

// Protocol labels
const (
	ProtoTCP   = "TCP"
	ProtoUDP   = "UDP"
	ProtoICMP  = "ICMP"
	ProtoARP   = "ARP"
	ProtoOther = "Other"
)

// ProtoDist holds per-protocol packet counts.
type ProtoDist map[string]float64

// TopTalker is a source IP ranked by activity.
type TopTalker struct {
	IP          string
	PacketCount uint64
}

// BaselineSnapshot is an immutable, frozen copy of the learned baseline.
// Day 26 will read these fields to compare live metrics.
type BaselineSnapshot struct {
	// Observation period
	StartTime time.Time
	EndTime   time.Time

	// Protocol distribution (fractional share per proto, 0–1)
	ProtocolShare ProtoDist

	// Packet-rate statistics (packets per second)
	MeanPPS   float64
	StddevPPS float64
	PeakPPS   float64

	// Top talkers (up to TopN, ordered by packet count descending)
	TopTalkers []TopTalker

	// Total packets observed
	TotalPackets uint64
}

// String returns a human-readable summary of the snapshot.
func (s *BaselineSnapshot) String() string {
	dur := s.EndTime.Sub(s.StartTime).Round(time.Second)
	out := fmt.Sprintf("── Baseline Snapshot (%s) ──────────────────\n", dur)
	out += fmt.Sprintf("  Total packets : %d\n", s.TotalPackets)
	out += fmt.Sprintf("  Packet rate   : mean=%.1f pps  stddev=%.1f  peak=%.1f\n",
		s.MeanPPS, s.StddevPPS, s.PeakPPS)
	out += "  Protocol mix  :\n"

	// Sort proto names for stable output
	protos := make([]string, 0, len(s.ProtocolShare))
	for p := range s.ProtocolShare {
		protos = append(protos, p)
	}
	sort.Strings(protos)
	for _, p := range protos {
		out += fmt.Sprintf("    %-6s %.1f%%\n", p, s.ProtocolShare[p]*100)
	}

	out += "  Top talkers   :\n"
	for i, t := range s.TopTalkers {
		out += fmt.Sprintf("    #%d %-18s %d pkts\n", i+1, t.IP, t.PacketCount)
	}
	out += "────────────────────────────────────────────\n"
	return out
}

// ─────────────────────────────────────────────────────────────────────────────
// Baseline — the live recorder
// ─────────────────────────────────────────────────────────────────────────────

// Baseline records traffic statistics during a learning window.
type Baseline struct {
	mu sync.Mutex

	// Configuration
	LearnDuration time.Duration // how long to record before freezing
	TopN          int           // how many top talkers to keep

	// Internal state
	startTime    time.Time
	frozen       bool
	snapshot     *BaselineSnapshot
	protoCounts  ProtoDist // raw counts per protocol
	ipCounts     map[string]uint64
	totalPackets uint64

	// Per-second rate sampling
	secondBucket time.Time // start of current 1-second bucket
	bucketCount  uint64    // packets in current bucket
	ppsSamples   []float64 // one sample per completed second
}

// NewBaseline creates a Baseline with a 60-second learning window and top-10
// talkers.  Adjust LearnDuration and TopN before the first packet arrives.
func NewBaseline() *Baseline {
	return &Baseline{
		LearnDuration: 60 * time.Second,
		TopN:          10,
		protoCounts:   make(ProtoDist),
		ipCounts:      make(map[string]uint64),
	}
}

// IsLearning returns true while the baseline window is still open.
func (b *Baseline) IsLearning() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.frozen
}

// Snapshot returns the frozen baseline, or nil if learning is still in
// progress.
func (b *Baseline) Snapshot() *BaselineSnapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.snapshot
}

// ObservePacket feeds a parsed packet into the baseline recorder.
// Once the learning window expires the baseline is frozen automatically
// and subsequent calls are no-ops.
func (b *Baseline) ObservePacket(pkt *parser.Packet, ts time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.frozen {
		return
	}

	// Initialise start time on first packet
	if b.startTime.IsZero() {
		b.startTime = ts
		b.secondBucket = ts.Truncate(time.Second)
	}

	// Check whether the learning window has elapsed
	if ts.Sub(b.startTime) >= b.LearnDuration {
		b.freeze(ts)
		return
	}

	// ── Protocol classification ───────────────────────────────────────────
	proto := classifyProto(pkt)
	b.protoCounts[proto]++

	// ── Top talkers ───────────────────────────────────────────────────────
	if pkt.IPv4 != nil {
		b.ipCounts[pkt.IPv4.SrcIP]++
	}

	// ── Packet-rate sampling ──────────────────────────────────────────────
	bucket := ts.Truncate(time.Second)
	if bucket.Equal(b.secondBucket) {
		b.bucketCount++
	} else {
		// Close old bucket
		b.ppsSamples = append(b.ppsSamples, float64(b.bucketCount))
		// Fill any gap seconds with zero (burst gaps)
		gap := int(bucket.Sub(b.secondBucket)/time.Second) - 1
		for i := 0; i < gap && i < 10; i++ {
			b.ppsSamples = append(b.ppsSamples, 0)
		}
		b.secondBucket = bucket
		b.bucketCount = 1
	}

	b.totalPackets++
}

// ObserveARP records an ARP packet in the baseline.  ARP has no IP layer, so
// it is handled separately.
func (b *Baseline) ObserveARP(ts time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.frozen {
		return
	}
	if b.startTime.IsZero() {
		b.startTime = ts
		b.secondBucket = ts.Truncate(time.Second)
	}
	if ts.Sub(b.startTime) >= b.LearnDuration {
		b.freeze(ts)
		return
	}

	b.protoCounts[ProtoARP]++
	b.totalPackets++
}

// ForceFreeze ends the learning window early and returns the snapshot.
// Useful for testing or short captures.
func (b *Baseline) ForceFreeze() *BaselineSnapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.frozen {
		b.freeze(time.Now())
	}
	return b.snapshot
}

// ─── internal ────────────────────────────────────────────────────────────────

// freeze closes the learning window and builds the immutable snapshot.
// Caller must hold b.mu.
func (b *Baseline) freeze(endTime time.Time) {
	// Flush the last open bucket
	if b.bucketCount > 0 {
		b.ppsSamples = append(b.ppsSamples, float64(b.bucketCount))
	}

	snap := &BaselineSnapshot{
		StartTime:    b.startTime,
		EndTime:      endTime,
		TotalPackets: b.totalPackets,
	}

	// Protocol shares
	snap.ProtocolShare = make(ProtoDist)
	if b.totalPackets > 0 {
		for p, c := range b.protoCounts {
			snap.ProtocolShare[p] = float64(c) / float64(b.totalPackets)
		}
	}

	// PPS statistics
	snap.MeanPPS, snap.StddevPPS, snap.PeakPPS = ppsStats(b.ppsSamples)

	// Top talkers
	snap.TopTalkers = topTalkers(b.ipCounts, b.TopN)

	b.snapshot = snap
	b.frozen = true
}

// classifyProto returns a protocol label for a parsed packet.
func classifyProto(pkt *parser.Packet) string {
	if pkt.TCP != nil {
		return ProtoTCP
	}
	if pkt.UDP != nil {
		return ProtoUDP
	}
	if pkt.IPv4 != nil && pkt.IPv4.Protocol == 1 {
		return ProtoICMP
	}
	return ProtoOther
}

// ppsStats computes mean, population stddev, and peak of a sample slice.
func ppsStats(samples []float64) (mean, stddev, peak float64) {
	if len(samples) == 0 {
		return 0, 0, 0
	}
	sum := 0.0
	for _, v := range samples {
		sum += v
		if v > peak {
			peak = v
		}
	}
	mean = sum / float64(len(samples))

	variance := 0.0
	for _, v := range samples {
		d := v - mean
		variance += d * d
	}
	variance /= float64(len(samples))
	stddev = sqrtFloat(variance)
	return
}

// sqrtFloat is a simple Newton–Raphson square root to avoid importing math.
func sqrtFloat(x float64) float64 {
	if x <= 0 {
		return 0
	}
	z := x / 2
	for i := 0; i < 20; i++ {
		z -= (z*z - x) / (2 * z)
	}
	return z
}

// topTalkers returns the top-n source IPs ranked by packet count.
func topTalkers(counts map[string]uint64, n int) []TopTalker {
	list := make([]TopTalker, 0, len(counts))
	for ip, c := range counts {
		list = append(list, TopTalker{IP: ip, PacketCount: c})
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].PacketCount > list[j].PacketCount
	})
	if n > len(list) {
		n = len(list)
	}
	return list[:n]
}
