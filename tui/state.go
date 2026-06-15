// Package tui implements the bubbletea TUI dashboard for go-sentinel.
package tui

import (
	"sync"
	"time"

	"gosentinel/detection"
	"gosentinel/enrichment"
	"gosentinel/parser"
)

// ─────────────────────────────────────────────────────────────────────────────
// PacketEntry — a single line in the live packet feed panel
// ─────────────────────────────────────────────────────────────────────────────

type PacketEntry struct {
	Time     time.Time
	Proto    string // "TCP", "UDP", "DNS", "ARP", "ICMP"
	SrcIP    string
	SrcPort  uint16
	DstIP    string
	DstPort  uint16
	Flags    string // TCP flags, DNS direction, ARP op, …
	Bytes    int
	GeoTag   string // from GeoIP, e.g. "RU/AS12345"
}

// ─────────────────────────────────────────────────────────────────────────────
// TalkerEntry — top N source IPs by packet count
// ─────────────────────────────────────────────────────────────────────────────

type TalkerEntry struct {
	IP      string
	Packets uint64
	Bytes   uint64
	GeoTag  string
}

// ─────────────────────────────────────────────────────────────────────────────
// ProtoCounts — packet counts per protocol for the breakdown panel
// ─────────────────────────────────────────────────────────────────────────────

type ProtoCounts struct {
	TCP  uint64
	UDP  uint64
	DNS  uint64
	ARP  uint64
	ICMP uint64
}

func (p ProtoCounts) Total() uint64 {
	return p.TCP + p.UDP + p.DNS + p.ARP + p.ICMP
}

// ─────────────────────────────────────────────────────────────────────────────
// State — the single shared mutable state for the dashboard.
// All fields are protected by Mu. The TUI model receives a *State
// and polls it on every tick.
// ─────────────────────────────────────────────────────────────────────────────

const (
	MaxPacketFeed  = 1000 // ring-buffer depth for packet feed
	MaxAlertFeed   = 200  // ring-buffer depth for alert feed
	MaxTalkers     = 10   // how many "top talkers" to track
	MaxSparkSample = 120  // 1-second buckets, ~2 min of history
)

// SparkSample holds one second of traffic metrics.
type SparkSample struct {
	Packets uint64
	Bytes   uint64
}

type State struct {
	Mu sync.RWMutex

	// Packet feed ring buffer (newest at end, displayed newest-first)
	Packets []PacketEntry

	// Alert feed ring buffer
	Alerts []*detection.Alert

	// Per-protocol counters
	Proto ProtoCounts

	// top-N talkers: srcIP -> running stats
	talkerMap map[string]*talkerStat

	// Geo enrichment
	Geo *enrichment.GeoIP

	// Uptime
	StartTime time.Time

	// Sparkline history: one sample per second
	Spark         []SparkSample
	currentBucket SparkSample
	lastBucketTs  time.Time
}

type talkerStat struct {
	Packets uint64
	Bytes   uint64
	GeoTag  string
}

// NewState creates an empty State ready for use.
func NewState(geo *enrichment.GeoIP) *State {
	return &State{
		Packets:      make([]PacketEntry, 0, MaxPacketFeed),
		Alerts:       make([]*detection.Alert, 0, MaxAlertFeed),
		talkerMap:    make(map[string]*talkerStat),
		Spark:        make([]SparkSample, 0, MaxSparkSample),
		Geo:          geo,
		StartTime:    time.Now(),
		lastBucketTs: time.Now(),
	}
}

// AddPacket ingests a parsed packet into the shared state.
// Called from the capture goroutine — must hold Mu for writes.
func (s *State) AddPacket(pkt *parser.Packet, ts time.Time) {
	if pkt == nil {
		return
	}

	entry := PacketEntry{Time: ts}

	var srcIP, dstIP string
	var srcPort, dstPort uint16

	switch {
	case pkt.DNS != nil:
		entry.Proto = "DNS"
		if pkt.DNS.IsResponse {
			entry.Flags = "RESP"
		} else {
			entry.Flags = "QUERY"
		}
		if pkt.IPv4 != nil {
			srcIP = pkt.IPv4.SrcIP
			dstIP = pkt.IPv4.DstIP
		}
		if pkt.UDP != nil {
			srcPort = pkt.UDP.SrcPort
			dstPort = pkt.UDP.DstPort
		}
		s.Proto.DNS++

	case pkt.TCP != nil && pkt.IPv4 != nil:
		entry.Proto = "TCP"
		srcIP = pkt.IPv4.SrcIP
		dstIP = pkt.IPv4.DstIP
		srcPort = pkt.TCP.SrcPort
		dstPort = pkt.TCP.DstPort
		entry.Flags = tcpFlags(pkt.TCP)
		s.Proto.TCP++

	case pkt.UDP != nil && pkt.IPv4 != nil:
		entry.Proto = "UDP"
		srcIP = pkt.IPv4.SrcIP
		dstIP = pkt.IPv4.DstIP
		srcPort = pkt.UDP.SrcPort
		dstPort = pkt.UDP.DstPort
		s.Proto.UDP++

	case pkt.ARP != nil:
		entry.Proto = "ARP"
		srcIP = pkt.ARP.SenderIP.String()
		dstIP = pkt.ARP.TargetIP.String()
		entry.Flags = arpOp(pkt.ARP.Opcode)
		s.Proto.ARP++

	case pkt.IPv4 != nil && pkt.IPv4.Protocol == 1:
		entry.Proto = "ICMP"
		srcIP = pkt.IPv4.SrcIP
		dstIP = pkt.IPv4.DstIP
		s.Proto.ICMP++

	default:
		return
	}

	entry.SrcIP = srcIP
	entry.DstIP = dstIP
	entry.SrcPort = srcPort
	entry.DstPort = dstPort
	if pkt.IPv4 != nil {
		entry.Bytes = len(pkt.IPv4.Payload)
	}

	// GeoIP tag for source
	if srcIP != "" && s.Geo != nil {
		info := s.Geo.Lookup(srcIP)
		if !info.IsPrivate() {
			entry.GeoTag = info.Tag()
		}
	}

	// Sparkline: accumulate into current 1-second bucket
	sparkBytes := 0
	if pkt.IPv4 != nil {
		sparkBytes = len(pkt.IPv4.Payload)
	}
	if ts.Sub(s.lastBucketTs) >= time.Second {
		if len(s.Spark) >= MaxSparkSample {
			s.Spark = s.Spark[1:]
		}
		s.Spark = append(s.Spark, s.currentBucket)
		s.currentBucket = SparkSample{}
		s.lastBucketTs = ts
	}
	s.currentBucket.Packets++
	s.currentBucket.Bytes += uint64(sparkBytes)

	// Add to packet ring buffer
	if len(s.Packets) >= MaxPacketFeed {
		s.Packets = s.Packets[1:]
	}
	s.Packets = append(s.Packets, entry)

	// Update top talkers
	if srcIP != "" {
		stat, ok := s.talkerMap[srcIP]
		if !ok {
			geoTag := ""
			if s.Geo != nil {
				info := s.Geo.Lookup(srcIP)
				if !info.IsPrivate() {
					geoTag = info.Tag()
				}
			}
			stat = &talkerStat{GeoTag: geoTag}
			s.talkerMap[srcIP] = stat
		}
		stat.Packets++
		stat.Bytes += uint64(entry.Bytes)
	}
}

// Reset wipes all runtime data back to a clean slate, preserving config (Geo, StartTime).
func (s *State) Reset() {
	s.Packets = make([]PacketEntry, 0, MaxPacketFeed)
	s.Alerts = make([]*detection.Alert, 0, MaxAlertFeed)
	s.Proto = ProtoCounts{}
	s.talkerMap = make(map[string]*talkerStat)
	s.Spark = make([]SparkSample, 0, MaxSparkSample)
	s.currentBucket = SparkSample{}
	s.lastBucketTs = time.Now()
	s.StartTime = time.Now()
}

// AddAlert adds an alert to the feed ring buffer.
func (s *State) AddAlert(a *detection.Alert) {
	if a == nil {
		return
	}
	if len(s.Alerts) >= MaxAlertFeed {
		s.Alerts = s.Alerts[1:]
	}
	s.Alerts = append(s.Alerts, a)
}

// TopTalkers returns the top N source IPs sorted by packet count.
func (s *State) TopTalkers(n int) []TalkerEntry {
	out := make([]TalkerEntry, 0, len(s.talkerMap))
	for ip, stat := range s.talkerMap {
		out = append(out, TalkerEntry{
			IP:      ip,
			Packets: stat.Packets,
			Bytes:   stat.Bytes,
			GeoTag:  stat.GeoTag,
		})
	}
	// Simple insertion sort (small N, hot path is rare)
	// Tiebreak on IP string so equal-count entries don't swap every tick.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0; j-- {
			a, b := out[j], out[j-1]
			if a.Packets > b.Packets || (a.Packets == b.Packets && a.IP < b.IP) {
				out[j], out[j-1] = out[j-1], out[j]
			} else {
				break
			}
		}
	}
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// ─────────────────────────────────────────────────────────────────────────────
// Small packet helpers
// ─────────────────────────────────────────────────────────────────────────────

func tcpFlags(tcp *parser.TCPPacket) string {
	flags := ""
	if tcp.SYN {
		flags += "S"
	}
	if tcp.ACK {
		flags += "A"
	}
	if tcp.FIN {
		flags += "F"
	}
	if tcp.RST {
		flags += "R"
	}
	if tcp.PSH {
		flags += "P"
	}
	if flags == "" {
		flags = "-"
	}
	return flags
}

func arpOp(op uint16) string {
	switch op {
	case 1:
		return "WHO-HAS"
	case 2:
		return "IS-AT"
	default:
		return "OP" + uitoa(uint(op))
	}
}

func uitoa(n uint) string {
	if n == 0 {
		return "0"
	}
	buf := [20]byte{}
	pos := len(buf)
	for n > 0 {
		pos--
		buf[pos] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[pos:])
}