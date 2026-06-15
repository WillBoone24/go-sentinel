package detection

import (
	"testing"
	"time"

	"gosentinel/parser"
)

func makeTCPPacket(src string) *parser.Packet {
	return &parser.Packet{
		IPv4: &parser.IPv4Packet{
			SrcIP:    src,
			Protocol: 6,
		},
		TCP: &parser.TCPPacket{},
	}
}

func makeUDPPacket(src string) *parser.Packet {
	return &parser.Packet{
		IPv4: &parser.IPv4Packet{
			SrcIP:    src,
			Protocol: 17,
		},
		UDP: &parser.UDPPacket{},
	}
}

func makeICMPPacket(src string) *parser.Packet {
	return &parser.Packet{
		IPv4: &parser.IPv4Packet{
			SrcIP:    src,
			Protocol: 1,
		},
	}
}

func TestBaseline_ForceFreezeCreatesSnapshot(t *testing.T) {
	b := NewBaseline()

	now := time.Now()

	b.ObservePacket(makeTCPPacket("10.0.0.1"), now)
	b.ObservePacket(makeUDPPacket("10.0.0.2"), now)

	snap := b.ForceFreeze()

	if snap == nil {
		t.Fatal("expected snapshot, got nil")
	}

	if snap.TotalPackets != 2 {
		t.Fatalf("expected 2 packets, got %d", snap.TotalPackets)
	}
}

func TestBaseline_ProtocolDistribution(t *testing.T) {
	b := NewBaseline()

	now := time.Now()

	b.ObservePacket(makeTCPPacket("10.0.0.1"), now)
	b.ObservePacket(makeTCPPacket("10.0.0.1"), now)
	b.ObservePacket(makeTCPPacket("10.0.0.1"), now)

	b.ObservePacket(makeUDPPacket("10.0.0.2"), now)

	snap := b.ForceFreeze()

	tcpShare := snap.ProtocolShare[ProtoTCP]
	udpShare := snap.ProtocolShare[ProtoUDP]

	if tcpShare < 0.74 || tcpShare > 0.76 {
		t.Errorf("expected TCP share about 0.75, got %.3f", tcpShare)
	}

	if udpShare < 0.24 || udpShare > 0.26 {
		t.Errorf("expected UDP share about 0.25, got %.3f", udpShare)
	}
}

func TestBaseline_TopTalkers(t *testing.T) {
	b := NewBaseline()

	now := time.Now()

	for i := 0; i < 5; i++ {
		b.ObservePacket(makeTCPPacket("10.0.0.1"), now)
	}

	for i := 0; i < 2; i++ {
		b.ObservePacket(makeTCPPacket("10.0.0.2"), now)
	}

	snap := b.ForceFreeze()

	if len(snap.TopTalkers) == 0 {
		t.Fatal("expected at least one top talker")
	}

	if snap.TopTalkers[0].IP != "10.0.0.1" {
		t.Errorf("expected top talker 10.0.0.1, got %s",
			snap.TopTalkers[0].IP)
	}

	if snap.TopTalkers[0].PacketCount != 5 {
		t.Errorf("expected 5 packets, got %d",
			snap.TopTalkers[0].PacketCount)
	}
}

func TestBaseline_IsLearning(t *testing.T) {
	b := NewBaseline()

	if !b.IsLearning() {
		t.Fatal("new baseline should be learning")
	}

	b.ForceFreeze()

	if b.IsLearning() {
		t.Fatal("baseline should not be learning after freeze")
	}
}

func TestBaseline_PPSStats(t *testing.T) {
	b := NewBaseline()

	start := time.Now()

	b.ObservePacket(makeTCPPacket("10.0.0.1"), start)
	b.ObservePacket(makeTCPPacket("10.0.0.1"), start)

	b.ObservePacket(
		makeTCPPacket("10.0.0.1"),
		start.Add(1*time.Second),
	)

	b.ObservePacket(
		makeTCPPacket("10.0.0.1"),
		start.Add(2*time.Second),
	)

	b.ObservePacket(
		makeTCPPacket("10.0.0.1"),
		start.Add(2*time.Second),
	)

	b.ObservePacket(
		makeTCPPacket("10.0.0.1"),
		start.Add(2*time.Second),
	)

	snap := b.ForceFreeze()

	if snap.PeakPPS <= 0 {
		t.Error("expected PeakPPS > 0")
	}

	if snap.MeanPPS <= 0 {
		t.Error("expected MeanPPS > 0")
	}
}

func TestBaseline_ObserveARP(t *testing.T) {
	b := NewBaseline()

	b.ObserveARP(time.Now())

	snap := b.ForceFreeze()

	if snap.TotalPackets != 1 {
		t.Fatalf(
			"expected 1 packet after ARP observation, got %d",
			snap.TotalPackets,
		)
	}

	if snap.ProtocolShare[ProtoARP] <= 0 {
		t.Error("expected ARP protocol share")
	}
}

func TestBaseline_ICMPClassification(t *testing.T) {
	b := NewBaseline()

	b.ObservePacket(
		makeICMPPacket("192.168.1.50"),
		time.Now(),
	)

	snap := b.ForceFreeze()

	if snap.ProtocolShare[ProtoICMP] <= 0 {
		t.Error("expected ICMP protocol share")
	}
}

func TestBaseline_SnapshotBeforeFreeze(t *testing.T) {
	b := NewBaseline()

	if b.Snapshot() != nil {
		t.Fatal("snapshot should be nil before freeze")
	}
}
