package detection

import (
	"net"
	"testing"

	"gosentinel/parser"
)

func makeARP(ip, mac string) *parser.ARPPacket {
	return &parser.ARPPacket{
		Opcode:    2, // ARP Reply
		SenderIP:  net.ParseIP(ip),
		SenderMAC: func() net.HardwareAddr { h, _ := net.ParseMAC(mac); return h }(),
		TargetIP:  net.ParseIP("192.168.1.83"),
		TargetMAC: func() net.HardwareAddr { h, _ := net.ParseMAC("14:d4:24:ec:b5:b7"); return h }(),
	}
}

func TestARPSpoofDetector_LearnMAC(t *testing.T) {
	d := NewARPSpoofDetector()

	// First time seeing this IP — should just learn it, no alert
	alert := d.Process(makeARP("192.168.1.1", "aa:bb:cc:dd:ee:ff"))

	if alert != nil {
		t.Errorf("expected no alert on first seen MAC, got: %s", alert.Message)
	}

	mac, exists := d.GetMAC("192.168.1.1")
	if !exists {
		t.Fatal("expected MAC to be stored")
	}
	if mac != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("expected stored MAC aa:bb:cc:dd:ee:ff, got: %s", mac)
	}
}

func TestARPSpoofDetector_MACChanged(t *testing.T) {
	d := NewARPSpoofDetector()

	// First packet — learns the MAC
	d.Process(makeARP("192.168.1.1", "aa:bb:cc:dd:ee:ff"))

	// Second packet — different MAC for same IP, should alert
	alert := d.Process(makeARP("192.168.1.1", "11:22:33:44:55:66"))

	if alert == nil {
		t.Fatal("expected ARP spoofing alert, got nil")
	}

	if alert.Type != "ARP Spoofing" {
		t.Errorf("expected type 'ARP Spoofing', got: %s", alert.Type)
	}

	if alert.Severity != "High" {
		t.Errorf("expected severity 'High', got: %s", alert.Severity)
	}

	t.Logf("Alert fired correctly: %s", alert.Message)
}

func TestARPSpoofDetector_SameMAC(t *testing.T) {
	d := NewARPSpoofDetector()

	// Two packets with same IP and MAC — no alert
	d.Process(makeARP("192.168.1.1", "aa:bb:cc:dd:ee:ff"))
	alert := d.Process(makeARP("192.168.1.1", "aa:bb:cc:dd:ee:ff"))

	if alert != nil {
		t.Errorf("expected no alert for same MAC, got: %s", alert.Message)
	}
}

func TestARPSpoofDetector_MultipleHosts(t *testing.T) {
	d := NewARPSpoofDetector()

	// Learn two different hosts
	d.Process(makeARP("192.168.1.1", "aa:bb:cc:dd:ee:ff"))
	d.Process(makeARP("192.168.1.2", "11:22:33:44:55:66"))

	// Spoof host 1 only
	alert1 := d.Process(makeARP("192.168.1.1", "de:ad:be:ef:00:01"))
	alert2 := d.Process(makeARP("192.168.1.2", "11:22:33:44:55:66"))

	if alert1 == nil {
		t.Fatal("expected alert for spoofed host 1, got nil")
	}
	if alert2 != nil {
		t.Errorf("expected no alert for unchanged host 2, got: %s", alert2.Message)
	}

	t.Logf("Alert fired correctly: %s", alert1.Message)

	if d.MappingCount() != 2 {
		t.Errorf("expected 2 mappings, got %d", d.MappingCount())
	}
}
