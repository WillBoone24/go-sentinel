package detection

import (
	"testing"

	"gosentinel/parser"
)

func TestDNSPoisonDetector_LearnIP(t *testing.T) {
	d := NewDNSPoisonDetector()

	// Query
	d.Process(&parser.DNSPacket{
		ID:        1,
		IsResponse: false,
		QueryName: "google.com",
	}, "127.0.0.1")

	// Response - should just learn the IP, no alert
	alert := d.Process(&parser.DNSPacket{
		ID:         1,
		IsResponse: true,
		QueryName:  "google.com",
		AnswerIP:   "142.250.105.113",
	}, "127.0.0.1")

	if alert != nil {
		t.Errorf("expected no alert on first seen IP, got: %s", alert.Message)
	}
}

func TestDNSPoisonDetector_IPChanged(t *testing.T) {
	d := NewDNSPoisonDetector()

	// First query + response - learns the IP
	d.Process(&parser.DNSPacket{
		ID:         1,
		IsResponse: false,
		QueryName:  "google.com",
	}, "127.0.0.1")

	d.Process(&parser.DNSPacket{
		ID:         1,
		IsResponse: true,
		QueryName:  "google.com",
		AnswerIP:   "142.250.105.113",
	}, "127.0.0.1")

	// Second query + response - different IP, should alert
	d.Process(&parser.DNSPacket{
		ID:         2,
		IsResponse: false,
		QueryName:  "google.com",
	}, "127.0.0.1")

	alert := d.Process(&parser.DNSPacket{
		ID:         2,
		IsResponse: true,
		QueryName:  "google.com",
		AnswerIP:   "1.2.3.4",
	}, "127.0.0.1")

	if alert == nil {
		t.Fatal("expected DNS poisoning alert, got nil")
	}

	if alert.Type != "DNS Poisoning" {
		t.Errorf("expected type 'DNS Poisoning', got: %s", alert.Type)
	}

	if alert.Severity != "High" {
		t.Errorf("expected severity 'High', got: %s", alert.Severity)
	}

	t.Logf("Alert fired correctly: %s", alert.Message)
}

func TestDNSPoisonDetector_SameIP(t *testing.T) {
	d := NewDNSPoisonDetector()

	// First query + response
	d.Process(&parser.DNSPacket{
		ID:         1,
		IsResponse: false,
		QueryName:  "google.com",
	}, "127.0.0.1")

	d.Process(&parser.DNSPacket{
		ID:         1,
		IsResponse: true,
		QueryName:  "google.com",
		AnswerIP:   "142.250.105.113",
	}, "127.0.0.1")

	// Second query + response - same IP, no alert
	d.Process(&parser.DNSPacket{
		ID:         2,
		IsResponse: false,
		QueryName:  "google.com",
	}, "127.0.0.1")

	alert := d.Process(&parser.DNSPacket{
		ID:         2,
		IsResponse: true,
		QueryName:  "google.com",
		AnswerIP:   "142.250.105.113",
	}, "127.0.0.1")

	if alert != nil {
		t.Errorf("expected no alert for same IP, got: %s", alert.Message)
	}
}

func TestDNSPoisonDetector_UnsolicitedResponse(t *testing.T) {
	d := NewDNSPoisonDetector()

	// Response with no matching query
	alert := d.Process(&parser.DNSPacket{
		ID:         99,
		IsResponse: true,
		QueryName:  "evil.com",
		AnswerIP:   "1.2.3.4",
	}, "192.168.1.50")

	if alert == nil {
		t.Fatal("expected unsolicited response alert, got nil")
	}

	if alert.Type != "DNS Anomaly" {
		t.Errorf("expected type 'DNS Anomaly', got: %s", alert.Type)
	}

	t.Logf("Alert fired correctly: %s", alert.Message)
}
