package capture

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// helpers
// ─────────────────────────────────────────────────────────────────────────────

func tmpFile(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "test.pcap")
}

// minimalEthernetFrame returns a 60-byte Ethernet frame with
// a simple payload so we have something real to round-trip.
func minimalEthernetFrame() []byte {
	frame := make([]byte, 60)
	// dst MAC
	copy(frame[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	// src MAC
	copy(frame[6:12], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	// EtherType IPv4
	frame[12] = 0x08
	frame[13] = 0x00
	// minimal IPv4 header starts at offset 14
	frame[14] = 0x45 // version=4, IHL=5
	return frame
}

// ─────────────────────────────────────────────────────────────────────────────
// tests
// ─────────────────────────────────────────────────────────────────────────────

func TestPCAP_GlobalHeaderWritten(t *testing.T) {
	path := tmpFile(t)
	w, err := OpenPCAP(path)
	if err != nil {
		t.Fatalf("OpenPCAP: %v", err)
	}
	w.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	// File must be at least 24 bytes (global header only, no packets)
	if info.Size() < 24 {
		t.Errorf("expected file ≥ 24 bytes, got %d", info.Size())
	}
}

func TestPCAP_RoundTrip_SinglePacket(t *testing.T) {
	path := tmpFile(t)
	frame := minimalEthernetFrame()
	ts := time.Date(2026, 6, 9, 12, 0, 0, 500000*1000, time.UTC) // 500ms

	w, err := OpenPCAP(path)
	if err != nil {
		t.Fatalf("OpenPCAP: %v", err)
	}
	if err := w.WritePacket(frame, ts, 0); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	w.Close()

	if w.Written() != 1 {
		t.Errorf("expected 1 written packet, got %d", w.Written())
	}

	// Read back
	r, err := OpenPCAPReader(path)
	if err != nil {
		t.Fatalf("OpenPCAPReader: %v", err)
	}
	pkt, err := r.ReadPacket()
	if err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}

	if len(pkt.Data) != len(frame) {
		t.Errorf("data length: want %d got %d", len(frame), len(pkt.Data))
	}
	for i := range frame {
		if pkt.Data[i] != frame[i] {
			t.Errorf("byte %d: want 0x%02x got 0x%02x", i, frame[i], pkt.Data[i])
		}
	}
	if pkt.OrigLen != uint32(len(frame)) {
		t.Errorf("orig_len: want %d got %d", len(frame), pkt.OrigLen)
	}

	// Timestamp should survive the round-trip to microsecond precision
	wantSec := ts.Unix()
	wantUsec := int64(ts.Nanosecond()) / 1000
	gotSec := pkt.Timestamp.Unix()
	gotUsec := int64(pkt.Timestamp.Nanosecond()) / 1000
	if wantSec != gotSec || wantUsec != gotUsec {
		t.Errorf("timestamp mismatch: want %d.%06d got %d.%06d",
			wantSec, wantUsec, gotSec, gotUsec)
	}
}

func TestPCAP_RoundTrip_MultiplePackets(t *testing.T) {
	path := tmpFile(t)
	frame := minimalEthernetFrame()
	base := time.Now().UTC()
	const n = 10

	w, err := OpenPCAP(path)
	if err != nil {
		t.Fatalf("OpenPCAP: %v", err)
	}
	for i := 0; i < n; i++ {
		ts := base.Add(time.Duration(i) * time.Millisecond * 100)
		if err := w.WritePacket(frame, ts, 0); err != nil {
			t.Fatalf("WritePacket %d: %v", i, err)
		}
	}
	w.Close()

	r, err := OpenPCAPReader(path)
	if err != nil {
		t.Fatalf("OpenPCAPReader: %v", err)
	}
	count := 0
	for {
		_, err := r.ReadPacket()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("ReadPacket %d: %v", count, err)
		}
		count++
	}
	if count != n {
		t.Errorf("expected %d packets, read %d", n, count)
	}
}

func TestPCAP_Truncation(t *testing.T) {
	path := tmpFile(t)

	// Build a packet larger than snaplen (65535)
	bigFrame := make([]byte, 70000)
	for i := range bigFrame {
		bigFrame[i] = byte(i & 0xff)
	}

	w, err := OpenPCAP(path)
	if err != nil {
		t.Fatalf("OpenPCAP: %v", err)
	}
	if err := w.WritePacket(bigFrame, time.Now(), uint32(len(bigFrame))); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	w.Close()

	r, err := OpenPCAPReader(path)
	if err != nil {
		t.Fatalf("OpenPCAPReader: %v", err)
	}
	pkt, err := r.ReadPacket()
	if err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}

	if uint32(len(pkt.Data)) != pcapSnapLen {
		t.Errorf("expected truncated incl_len=%d, got %d", pcapSnapLen, len(pkt.Data))
	}
	if pkt.OrigLen != uint32(len(bigFrame)) {
		t.Errorf("orig_len should reflect original length %d, got %d",
			len(bigFrame), pkt.OrigLen)
	}
}

func TestPCAP_BadMagicReturnsError(t *testing.T) {
	path := tmpFile(t)

	// Write a file with a bad magic number
	f, _ := os.Create(path)
	bad := make([]byte, 24)
	bad[0] = 0xDE
	bad[1] = 0xAD
	bad[2] = 0xBE
	bad[3] = 0xEF
	f.Write(bad)
	f.Close()

	_, err := OpenPCAPReader(path)
	if err == nil {
		t.Error("expected error for bad magic, got nil")
	}
}

func TestPCAP_WriteAfterCloseReturnsError(t *testing.T) {
	path := tmpFile(t)
	w, _ := OpenPCAP(path)
	w.Close()

	err := w.WritePacket(minimalEthernetFrame(), time.Now(), 0)
	if err == nil {
		t.Error("expected error writing to closed writer, got nil")
	}
}
