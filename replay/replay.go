// Package replay feeds packets from a .pcap file into go-sentinel's
// detection pipeline at their original timestamps, as if they were live.
package replay

import (
	"io"
	"log"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// Source wraps a pcap file and emits gopacket.Packet values through a channel,
// honouring inter-packet timing scaled by Speed (1.0 = real-time, 0 = max speed).
type Source struct {
	Path  string
	Speed float64 // 1.0 = real-time; 0 or negative = as fast as possible
}

// Packets opens the pcap file and returns a channel of packets.
// The channel is closed when the file is exhausted or an unrecoverable error occurs.
// Call this in a goroutine or range over it directly — it blocks until done.
func (s *Source) Packets() <-chan gopacket.Packet {
	ch := make(chan gopacket.Packet, 256)
	go s.feed(ch)
	return ch
}

func (s *Source) feed(ch chan<- gopacket.Packet) {
	defer close(ch)

	handle, err := pcap.OpenOffline(s.Path)
	if err != nil {
		log.Printf("[replay] cannot open %q: %v", s.Path, err)
		return
	}
	defer handle.Close()

	src := gopacket.NewPacketSource(handle, layers.LinkTypeEthernet)
	src.DecodeOptions.Lazy = true
	src.DecodeOptions.NoCopy = true

	var lastPcapTime time.Time
	var lastWallTime time.Time
	realtime := s.Speed > 0

	log.Printf("[replay] starting %q  speed=%.1fx", s.Path, func() float64 {
		if realtime {
			return s.Speed
		}
		return 0
	}())

	for pkt := range src.Packets() {
		ts := pkt.Metadata().Timestamp

		if realtime {
			if !lastPcapTime.IsZero() {
				gap := ts.Sub(lastPcapTime)
				scaled := time.Duration(float64(gap) / s.Speed)
				elapsed := time.Since(lastWallTime)
				if sleep := scaled - elapsed; sleep > 0 {
					time.Sleep(sleep)
				}
			}
			lastPcapTime = ts
			lastWallTime = time.Now()
		}

		ch <- pkt
	}

	log.Printf("[replay] finished %q", s.Path)
}

// EOF is returned by Next when the file is exhausted.
var EOF = io.EOF
