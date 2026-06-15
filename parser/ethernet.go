package parser

import (
	"fmt"
)

type EthernetFrame struct {
	DstMAC    string
	SrcMAC    string
	EtherType uint16
	Payload   []byte
}

// Format MAC address nicely
func formatMAC(b []byte) string {

	if len(b) != 6 {
		return "invalid-mac"
	}

	return fmt.Sprintf(
		"%02x:%02x:%02x:%02x:%02x:%02x",
		b[0], b[1], b[2],
		b[3], b[4], b[5],
	)
}

func ParseEthernetFrame(data []byte) (*EthernetFrame, error) {

	// Ethernet header is 14 bytes minimum
	if len(data) < 14 {
		return nil, fmt.Errorf("packet too small for ethernet")
	}

	dst := data[0:6]
	src := data[6:12]

	// Proper uint16 EtherType parsing
	etherType := uint16(data[12])<<8 | uint16(data[13])

	payload := data[14:]

	frame := &EthernetFrame{
		DstMAC:    formatMAC(dst),
		SrcMAC:    formatMAC(src),
		EtherType: etherType,
		Payload:   payload,
	}

	return frame, nil
}
