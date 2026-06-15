package parser

import (
	"fmt"
)

type IPv4Packet struct {
	Version  uint8
	IHL      uint8
	TTL      uint8
	Protocol uint8
	SrcIP    string
	DstIP    string
	Payload  []byte
}

func ParseIPv4Packet(data []byte) (*IPv4Packet, error) {

	// Minimum IPv4 header size
	if len(data) < 20 {
		return nil, fmt.Errorf("packet too small for ipv4")
	}

	// First byte:
	// high 4 bits = version
	// low 4 bits = IHL
	version := data[0] >> 4
	ihl := data[0] & 0x0F

	headerLength := int(ihl) * 4

	if len(data) < headerLength {
		return nil, fmt.Errorf("invalid ipv4 header length")
	}

	ttl := data[8]
	protocol := data[9]

	srcIP := fmt.Sprintf("%d.%d.%d.%d",
		data[12], data[13], data[14], data[15])

	dstIP := fmt.Sprintf("%d.%d.%d.%d",
		data[16], data[17], data[18], data[19])

	payload := data[headerLength:]

	packet := &IPv4Packet{
		Version:  version,
		IHL:      ihl,
		TTL:      ttl,
		Protocol: protocol,
		SrcIP:    srcIP,
		DstIP:    dstIP,
		Payload:  payload,
	}

	return packet, nil
}
