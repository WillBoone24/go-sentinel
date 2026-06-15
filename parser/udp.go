package parser

import (
	"encoding/binary"
	"fmt"
)

type UDPPacket struct {
	SrcPort uint16
	DstPort uint16
	Length  uint16
	Payload []byte
}

func ParseUDPPacket(data []byte) (*UDPPacket, error) {

	if len(data) < 8 {
		return nil, fmt.Errorf("packet too small for udp")
	}

	srcPort := binary.BigEndian.Uint16(data[0:2])
	dstPort := binary.BigEndian.Uint16(data[2:4])
	length := binary.BigEndian.Uint16(data[4:6])

	packet := &UDPPacket{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  length,
		Payload: data[8:],
	}

	return packet, nil
}
