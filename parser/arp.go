package parser

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

const (
	ARPRequest = 1
	ARPReply   = 2
)

type ARPPacket struct {
	HardwareType uint16
	ProtocolType uint16

	HardwareSize uint8
	ProtocolSize uint8

	Opcode uint16

	SenderMAC net.HardwareAddr
	SenderIP  net.IP

	TargetMAC net.HardwareAddr
	TargetIP  net.IP
}

func ParseARP(data []byte) (*ARPPacket, error) {
	if len(data) < 28 {
		return nil, errors.New("arp packet too short")
	}

	pkt := &ARPPacket{
		HardwareType: binary.BigEndian.Uint16(data[0:2]),
		ProtocolType: binary.BigEndian.Uint16(data[2:4]),
		HardwareSize: data[4],
		ProtocolSize: data[5],
		Opcode:       binary.BigEndian.Uint16(data[6:8]),
	}

	if pkt.HardwareSize != 6 {
		return nil, fmt.Errorf(
			"unsupported hardware size %d (expected 6 for Ethernet)",
			pkt.HardwareSize,
		)
	}

	if pkt.ProtocolSize != 4 {
		return nil, fmt.Errorf(
			"unsupported protocol size %d (expected 4 for IPv4)",
			pkt.ProtocolSize,
		)
	}

	requiredLength := 8 +
		(2 * int(pkt.HardwareSize)) +
		(2 * int(pkt.ProtocolSize))

	if len(data) < requiredLength {
		return nil, errors.New("arp packet truncated")
	}

	offset := 8

	pkt.SenderMAC = net.HardwareAddr(
		append([]byte(nil), data[offset:offset+6]...),
	)
	offset += 6

	pkt.SenderIP = net.IPv4(
		data[offset],
		data[offset+1],
		data[offset+2],
		data[offset+3],
	)
	offset += 4

	pkt.TargetMAC = net.HardwareAddr(
		append([]byte(nil), data[offset:offset+6]...),
	)
	offset += 6

	pkt.TargetIP = net.IPv4(
		data[offset],
		data[offset+1],
		data[offset+2],
		data[offset+3],
	)

	return pkt, nil
}

func (a *ARPPacket) IsRequest() bool {
	return a.Opcode == ARPRequest
}

func (a *ARPPacket) IsReply() bool {
	return a.Opcode == ARPReply
}

func (a *ARPPacket) OpcodeString() string {
	switch a.Opcode {
	case ARPRequest:
		return "Request"
	case ARPReply:
		return "Reply"
	default:
		return fmt.Sprintf("Unknown(%d)", a.Opcode)
	}
}

func (a *ARPPacket) String() string {
	return fmt.Sprintf(
		"ARP %s | %s (%s) -> %s (%s)",
		a.OpcodeString(),
		a.SenderIP,
		a.SenderMAC,
		a.TargetIP,
		a.TargetMAC,
	)
}
