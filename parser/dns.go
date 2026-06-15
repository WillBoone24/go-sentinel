package parser

import (
	"encoding/binary"
	"fmt"
	"strings"
)

type DNSPacket struct {
	ID         uint16
	IsResponse bool
	QDCount    uint16
	ANCount    uint16
	QueryName  string
	AnswerName string
	AnswerIP   string
}

func ParseDNSPacket(data []byte) (*DNSPacket, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("dns packet too small")
	}

	packet := &DNSPacket{
		ID:         binary.BigEndian.Uint16(data[0:2]),
		IsResponse: (data[2] & 0x80) != 0,
		QDCount:    binary.BigEndian.Uint16(data[4:6]),
		ANCount:    binary.BigEndian.Uint16(data[6:8]),
	}

	offset := 12

	// Parse question section
	if packet.QDCount > 0 {
		name, newOffset, err := readDNSName(data, offset)
		if err != nil {
			return packet, nil
		}
		packet.QueryName = name
		offset = newOffset + 4 // skip QTYPE (2) and QCLASS (2)
	}

	// Parse answer section
	if packet.ANCount > 0 && offset < len(data) {
		name, newOffset, err := readDNSName(data, offset)
		if err != nil {
			return packet, nil
		}
		packet.AnswerName = name
		offset = newOffset

		// Need TYPE (2) + CLASS (2) + TTL (4) + RDLENGTH (2) = 10 bytes
		if offset+10 > len(data) {
			return packet, nil
		}

		rrType := binary.BigEndian.Uint16(data[offset : offset+2])
		rdLength := binary.BigEndian.Uint16(data[offset+8 : offset+10])
		offset += 10

		// Type 1 = A record, rdLength must be 4 bytes for an IPv4 address
		if rrType == 1 && rdLength == 4 && offset+4 <= len(data) {
			packet.AnswerIP = fmt.Sprintf("%d.%d.%d.%d",
				data[offset],
				data[offset+1],
				data[offset+2],
				data[offset+3],
			)
		}

		// If no question section was parsed, use answer name as query name
		if packet.QueryName == "" {
			packet.QueryName = packet.AnswerName
		}
	}

	return packet, nil
}

// readDNSName handles both regular labels and pointer compression
func readDNSName(data []byte, offset int) (string, int, error) {
	var labels []string
	visited := 0

	for {
		if offset >= len(data) {
			return "", offset, fmt.Errorf("dns name exceeds packet length")
		}

		length := int(data[offset])

		// pointer compression (top 2 bits set)
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(data) {
				return "", offset, fmt.Errorf("invalid dns pointer")
			}
			pointer := int(binary.BigEndian.Uint16(data[offset:offset+2]) & 0x3FFF)
			offset += 2
			name, _, err := readDNSName(data, pointer)
			if err != nil {
				return "", offset, err
			}
			labels = append(labels, name)
			return strings.Join(labels, "."), offset, nil
		}

		if length == 0 {
			offset++
			break
		}

		offset++
		if offset+length > len(data) {
			return "", offset, fmt.Errorf("invalid dns label length")
		}

		labels = append(labels, string(data[offset:offset+length]))
		offset += length
		visited++

		if visited > 128 {
			return "", offset, fmt.Errorf("dns name too long")
		}
	}

	return strings.Join(labels, "."), offset, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
