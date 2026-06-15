package parser

import (
    "encoding/binary"
    "fmt"
)

type TCPPacket struct {
    SrcPort uint16
    DstPort uint16

    SYN bool
    ACK bool
    FIN bool
    RST bool
    PSH bool
    URG bool
}

func ParseTCPPacket(data []byte) (*TCPPacket, error) {
    if len(data) < 20 {
        return nil, fmt.Errorf("packet too small for tcp")
    }

    srcPort := binary.BigEndian.Uint16(data[0:2])
    dstPort := binary.BigEndian.Uint16(data[2:4])

    // Data offset is high 4 bits of byte 12
    dataOffset := (data[12] >> 4) * 4
    if len(data) < int(dataOffset) {
        return nil, fmt.Errorf("invalid tcp header length")
    }

    flags := data[13]

    return &TCPPacket{
        SrcPort: srcPort,
        DstPort: dstPort,
        FIN:     flags&0x01 != 0,
        SYN:     flags&0x02 != 0,
        RST:     flags&0x04 != 0,
        PSH:     flags&0x08 != 0,
        ACK:     flags&0x10 != 0,
        URG:     flags&0x20 != 0,
    }, nil
}