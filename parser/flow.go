package parser

import (
        "fmt"
        "sync"
        "time"
)

type Flow struct {
        Key string

        SrcIP string
        DstIP string

        SrcPort uint16
        DstPort uint16

        Protocol uint8

        PacketCount uint64
        ByteCount   uint64

        FirstSeen time.Time
        LastSeen  time.Time
}

type FlowTracker struct {
        mutex sync.RWMutex
        Flows map[string]*Flow
}

func NewFlowTracker() *FlowTracker {

        return &FlowTracker{
                Flows: make(map[string]*Flow),
        }
}

func BuildFlowKey(
        srcIP string,
        dstIP string,
        srcPort uint16,
        dstPort uint16,
        proto uint8,
) string {

        return fmt.Sprintf(
                "%s:%d-%s:%d-%d",
                srcIP,
                srcPort,
                dstIP,
                dstPort,
                proto,
        )
}

func (ft *FlowTracker) ProcessPacket(
        packet *Packet,
        timestamp time.Time,
) {

        if packet.IPv4 == nil {
                return
        }

        var srcPort uint16
        var dstPort uint16

        if packet.TCP != nil {

                srcPort = packet.TCP.SrcPort
                dstPort = packet.TCP.DstPort

        } else if packet.UDP != nil {

                srcPort = packet.UDP.SrcPort
                dstPort = packet.UDP.DstPort
        }

        key := BuildFlowKey(
                packet.IPv4.SrcIP,
                packet.IPv4.DstIP,
                srcPort,
                dstPort,
                packet.IPv4.Protocol,
        )

        ft.mutex.Lock()
        defer ft.mutex.Unlock()

        flow, exists := ft.Flows[key]

        if !exists {

                flow = &Flow{
                        Key:       key,
                        SrcIP:     packet.IPv4.SrcIP,
                        DstIP:     packet.IPv4.DstIP,
                        SrcPort:   srcPort,
                        DstPort:   dstPort,
                        Protocol:  packet.IPv4.Protocol,
                        FirstSeen: timestamp,
                }

                ft.Flows[key] = flow
        }

        flow.PacketCount++
        flow.ByteCount += uint64(len(packet.IPv4.Payload))
        flow.LastSeen = timestamp
}
