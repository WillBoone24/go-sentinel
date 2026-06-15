package parser

type Packet struct {
	Ethernet *EthernetFrame
	IPv4     *IPv4Packet
	TCP      *TCPPacket
	UDP      *UDPPacket
	DNS      *DNSPacket
	ARP      *ARPPacket
}

func ParsePacket(data []byte) (*Packet, error) {
	packet := &Packet{}

	// Ethernet
	eth, err := ParseEthernetFrame(data)
	if err != nil {
		return nil, err
	}
	packet.Ethernet = eth

	// Only IPv4 for now
	if eth.EtherType != 0x0800 {
		return packet, nil
	}

	// IPv4
	ipv4, err := ParseIPv4Packet(eth.Payload)
	if err != nil {
		return nil, err
	}
	packet.IPv4 = ipv4

	// TCP
	if ipv4.Protocol == 6 {
		tcp, err := ParseTCPPacket(ipv4.Payload)
		if err == nil {
			packet.TCP = tcp
		}
	}

	// UDP
	if ipv4.Protocol == 17 {
		udp, err := ParseUDPPacket(ipv4.Payload)
		if err == nil {
			packet.UDP = udp
			if udp.SrcPort == 53 || udp.DstPort == 53 || udp.SrcPort == 9999 {
				dns, err := ParseDNSPacket(udp.Payload)
				if err == nil {
					packet.DNS = dns
				}
			}
		}
	}

	return packet, nil
}
