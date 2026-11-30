package flow

import "github.com/Kopupugal/PCAP-sampler/internal/decode"

// FlowDetector classifies a decoded packet into a flow key when it recognizes the packet.
type FlowDetector interface {
	Detect(packet *decode.DecodedPacket) (FlowKey, bool)
}

type TCPFlowDetector struct{}
type UDPFlowDetector struct{}
type IPProtocolFlowDetector struct{}
type EthernetFlowDetector struct{}

func (TCPFlowDetector) Detect(packet *decode.DecodedPacket) (FlowKey, bool) {
	return keyForCategory(packet, "tcp", FlowTypeTCP)
}

func (UDPFlowDetector) Detect(packet *decode.DecodedPacket) (FlowKey, bool) {
	return keyForCategory(packet, "udp", FlowTypeUDP)
}

func (IPProtocolFlowDetector) Detect(packet *decode.DecodedPacket) (FlowKey, bool) {
	return keyForCategory(packet, "ip", FlowTypeIP)
}

func (EthernetFlowDetector) Detect(packet *decode.DecodedPacket) (FlowKey, bool) {
	key, ok := keyForCategory(packet, "ethernet", FlowTypeEthernet)
	if ok {
		key.LinkType, key.InterfaceID, key.SectionID = packet.LinkType, packet.InterfaceID, packet.SectionID
	}
	return key, ok
}

func keyForCategory(packet *decode.DecodedPacket, category string, flowType FlowType) (FlowKey, bool) {
	if packet == nil || packet.Category != category {
		return FlowKey{}, false
	}
	return FlowKey{
		Type: flowType, SrcAddr: packet.SrcAddr, DstAddr: packet.DstAddr,
		SrcPort: packet.SrcPort, DstPort: packet.DstPort,
		Protocol: packet.Protocol, IPVersion: packet.IPVersion,
	}, true
}

// KeyFromDecoded converts the decoder's validated fields into a directional key.
func KeyFromDecoded(packet *decode.DecodedPacket) (FlowKey, bool) {
	if packet == nil || packet.Category == "" {
		return FlowKey{}, false
	}
	var typ FlowType
	switch packet.Category {
	case "tcp":
		typ = FlowTypeTCP
	case "udp":
		typ = FlowTypeUDP
	case "ip":
		typ = FlowTypeIP
	case "ethernet":
		typ = FlowTypeEthernet
	default:
		return FlowKey{}, false
	}
	key := FlowKey{Type: typ, SrcAddr: packet.SrcAddr, DstAddr: packet.DstAddr, SrcPort: packet.SrcPort, DstPort: packet.DstPort, Protocol: packet.Protocol, IPVersion: packet.IPVersion}
	if typ == FlowTypeEthernet {
		key.LinkType, key.InterfaceID, key.SectionID = packet.LinkType, packet.InterfaceID, packet.SectionID
	}
	return key, true
}
