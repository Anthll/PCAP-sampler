package flow

import "github.com/Anthll/PCAP-sampler/internal/decode"

// FlowDetector classifies a decoded packet into a flow key when it recognizes the packet.
type FlowDetector interface {
	Detect(packet *decode.DecodedPacket) (FlowKey, bool)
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
	return FlowKey{Type: typ, SrcAddr: packet.SrcAddr, DstAddr: packet.DstAddr, SrcPort: packet.SrcPort, DstPort: packet.DstPort, Protocol: packet.Protocol, IPVersion: packet.IPVersion}, true
}
