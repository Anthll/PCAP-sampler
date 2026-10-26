package flow

// FlowType names the classification used for a flow key.
type FlowType string

const (
	FlowTypeTCP      FlowType = "tcp"
	FlowTypeUDP      FlowType = "udp"
	FlowTypeIP       FlowType = "ip"
	FlowTypeEthernet FlowType = "ethernet"
	FlowTypeFallback FlowType = "fallback"
)

// FlowKey uniquely identifies a directional flow.
type FlowKey struct {
	Type      FlowType
	SrcAddr   string
	SrcPort   uint16
	DstAddr   string
	DstPort   uint16
	Protocol  string
	IPVersion uint8
}
