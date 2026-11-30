package flow

import "fmt"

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
	Type        FlowType
	SrcAddr     string
	SrcPort     uint16
	DstAddr     string
	DstPort     uint16
	Protocol    string
	IPVersion   uint8
	LinkType    uint32
	InterfaceID uint32
	SectionID   uint32
}

func (k FlowKey) String() string {
	return fmt.Sprintf("%s|%d|%s:%d|%s:%d|%s|link=%d|section=%d|interface=%d", k.Type, k.IPVersion, k.SrcAddr, k.SrcPort, k.DstAddr, k.DstPort, k.Protocol, k.LinkType, k.SectionID, k.InterfaceID)
}
