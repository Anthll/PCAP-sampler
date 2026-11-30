package flow

import "github.com/Kopupugal/PCAP-sampler/internal/decode"

// Registry tries detectors in registration order.
type Registry struct {
	detectors []FlowDetector
}

// NewRegistry returns a registry with detectors in documented priority order.
func NewRegistry(detectors ...FlowDetector) *Registry {
	copied := make([]FlowDetector, len(detectors))
	copy(copied, detectors)
	return &Registry{detectors: copied}
}

// NewDefaultRegistry returns built-in detectors in protocol-to-link-layer priority order.
func NewDefaultRegistry() *Registry {
	return NewRegistry(TCPFlowDetector{}, UDPFlowDetector{}, IPProtocolFlowDetector{}, EthernetFlowDetector{})
}

// Detect returns the first matching flow key.
func (r *Registry) Detect(packet *decode.DecodedPacket) (FlowKey, bool) {
	if r == nil {
		return FlowKey{}, false
	}
	for _, d := range r.detectors {
		if key, ok := d.Detect(packet); ok {
			return key, true
		}
	}
	return FlowKey{}, false
}
