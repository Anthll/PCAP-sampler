package flow

import "github.com/Anthll/PCAP-sampler/internal/decode"

// Registry tries detectors in registration order.
type Registry struct {
	detectors []FlowDetector
}

// NewRegistry returns an empty registry. Detectors are added in later phases.
func NewRegistry(detectors ...FlowDetector) *Registry {
	copied := make([]FlowDetector, len(detectors))
	copy(copied, detectors)
	return &Registry{detectors: copied}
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
