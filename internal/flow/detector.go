package flow

import "github.com/Anthll/PCAP-sampler/internal/decode"

// FlowDetector classifies a decoded packet into a flow key when it recognizes the packet.
type FlowDetector interface {
	Detect(packet *decode.DecodedPacket) (FlowKey, bool)
}
