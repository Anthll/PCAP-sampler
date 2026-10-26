package decode

import (
	"errors"

	"github.com/Anthll/PCAP-sampler/internal/capture"
)

var ErrNotImplemented = errors.New("decode: not implemented")

// DecodedPacket holds decoded link/network/transport fields for flow detection.
// Layer fields will be added in later phases.
type DecodedPacket struct {
	Record *capture.Record
}

// Decode inspects a capture record. Phase 1 is a stub.
func Decode(_ *capture.Record) (*DecodedPacket, error) {
	return nil, ErrNotImplemented
}
