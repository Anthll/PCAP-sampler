package sampler

import (
	"errors"
	"fmt"

	"github.com/Anthll/PCAP-sampler/internal/capture"
	"github.com/Anthll/PCAP-sampler/internal/cli"
	"github.com/Anthll/PCAP-sampler/internal/flow"
)

var ErrNotImplemented = errors.New("sampler: not implemented")

// Sampler applies a per-flow packet retention limit.
type Sampler struct {
	Limit int
}

// New constructs a sampler with the given per-flow limit.
func New(limit int) *Sampler {
	return &Sampler{Limit: limit}
}

// Observe records a packet for key and reports whether it should be retained.
// Sampling is not implemented yet; the CLI currently copies every packet.
func (s *Sampler) Observe(_ flow.FlowKey) (retain bool, stats flow.FlowStats, err error) {
	return false, flow.FlowStats{}, ErrNotImplemented
}

// Run copies every packet from input to a classic PCAP output.
// Flow sampling and CSV reporting are not implemented yet.
func Run(cfg cli.Config) error {
	in, err := capture.OpenReader(cfg.Input)
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}
	defer in.Close()

	out, err := capture.OpenWriter(cfg.Output, in.Header())
	if err != nil {
		return fmt.Errorf("open output: %w", err)
	}
	defer out.Close()

	if _, err := capture.Copy(out, in); err != nil {
		return fmt.Errorf("copy packets: %w", err)
	}
	return nil
}
