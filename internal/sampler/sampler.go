package sampler

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"syscall"

	"github.com/Kopupugal/PCAP-sampler/internal/capture"
	"github.com/Kopupugal/PCAP-sampler/internal/cli"
	"github.com/Kopupugal/PCAP-sampler/internal/decode"
	"github.com/Kopupugal/PCAP-sampler/internal/flow"
	"github.com/Kopupugal/PCAP-sampler/internal/report"
)

const reportCheckpointPackets = 256

// Sampler applies a per-flow packet retention limit.
type Sampler struct {
	Limit int
	flows map[flow.FlowKey]flow.FlowStats
}

// New constructs a sampler with the given per-flow limit.
func New(limit int) *Sampler {
	return &Sampler{Limit: limit, flows: make(map[flow.FlowKey]flow.FlowStats)}
}

// Observe records a packet for key and reports whether it should be retained.
func (s *Sampler) Observe(key flow.FlowKey) (retain bool, stats flow.FlowStats, err error) {
	if s == nil || s.Limit <= 0 {
		return false, flow.FlowStats{}, fmt.Errorf("sampler: invalid limit")
	}
	stats = s.flows[key]
	stats.PacketsSeen++
	if stats.PacketsSaved < uint64(s.Limit) {
		stats.PacketsSaved++
		retain = true
	} else {
		stats.PacketsDiscarded++
	}
	s.flows[key] = stats
	return retain, stats, nil
}

// Run processes a capture incrementally and writes a PCAPNG or PCAP output.
func Run(cfg cli.Config) (runErr error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	in, err := capture.OpenReader(cfg.Input)
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}
	defer func() {
		if err := in.Close(); err != nil {
			runErr = combineRunError(runErr, "close input", err)
		}
	}()
	if in.Header().Format == capture.FormatPCAPNG && cfg.OutputFormat == "pcap" {
		return fmt.Errorf("PCAPNG input cannot be written as classic PCAP; use --output-format pcapng")
	}

	format := capture.FormatPCAPNG
	if cfg.OutputFormat == "pcap" {
		format = capture.FormatPCAP
	}
	out, err := capture.OpenWriterFormat(cfg.Output, in.Header(), format)
	if err != nil {
		return fmt.Errorf("open output: %w", err)
	}
	defer func() {
		if err := out.Close(); err != nil {
			runErr = combineRunError(runErr, "close output", err)
		}
	}()

	reportWriter, err := report.NewWriter(cfg.Report)
	if err != nil {
		return fmt.Errorf("open report: %w", err)
	}

	s := New(cfg.Limit)
	detectors := flow.NewDefaultRegistry()
	var seen, saved, discarded, dropped uint64
	finalized := false
	finalize := func() error {
		err := reportWriter.WriteSummary(seen, saved, discarded, dropped)
		if err == nil {
			finalized = true
		}
		return err
	}
	defer func() {
		if !finalized {
			_ = finalize()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return finalize()
		default:
		}
		rec, err := in.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read capture: %w", err)
		}
		seen++
		decoded, err := decode.Decode(rec)
		if err != nil {
			dropped++
			if seen%reportCheckpointPackets == 0 {
				if err := reportWriter.WriteSummary(seen, saved, discarded, dropped); err != nil {
					return fmt.Errorf("write report checkpoint: %w", err)
				}
			}
			continue
		}
		key, ok := detectors.Detect(decoded)
		if !ok {
			dropped++
			if seen%reportCheckpointPackets == 0 {
				if err := reportWriter.WriteSummary(seen, saved, discarded, dropped); err != nil {
					return fmt.Errorf("write report checkpoint: %w", err)
				}
			}
			continue
		}
		retain, stats, err := s.Observe(key)
		if err != nil {
			return err
		}
		if retain {
			if err := out.Write(rec); err != nil {
				return fmt.Errorf("write capture: %w", err)
			}
			saved++
		} else {
			discarded++
		}
		if err := reportWriter.UpdateFlow(rowFor(key, stats)); err != nil {
			return fmt.Errorf("update report: %w", err)
		}
		if err := out.Flush(); err != nil {
			return fmt.Errorf("flush capture: %w", err)
		}
		if seen%reportCheckpointPackets == 0 {
			if err := reportWriter.WriteSummary(seen, saved, discarded, dropped); err != nil {
				return fmt.Errorf("write report checkpoint: %w", err)
			}
		}
	}
	return finalize()
}

func combineRunError(existing error, operation string, cause error) error {
	if existing == nil {
		return fmt.Errorf("%s: %w", operation, cause)
	}
	return fmt.Errorf("%w; %s: %v", existing, operation, cause)
}

func rowFor(key flow.FlowKey, stats flow.FlowStats) []string {
	return []string{key.String(), string(key.Type), key.SrcAddr, fmt.Sprint(key.SrcPort), key.DstAddr, fmt.Sprint(key.DstPort), key.Protocol, fmt.Sprint(stats.PacketsSeen), fmt.Sprint(stats.PacketsSaved), fmt.Sprint(stats.PacketsDiscarded), fmt.Sprint(stats.Truncated()), "0"}
}

// Rows returns flow keys in stable order for tests and diagnostics.
func (s *Sampler) Rows() []flow.FlowKey {
	keys := make([]flow.FlowKey, 0, len(s.flows))
	for key := range s.flows {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	return keys
}
