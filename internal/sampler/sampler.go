package sampler

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"syscall"

	"github.com/Anthll/PCAP-sampler/internal/capture"
	"github.com/Anthll/PCAP-sampler/internal/cli"
	"github.com/Anthll/PCAP-sampler/internal/decode"
	"github.com/Anthll/PCAP-sampler/internal/flow"
	"github.com/Anthll/PCAP-sampler/internal/report"
)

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
func Run(cfg cli.Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	in, err := capture.OpenReader(cfg.Input)
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}
	defer in.Close()

	format := capture.FormatPCAPNG
	if cfg.OutputFormat == "pcap" {
		format = capture.FormatPCAP
	}
	out, err := capture.OpenWriterFormat(cfg.Output, in.Header(), format)
	if err != nil {
		return fmt.Errorf("open output: %w", err)
	}
	defer out.Close()

	reportWriter, err := report.NewWriter(cfg.Report)
	if err != nil {
		return fmt.Errorf("open report: %w", err)
	}
	defer reportWriter.Close()

	s := New(cfg.Limit)
	var seen, saved, dropped uint64
	for {
		select {
		case <-ctx.Done():
			return reportWriter.WriteSummary(seen, saved, dropped)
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
			continue
		}
		key, ok := flow.KeyFromDecoded(decoded)
		if !ok {
			dropped++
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
		}
		if err := reportWriter.WriteFlow(rowFor(key, stats)); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
		if err := out.Flush(); err != nil {
			return fmt.Errorf("flush capture: %w", err)
		}
	}
	return reportWriter.WriteSummary(seen, saved, dropped)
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
