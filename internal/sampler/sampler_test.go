package sampler

import (
	"errors"
	"testing"

	"github.com/Kopupugal/PCAP-sampler/internal/flow"
)

func TestObserveAppliesIndependentDirectionalBudgets(t *testing.T) {
	s := New(2)
	forward := flow.FlowKey{Type: flow.FlowTypeTCP, SrcAddr: "192.0.2.1", SrcPort: 1000, DstAddr: "192.0.2.2", DstPort: 443, Protocol: "TCP", IPVersion: 4}
	reverse := flow.FlowKey{Type: flow.FlowTypeTCP, SrcAddr: "192.0.2.2", SrcPort: 443, DstAddr: "192.0.2.1", DstPort: 1000, Protocol: "TCP", IPVersion: 4}

	var forwardStats flow.FlowStats
	for i := 0; i < 3; i++ {
		retain, stats, err := s.Observe(forward)
		if err != nil {
			t.Fatal(err)
		}
		if retain != (i < 2) {
			t.Fatalf("forward packet %d retained = %v", i, retain)
		}
		forwardStats = stats
	}
	retain, stats, err := s.Observe(reverse)
	if err != nil {
		t.Fatal(err)
	}
	if !retain || stats.PacketsSeen != 1 || stats.PacketsSaved != 1 || stats.PacketsDiscarded != 0 {
		t.Fatalf("reverse direction did not get independent budget: retain=%v stats=%+v", retain, stats)
	}
	if forwardStats.PacketsSeen != 3 || forwardStats.PacketsSaved != 2 || forwardStats.PacketsDiscarded != 1 || !forwardStats.Truncated() {
		t.Fatalf("unexpected forward counters: %+v", forwardStats)
	}
}

func TestCombineRunErrorKeepsProcessingAndCloseFailures(t *testing.T) {
	processingErr := errors.New("packet write failed")
	closeErr := errors.New("output close failed")
	got := combineRunError(processingErr, "close output", closeErr)
	if !errors.Is(got, processingErr) {
		t.Fatalf("combined error lost processing failure: %v", got)
	}
	if got == nil || got.Error() != "packet write failed; close output: output close failed" {
		t.Fatalf("unexpected combined error: %v", got)
	}
}

func BenchmarkSamplerObserve(b *testing.B) {
	s := New(10)
	key := flow.FlowKey{Type: flow.FlowTypeUDP, SrcAddr: "192.0.2.1", SrcPort: 5000, DstAddr: "192.0.2.2", DstPort: 53, Protocol: "UDP", IPVersion: 4}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := s.Observe(key); err != nil {
			b.Fatal(err)
		}
	}
}
