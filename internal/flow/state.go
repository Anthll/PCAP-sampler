package flow

// FlowStats tracks per-flow sampling counters.
type FlowStats struct {
	PacketsSeen      uint64
	PacketsSaved     uint64
	PacketsDiscarded uint64
}

// Truncated reports whether the flow exceeded the sampling limit.
func (s FlowStats) Truncated() bool {
	return s.PacketsDiscarded > 0
}
