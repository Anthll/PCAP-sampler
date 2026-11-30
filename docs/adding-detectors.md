# Adding detectors

Flow detectors implement:

```go
type FlowDetector interface {
    Detect(packet *DecodedPacket) (FlowKey, bool)
}
```

Register detectors on `flow.Registry` in a documented order so the first match wins. The current built-in order is TCP, UDP, other IP, then Ethernet fallback.

Detectors must be directional: reversing source and destination produces a different `FlowKey`. A detector must return `false` when the packet is malformed or lacks enough validated fields for its category; the caller then attempts a lower-layer classification or drops the packet.

The decoder currently exposes validated addresses, ports, protocol, IP version, and packet metadata through `decode.DecodedPacket`. New detectors should not parse raw bytes again. Add focused tests for matching, reverse-direction separation, malformed input, and detector precedence before registering a new detector.
