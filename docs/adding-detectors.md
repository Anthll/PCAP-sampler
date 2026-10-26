# Adding detectors

Flow detectors implement:

```go
type FlowDetector interface {
    Detect(packet *DecodedPacket) (FlowKey, bool)
}
```

Register detectors on `flow.Registry` in a documented order so the first match wins.

This file will describe detector conventions, malformed-packet handling, and tests once protocol support is implemented.
