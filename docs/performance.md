# Performance and validation

## Reproduce the measurements

Run the deterministic microbenchmarks with:

```text
go test ./internal/capture ./internal/decode ./internal/sampler ./internal/report -run '^$' -bench . -benchmem -benchtime=1s
```

The capture-reader benchmark parses 1,024 synthetic 256-byte records from memory. It measures parser cost, not disk throughput. Decoder and sampler benchmarks isolate those components; the report-refresh benchmark writes an atomic CSV snapshot with 100 flow rows.

For a real-file run on macOS, build the CLI and use `/usr/bin/time -l` with a representative input, then compare `stat -f %z` for input and output and inspect the CSV `__summary__` row. Record Go version, OS/architecture, CPU, capture size/packet count, command, elapsed time, peak RSS, and output size. Do not compare results across different capture files as if they were equivalent workloads.

## Initial local results

Measured on Go 1.27.3, macOS `darwin/arm64`, Apple M1, using the commands above and the workspace's small `mac_wifi.pcap` sample. These are an initial local baseline, not a performance target:

| Measurement | Result | Scope |
|---|---:|---|
| Classic PCAP reader | 2,481 MB/s; 112 µs/op; 458,925 B/op | In-memory synthetic capture, 1,024 × 256-byte records |
| Ethernet fallback decoder | 221 MB/s; 271 ns/op; 802 B/op | Single 60-byte frame |
| Per-flow sampler update | 135 ns/op; 0 B/op | Repeated updates to one flow key |
| CSV update in memory | 53 ns/op; 192 B/op | One row update with 100 flows in state |
| Atomic CSV snapshot | 242 µs/op; 7.5 KB/op | Full 100-flow CSV rewrite |
| Small capture end-to-end | 0.01 s; 15.3 MB max RSS | 226,314-byte input, 373 packets, 237 saved, 136 discarded, 136,092-byte PCAPNG output |

The CSV benchmark motivated the 256-packet snapshot interval: rewriting the whole report for every input packet would make report I/O grow with both packet count and flow count. The final snapshot is still written on normal completion and handled termination.

Remaining validation:

- Open sampled PCAPNG in Wireshark/tshark (not installed in the current environment).
- Repeat measurements on larger representative captures and another supported operating system.
- Extend multi-section PCAPNG coverage to section metadata and uncommon interface/link-type combinations; repeated interface IDs across sections are covered.
- Record end-to-end throughput, peak memory, and output-size ratios on those datasets.

The implementation should remain incremental: do not load an entire capture into memory. Per-flow state necessarily grows with the number of unique flows; benchmark that separately for high-cardinality inputs.
