# PCAP Sampler

Command-line tool that reads PCAP or PCAPNG captures (or stdin), keeps the first N packets of each directional network flow, and writes a smaller capture plus a CSV report.

This repository is in **Phase 2**: classic PCAP files can be read incrementally and rewritten. Flow sampling, CSV reporting, and PCAPNG are not implemented yet.

## Build

Requires Go 1.22 or later.

```text
go build -o pcap-sampler ./cmd/pcap-sampler
```

## Usage

```text
pcap-sampler \
  --input capture.pcap \
  --output sampled.pcap \
  --report flows.csv \
  --limit 10
```

| Flag | Meaning |
|---|---|
| `--input` | Classic PCAP path, or `-` for standard input |
| `--output` | Classic PCAP output path |
| `--report` | CSV report path (required, unused in this phase) |
| `--limit` | Maximum retained packets per flow (default 10; unused in this phase) |
| `--help` | Show usage |

`--input` and `--output` must not be the same file. `--limit` must be greater than 0.

## Current behavior

The tool reads a classic PCAP file (little- or big-endian, microsecond or nanosecond timestamps) one packet at a time and writes every packet to a new classic PCAP file. PCAPNG input is rejected with an error. Sampling and CSV output come in later phases.

Read from stdin:

```text
pcap-sampler --input - --output sampled.pcap --report flows.csv < capture.pcap
```

## Layout

```text
cmd/pcap-sampler/   CLI entry
internal/cli/       Flags and validation
internal/capture/   Classic PCAP reader and writer
internal/decode/    Packet decode stub
internal/flow/      Flow keys, detectors, stats
internal/sampler/   Copies packets until sampling is implemented
internal/report/    CSV report stub
docs/               Architecture and policy notes
```

## License

MIT. See [LICENSE](LICENSE).
