# PCAP Sampler

Command-line tool that reads PCAP or PCAPNG captures (or stdin), keeps the first N packets of each directional network flow, and writes a smaller capture plus a CSV report.

Milestones 1 and 2 are implemented: the tool has a validated CLI, incremental PCAP/PCAPNG input, stdin support, configurable directional sampling, PCAP/PCAPNG output, and a continuously refreshed CSV report.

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
| `--output` | Sampled capture output path |
| `--report` | CSV report path |
| `--limit` | Maximum retained packets per directional flow (default 10) |
| `--output-format` | `pcapng` (default) or `pcap` |
| `--help` | Show usage |

`--input` and `--output` must not be the same file. `--limit` must be greater than 0.

## Current behavior

The tool reads classic PCAP and PCAPNG files one packet at a time. Recognized packets are assigned to directional flows and only the first `--limit` packets per flow are written. Malformed or unclassifiable packets are dropped and included in the summary row of the CSV report.

PCAP output is useful for compatibility, but PCAPNG is the default because it can retain interface context. The GoPacket PCAPNG writer emits supported interface and enhanced-packet metadata; unsupported source-specific options cannot be guaranteed to round-trip.

Read from stdin:

```text
pcap-sampler --input - --output sampled.pcapng --report flows.csv < capture.pcap
```

## Layout

```text
cmd/pcap-sampler/   CLI entry
internal/cli/       Flags and validation
internal/capture/   Incremental PCAP/PCAPNG readers and writers
internal/decode/    Safe Ethernet/VLAN/IP/TCP/UDP decoding
internal/flow/      Directional flow keys, detectors, and stats
internal/sampler/   Per-flow sampling and interrupt handling
internal/report/    Atomic CSV report snapshots
docs/               Architecture and policy notes
```

## License

MIT. See [LICENSE](LICENSE).
