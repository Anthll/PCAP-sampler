# PCAP Sampler

Command-line tool that reads PCAP or PCAPNG captures (or stdin), keeps the first N packets of each directional network flow, and writes a smaller capture plus a CSV report.

Milestones 1–5 are implemented at their initial scope. The current focus is Milestone 6 validation and performance hardening.

## Build

Requires Go 1.22 or later.

```text
go build -o pcap-sampler ./cmd/pcap-sampler
```

## Usage

```text
pcap-sampler \
  --input capture.pcap \
  --output sampled.pcapng \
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

## Progress

| Milestone | Status | Implemented / remaining |
|---|---|---|
| 1. Project foundation | Complete | Go module, CLI validation, package boundaries, directional-flow and output policies |
| 2. Capture input/output | Complete | Incremental PCAP and PCAPNG reading/writing, stdin, timestamps, interface mapping |
| 3. Packet decoding and flow keys | Core complete | Ethernet, VLAN, IPv4/IPv6, TCP/UDP, other IP protocols, non-IP Ethernet, malformed/truncated handling; broader link-type, extension-header, and fragment fixtures remain for validation |
| 4. Sampling engine | Complete | Sequential per-direction budgets, configurable limit, packet-order preservation, interrupt-safe flushing |
| 5. CSV reporting | Complete | Atomic live snapshots, flow counters, truncation flag, malformed-packet summary row |
| 6. Validation and performance | Next | Byte-order and multi-interface matrices, Wireshark checks, benchmarks, memory/output measurements |
| 7. Documentation and release | Planned | Final installation/release documentation, license review, reproducible release process |

### Next implementation stage

The next work package is Milestone 6 validation: expand capture fixtures for byte order, multiple PCAPNG interfaces, IPv6 extension headers, fragments, malformed records, and unsupported link types; then add reproducible benchmarks before considering concurrency or decoder optimization.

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
