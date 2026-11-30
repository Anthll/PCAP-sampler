# PCAP Sampler

Command-line tool that reads PCAP or PCAPNG captures (or stdin), keeps the first N packets of each directional network flow, and writes a smaller capture plus a CSV report.

Milestones 1–5 are implemented at their initial scope. Milestone 6 validation is in progress; the completed checks and remaining work are tracked below.

## Build

Requires Go 1.22 or later.

Install the latest tagged version:

```text
go install github.com/Kopupugal/PCAP-sampler/cmd/pcap-sampler@latest
```

Or build the checked-out source (requires `make`):

```text
make check
make build VERSION=dev
```

The build is written to `bin/pcap-sampler`. Run `make race` to include Go's race detector. `--version` reports the injected release version, Go module version for versioned `go install`, or `dev` for an untagged local build.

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
| `--input` | PCAP/PCAPNG path, or `-` for standard input |
| `--output` | Sampled capture output path |
| `--report` | CSV report path |
| `--limit` | Maximum retained packets per directional flow (default 10) |
| `--output-format` | `pcapng` (default) or `pcap` |
| `--version` | Print version and exit |
| `--help` | Show usage |

`--input` and `--output` must not be the same file. `--limit` must be greater than 0.

## Current behavior

The tool reads classic PCAP and PCAPNG files one packet at a time. Recognized packets are assigned to directional flows and only the first `--limit` packets per flow are written. When transport decoding fails, a valid IP header can still define an IP flow; when IP decoding fails, a valid Ethernet header can still define an Ethernet flow. Packets without a validated flow layer are dropped and counted in the CSV summary. PCAPNG input cannot be downgraded to PCAP; classic PCAP input can be written as PCAPNG.

PCAP output is available for classic-PCAP inputs. PCAPNG is the default and preserves packet bytes, timestamps (including interface offsets), link types, and the interface fields exposed by GoPacket (`name`, `comment`, `description`, `filter`, and `OS`). Output timestamps use nanosecond resolution; section-level metadata, interface statistics, and unexposed options are not guaranteed to round-trip.

Read from stdin:

```text
pcap-sampler --input - --output sampled.pcapng --report flows.csv < capture.pcap
```

## Progress

| Milestone | Status | Implemented / remaining |
|---|---|---|
| 1. Project foundation | Complete | Go module now matches the fork; CLI validates flags and rejects conflicting input/output/report paths |
| 2. Capture input/output | Complete (supported metadata scope) | Streaming PCAP/PCAPNG, stdin, byte order, timestamps/offsets, multiple sections with repeated interface IDs, exposed interface fields; PCAPNG-to-PCAP downgrade is rejected |
| 3. Packet decoding and flow keys | Implemented; extended tests | Ordered TCP/UDP/other-IP/Ethernet detector registry; Ethernet/VLAN, IPv4/IPv6, fragments, malformed/truncated handling, directional keys and capture-interface context |
| 4. Sampling engine | Complete | Directional independent budgets, packet order, configurable limit, final output flush on completion/interruption |
| 5. CSV reporting | Complete | Flow and global counters; atomic snapshots every 256 input packets and a final snapshot |
| 6. Validation and performance | In progress | Automated byte-order, multi-section/mixed-interface, timestamp-offset, protocol, fragment, malformed, stdin, and format-policy tests; reproducible microbenchmarks and a small real-capture resource sample. Wireshark and broader cross-platform/large-capture validation remain |
| 7. Documentation and release | In progress | Install/build/test guidance, `--version`, CI and tag-triggered cross-platform release workflows, dependency license inventory and bundled notices are ready; hosted workflow execution and publishing a test release remain |

### Next implementation stage

Do not treat the current small-capture measurements as production performance claims. The next work is Wireshark verification and repeatable runs on larger representative captures and another supported OS; performance optimization or concurrency should follow those results.

## Supervisor review status

**Ready for supervisor implementation review.** Core milestones, automated tests, CI/release scaffolding, and a documented local benchmark are available. This is not a claim of final acceptance: Wireshark inspection, larger representative-capture measurements, hosted CI execution, and a tagged-release smoke test remain outstanding.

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
