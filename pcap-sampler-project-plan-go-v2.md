# PCAP Sampler: Project Plan and Architecture

## 1. Project Overview

PCAP Sampler is a modular, high-performance command-line tool written in Go. It reads packet-capture data from PCAP or PCAPNG files, or from standard input, identifies network flows, retains the first 10 packets belonging to each flow by default, and produces a smaller capture file alongside a CSV report.

The central requirement is flow coverage rather than random packet sampling: every recognized flow that appears in the input should be represented in the output, while packets beyond the per-flow limit are excluded.

The implementation should process captures incrementally so that large input files do not need to be loaded entirely into memory.

## 2. Goals and Functional Requirements

### Input
- Read classic PCAP and PCAPNG capture files.
- Support reading capture data from standard input (`stdin`).
- Handle capture byte order and packet timestamps correctly.
- Respect packet link-layer types and relevant interface metadata.

### Flow identification
- Identify flows using addresses, ports, and protocol information appropriate to each packet.
- Support TCP/UDP, other IP protocols, and non-IP Ethernet traffic.
- Use a clearly documented policy for unsupported or malformed packets.

### Sampling
- Keep packets 1 through 10 for each flow by default.
- Discard later packets for that flow without affecting other flows.
- Make the packet limit configurable through the command line.

### Output
- Write a valid sampled capture.
- Generate a CSV report containing flow details and packet counts.
- Track observed, retained, and discarded packets separately.
- Record whether each flow exceeded the sampling limit.

### Non-functional requirements
- Process packet records incrementally.
- Avoid unsafe memory access and validate packet boundaries before decoding.
- Keep modules independently testable.
- Measure throughput, memory use, and output size on representative captures.

## 3. Flow Identification Rules

The initial flow-key policy is:

| Packet category | Flow key |
|---|---|
| TCP | directional source/destination endpoints, TCP protocol |
| UDP | directional source/destination endpoints, UDP protocol |
| Other protocols | source and destination addresses, protocol identifier |
| Non-IP Ethernet | Capture link-layer context, directional MAC endpoints, EtherType |
| Unsupported or malformed packets | Explicit fallback classification or unsupported-packet handling |

For TCP and UDP, each direction is a separate flow. Do not canonicalize the endpoints. Each endpoint includes its address and, where applicable, transport port. Include IP version and protocol in the key so unrelated traffic is not merged.

For non-TCP/UDP IP traffic, include the IP protocol identifier so ICMP and other protocols between the same addresses remain distinct.

### Fragmentation and IPv6 extension headers
~~- IPv6 extension headers may occur before TCP/UDP headers and must be handled deliberately.~~
~~- Non-initial IP fragments may not contain transport ports. Either implement fragment association or classify fragments whose flow cannot be determined separately.~~
- Document how malformed, truncated, unsupported, and unclassifiable packets are counted and whether they are written to the output.


### Flow-key example

Each direction has an independent TCP flow key:

```text
192.168.1.10:5000 -> 192.168.1.20:443 TCP
192.168.1.20:443  -> 192.168.1.10:5000 TCP
192.168.1.10:5000 -> 192.168.1.20:443 TCP
```

These are preserved as two different directional flows:
```text
flow1_1: 192.168.1.10:5000 -> 192.168.1.20:443 TCP
flow1_2: 192.168.1.10:5000 -> 192.168.1.20:443 TCP
                        .
                        .
                        .
flow2_1: 192.168.1.20:443  -> 192.168.1.10:5000 TCP
                        .
```

A different protocol or port produces a different flow key.

## 4. High-Level Architecture

```text
+-------------------------------+
| CLI and Configuration         |
| paths, limit, flow policy     |
+---------------+---------------+
                |
                v
+-------------------------------+
| Capture Reader                |
| PCAP / PCAPNG / stdin         |
+---------------+---------------+
                |
                v
+-------------------------------+
| Packet Decoder                |
| Ethernet, VLAN, IP, TCP, UDP  |
+---------------+---------------+
                |
                v
+-------------------------------+
| Flow Detector Registry        |
| selects detector and key      |
+---------------+---------------+
                |
                v
+-------------------------------+
| Flow State and Sampling       |
| counters and per-flow limit   |
+---------------+---------------+
                |
          +-----+------+
          |            |
          v            v
+----------------+  +----------------+
| Capture Writer |  | CSV Reporter   |
| sampled packets|  | flow statistics|
+----------------+  +----------------+
```

### Module responsibilities

1. **CLI and configuration** — parse paths, packet limit, flow policy, output format, and report location.
2. **Capture reader** — read records incrementally, determine the capture format, expose timestamps, captured lengths, link types, and interface context needed downstream.
3. **Packet decoder** — decode link-layer and network/transport headers safely, including Ethernet, VLAN, IPv4, IPv6, TCP, and UDP.
4. **Flow detector registry** — try registered detectors in a documented order and return a flow key when a detector recognizes a packet.
5. **Flow state table** — maintain per-flow packet counters and decide whether each packet is retained.
6. **Capture writer** — write retained packet data and required packet metadata in the selected output format.
7. **CSV reporter** — write one row per flow with identifying fields and observed/retained/discarded counts.

The packet decoder, flow detection, sampling engine, capture I/O, and reporting layers should remain separate so protocol support can grow without changing the sampling policy.

Outputs are constructed throughout processing. The capture writer is flushed after retained packets and the CSV report is atomically refreshed after flow updates, so an interrupt leaves the latest usable snapshot.

## 5. Go Libraries and Dependencies

| Component | Recommendation | Purpose |
|---|---|---|
| Language | Go | Main implementation language |
| Capture file I/O | `github.com/google/gopacket/pcapgo` | PCAP and PCAPNG readers/writers |
| Packet decoding | `github.com/google/gopacket` and `github.com/google/gopacket/layers` | Packet representation and protocol layers |
| Flow lookup | Built-in Go `map` | Per-flow state table |
| CSV output | Standard library `encoding/csv` | Report generation |
| CLI | Standard library `flag` initially | Command-line configuration |
| Testing | Standard library `testing` | Unit and integration tests |
| Dependency management | Go modules | Dependency versions and reproducible builds |

Use `pcapgo` for reading and writing existing capture files. Live capture through the `pcap` package is outside the initial scope unless it becomes a requirement.

Validate the chosen reader/writer APIs against representative PCAP and PCAPNG files before relying on them for metadata preservation. Support for reading a format does not automatically guarantee that rewriting preserves every format feature.

## 6. Suggested Source-Code Structure

```text
pcap-sampler/
├── go.mod
├── go.sum
├── LICENSE
├── README.md
├── docs/
│   ├── architecture.md
│   ├── flow-identification.md
│   ├── adding-detectors.md
│   └── performance.md
├── cmd/
│   └── pcap-sampler/
│       └── main.go
├── internal/
│   ├── cli/
│   │   └── flags.go
│   ├── capture/
│   │   ├── reader.go
│   │   ├── writer.go
│   │   └── format.go
│   ├── decode/
│   │   └── packet.go
│   ├── flow/
│   │   ├── key.go
│   │   ├── detector.go
│   │   ├── registry.go
│   │   └── state.go
│   ├── sampler/
│   │   └── sampler.go
│   └── report/
│       └── csv.go
└── tests/
    ├── flow_keys_test.go
    ├── sampling_test.go
    ├── capture_formats_test.go
    ├── csv_report_test.go
    └── testdata/
```

This is an initial layout, not a requirement to create every file immediately. Add protocol-specific files as the implementation grows. Keep implementation packages under `internal/` unless there is a deliberate need to expose a public library API.

## 7. Extensible Flow Detector Design

Use a Go interface to define the detector contract. Final signatures should reflect the packet and flow-key types chosen during implementation.

```go
type FlowDetector interface {
    Detect(packet *DecodedPacket) (FlowKey, bool)
}
```

Each detector recognizes a packet category and returns a key when it can classify the packet.

Suggested detectors:
- `TCPFlowDetector` — IP addresses and TCP ports.
- `UDPFlowDetector` — IP addresses and UDP ports.
- `IPProtocolFlowDetector` — IP addresses and IP protocol identifier.
- `EthernetFlowDetector` — MAC addresses and Ethernet payload type.

The registry coordinates detectors in a documented order. Each detector should specify how it handles malformed input, missing headers, fragmentation, and unsupported packet types. Add unit tests for each detector and for interactions between detectors.

## 8. Sampling Algorithm

For each input packet:

1. Read one capture record and retain its capture metadata.
2. Decode the packet using its link-layer type.
3. Ask the detector registry for a flow key.
4. Apply the documented policy if no flow key can be produced.
5. Increment the observed-packet count for the selected flow. 
6. If the flow's retained count is below the configured limit, write the packet and increment its retained count. Also update the CSV report.
7. Otherwise, increment its discarded count.
8. After end-of-file or command-line interrupt, provide the CSV report from the collected flow state.

A conceptual state type is:

```go
type FlowStats struct {
    PacketsSeen      uint64
    PacketsSaved     uint64
    PacketsDiscarded uint64
}
```

A flow is truncated when `PacketsDiscarded > 0`. With a limit of 10, a flow with 15 observed packets has 10 saved, 5 discarded, and `truncated=true`. A flow with 4 observed packets has 4 saved, 0 discarded, and `truncated=false`.

The first implementation can process packets sequentially. Concurrency should only be introduced after profiling and with an explicit design that preserves per-flow packet order and deterministic sampling.

## 9. Command-Line Interface

A proposed initial interface:

```text
pcap-sampler \
  --input capture.pcap \
  --output sampled.pcap \
  --report flows.csv \
  --limit 10
```

Suggested flags:
- `--input` — input capture path; `-` can represent standard input.
- `--output` — sampled capture path.
- `--report` — CSV report path.
- `--limit` — maximum retained packets per flow; default `10`.
~~- `--flow-direction` — `bidirectional` or `directional`, with `bidirectional` as the recommended default.~~
- `--output-format` — explicit output format if conversion is supported.
- `--help` — show usage.

Validate required paths, numeric limits, incompatible input/output paths, and output-format choices before processing. Send diagnostics to standard error and reserve standard output for capture data only if streaming capture output is explicitly supported.

## 10. CSV Report Design

Recommended columns:

| Column | Meaning |
|---|---|
| `flow_id` | Unique identifier within the processed capture |
| `flow_type` | TCP, UDP, other IP, Ethernet, or fallback category |
| `src_addr` | Source IP or MAC address, where applicable |
| `src_port` | Source port; empty when not applicable |
| `dst_addr` | Destination IP or MAC address, where applicable |
| `dst_port` | Destination port; empty when not applicable |
| `protocol` | Protocol name or numeric identifier |
| `packets_seen` | Packets assigned to the flow |
| `packets_saved` | Packets retained in the output |
| `packets_discarded` | Packets excluded by the sampling limit |
| ~~`truncated`~~ | ~~Whether the flow exceeded the sampling limit~~(if packets_discarded>0, truncated=true) |
| `corrupted/malformed` | Packets that could not be processed |

## 11. Implementation Milestones

### Milestone 1 — Project foundation — COMPLETE
- Initialize the Go module and repository.
- Create CLI configuration and package skeleton.
- Finalize flow direction, fallback handling, and output-format requirements.

**Deliverable:** a buildable command-line application and architecture document.

### Milestone 2 — Capture input/output — COMPLETE (supported metadata scope)
- Read classic PCAP files incrementally.
- Write retained records to a valid capture file.
- Add standard-input support.
- Add PCAPNG reading/writing and verify interface and timestamp handling.
- Reject PCAPNG-to-PCAP downgrade; classic PCAP-to-PCAPNG conversion is supported.

**Deliverable:** a tool that can read and rewrite supported captures before sampling.

### Milestone 3 — Packet decoding and flow keys — IMPLEMENTED
- Implement Ethernet and VLAN handling.
- Implement IPv4/IPv6 and TCP/UDP flow keys.
- Add other IP protocols and non-IP Ethernet classification.
- Define fragmentation, extension-header, truncation, and malformed-packet behavior.

**Deliverable:** unit tests showing that packets map to the expected flow keys.

### Milestone 4 — Sampling engine — IMPLEMENTED
- Track packet counts by flow.
- Retain the first configured number of packets per flow.
- Keep per-flow packet order and independent budgets.

**Deliverable:** sampled captures with correct retained packet counts.

### Milestone 5 — CSV reporting — IMPLEMENTED
- Record observed, retained, and discarded counts.
- Write one report row per flow.
- Check that the report matches the input and sampled output.

**Deliverable:** a consistent, auditable CSV report.

### Milestone 6 — Validation and performance — IN PROGRESS
- Test byte order, PCAPNG interfaces, link types, bidirectional traffic, fragments, malformed packets, and large captures.
- Open sampled output in Wireshark.
- Measure packets per second, input throughput, peak memory, and output size.

Implemented validation includes PCAP byte-order/timestamp cases, mixed-link and multi-section PCAPNG with repeated interface IDs, interface timestamp-offset round-trip, stdin PCAPNG input, IPv6 hop-by-hop UDP, IPv4/IPv6 non-initial fragments, malformed lengths, unsupported link types, format downgrade rejection, CSV count reconciliation, and reproducible microbenchmarks. Wireshark/tshark review, uncommon interface options, and larger cross-platform captures remain.

**Deliverable:** automated tests and documented benchmark results.

### Milestone 7 — Documentation and release — IN PROGRESS
- Document installation, flags, supported formats, flow policy, limitations, and detector extension points.
- Review dependency licenses.
- Add reproducible build and test instructions.
- Add CI for declared operating systems and tag-triggered release artifacts with checksums and license notices.

Implemented: installation/build/test docs, a `--version` flag, Makefile quality targets, CI and release workflows, and a dependency-license inventory. Remaining: observe hosted CI across the declared matrix, verify downloaded release artifacts on each OS family, and publish the first reviewed tag.

**Deliverable:** a review-ready command-line application.

## 12. Testing and Acceptance Criteria

The project is ready for review when:

- Supported PCAP and PCAPNG inputs are processed correctly.
- Sampled output opens in Wireshark.
- File input and standard input work as documented.
- Every recognized flow retains no more than the configured packet limit.
- Every recognized flow with at least one packet retains at least one packet when the limit is positive.
- TCP and UDP flows are distinguished by addresses, ports, IP version, and protocol.
- Other IP traffic is keyed by addresses and protocol identifier.
- Non-IP Ethernet traffic is classified using MAC addresses and EtherType.
- The CSV counts agree with the processing results.
- Unsupported and malformed packets follow a documented, tested policy.
- Large captures are processed incrementally without loading the entire capture into memory.
- PCAPNG interface and timestamp behavior is tested, including multiple interfaces where supported.
- The project builds and tests on its declared target operating systems.
- Dependency licenses are compatible with the project's license.

Set performance targets with project stakeholders and support them with reproducible measurements rather than unverified throughput claims.

## 13. Design Decisions to Confirm

Before finalizing the flow table and output pipeline, confirm:

1. **Flow direction:** should TCP/UDP be bidirectional, or should each direction count as a separate flow? - **EACH DIRECTION COUNTS AS A SEPARATEFLOW**
2. **Unclassifiable packets:** should malformed, fragmented, or unsupported packets be dropped, preserved in a separate fallback category, or handled by a dedicated policy? - **WHEN HANDLING UNCLASSIFIABLE PACKETS, TRY CONVERTING TO LOWER LEVEL IF POSSIBLE. IF NOT POSSIBLE, DROP IT**
3. **Output format:** classic PCAP may be converted to PCAPNG; PCAPNG-to-PCAP downgrade is rejected because information may be lost.
4. **Metadata preservation:** packet bytes, timestamps, link types, and interface fields exposed by `pcapgo` are retained. The writer emits nanosecond timestamp resolution; section metadata, statistics, and options not exposed by `pcapgo` are not guaranteed to round-trip.
5. **Limit semantics:** is the limit always 10, or should users be able to configure it? The recommended design makes it configurable with a default of 10. - **CONFIGURABLE**

These decisions affect correctness and interoperability more than the choice of individual Go packages.

## 14. References

- Go language and toolchain: https://go.dev/
- GoPacket package documentation: https://pkg.go.dev/github.com/google/gopacket
- `pcapgo` documentation: https://pkg.go.dev/github.com/google/gopacket/pcapgo
- Go `encoding/csv`: https://pkg.go.dev/encoding/csv
- Go testing package: https://pkg.go.dev/testing
- IANA IP protocol numbers: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml
- RFC 8200 — IPv6 specification: https://www.rfc-editor.org/rfc/rfc8200
- RFC 9293 — TCP specification: https://www.rfc-editor.org/rfc/rfc9293
- PCAPNG format overview: https://pcapng.com/

## Final Recommendation

Build the sampler as a sequential, streaming Go command-line application with clear boundaries between capture I/O, decoding, flow detection, sampling, and reporting. Start with classic PCAP and IPv4/IPv6 TCP/UDP flows, validate the sampling and CSV behavior, and then extend protocol coverage and PCAPNG metadata handling through focused tests.
