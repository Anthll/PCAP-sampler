# Architecture

PCAP Sampler is a sequential command-line tool. Packets are processed one record at a time so large captures do not need to be loaded entirely into memory.

## Modules

| Package | Role |
|---|---|
| `cmd/pcap-sampler` | Process entry: parse flags, run the sampler, exit with status |
| `internal/cli` | Flags, defaults, and validation |
| `internal/capture` | Incremental PCAP/PCAPNG readers (file or stdin) and PCAP/PCAPNG writers. |
| `internal/decode` | Safe header decoding (Ethernet, VLAN, IP, TCP, UDP) |
| `internal/flow` | Flow keys, detector interface, registry, per-flow counters |
| `internal/sampler` | Per-flow retention limit and processing loop |
| `internal/report` | Incremental CSV report |

Packages under `internal/` are not a public library API.

## Pipeline

```text
CLI -> Capture reader -> Packet decoder -> Flow detector registry
       -> Flow state / sampling -> Capture writer
                                 -> CSV reporter
```

For each packet the processing loop is:

1. Read one capture record and keep its metadata.
2. Decode headers using the record's link type.
3. Ask the detector registry for a directional flow key.
4. If no key is produced, try a lower-layer classification; drop the packet if it remains unclassifiable.
5. Update per-flow observed / retained / discarded counts.
6. If the flow is still under the configured limit, write the packet immediately and update its in-memory CSV row; atomically refresh the report every 256 input packets and on completion or handled interruption.

## Interrupt-safe output

The sampled capture is flushed after each processing step. Flow counters are updated in memory and the CSV is atomically refreshed every 256 input packets and at completion/interruption, avoiding a full CSV rewrite for every packet.

The CLI defaults to PCAPNG output. Explicit PCAP output is supported for classic-PCAP inputs only; PCAPNG-to-PCAP downgrade is rejected. PCAPNG interfaces are mapped as encountered and the exposed interface fields and timestamp offsets are retained. Output resolution is nanoseconds; section-level metadata and other source-specific options not exposed by `pcapgo` are not guaranteed to round-trip.

Concurrency is out of scope until profiling shows a need and a design that keeps per-flow packet order.
