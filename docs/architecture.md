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
6. If the flow is still under the configured limit, write the packet immediately and refresh the CSV row.

## Interrupt-safe output

The sampled capture and CSV report are written as processing happens, not only at end of file. If the process is interrupted, already retained packets and already recorded flows remain on disk.

The CLI defaults to PCAPNG output and supports explicit PCAP output for compatibility. PCAPNG interfaces are mapped as they are encountered; source-specific options not exposed by `pcapgo` are not guaranteed to round-trip.

Concurrency is out of scope until profiling shows a need and a design that keeps per-flow packet order.
