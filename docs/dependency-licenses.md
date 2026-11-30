# Dependency license review

Reviewed for the runtime dependency graph of the CLI using `go list -deps` and the checked-in `go.mod` on 2026-11-28.

| Module | Version | Role | License |
|---|---|---|---|
| `github.com/Kopupugal/PCAP-sampler` | local | Application | MIT (`LICENSE`) |
| `github.com/google/gopacket` | `v1.1.19` | Packet decoding and PCAP/PCAPNG I/O | BSD 3-Clause (`LICENSE` in the module) |
| `golang.org/x/net` | `v0.0.0-20190620200207-3b0461eec859` | Transitive packet-capture support | BSD 3-Clause |
| `golang.org/x/sys` | `v0.0.0-20190412213103-97732733099d` | Transitive platform support | BSD 3-Clause |

The runtime third-party licenses are permissive and compatible with the project's MIT license. Binary release assets include `LICENSE` and `THIRD_PARTY_NOTICES.md`. The module graph can contain additional Go tooling/test modules that are not compiled into the CLI; re-run `go list -deps` and review any new runtime module before adding dependencies.

This is a manual inventory, not legal advice. Verify module license files again when upgrading dependencies or changing the build graph.
