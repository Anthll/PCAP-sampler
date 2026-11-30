# Build, test, and release

## Requirements

- Go 1.22 or later for source builds.
- `make` is optional; the same commands can be run directly with `go`.

## Reproducible local checks

From the repository root:

- `make check` verifies Go formatting, module checksums, vet, and tests.
- `make race` runs tests with Go's race detector (requires a supported C toolchain/platform).
- `make build VERSION=dev` builds `bin/pcap-sampler` with build paths removed and VCS stamping disabled.
- `bin/pcap-sampler --version` prints the embedded version.

Equivalent individual commands are documented in the README. Use the same Go toolchain version and source revision when comparing binaries; the Go compiler version is part of reproducible-build inputs.

## Install

Install the latest tagged/module version with:

`go install github.com/Kopupugal/PCAP-sampler/cmd/pcap-sampler@latest`

Or build the checked-out source with `make build`. The executable reads PCAP/PCAPNG files or stdin and writes PCAPNG by default. See the README for flags, policies, and format-preservation limitations.

## CI and release process

`.github/workflows/ci.yml` tests Go 1.22 and the current stable Go release on Linux, macOS, and Windows; it runs formatting checks, module verification, tests, vet, and build. A separate Linux job runs the race detector.

Pushing a version tag matching `v*` starts `.github/workflows/release.yml`. It creates stripped, trimpath binaries for Linux/macOS/Windows on amd64/arm64, includes the MIT and third-party notices, generates SHA-256 checksums, and creates a GitHub Release with generated notes. Release publication has not been run as part of this milestone. Before publishing, verify that the tag points to reviewed code and that the CI workflow passes.

## Release checklist

1. Run `make check`, `make race`, and the Milestone 6 representative-capture/Wireshark checks.
2. Review dependency licenses and the documented PCAPNG metadata limitations.
3. Update release notes and choose a semantic version tag.
4. Push the tag; confirm all release binaries/checksums are attached to the GitHub Release.
5. Download at least one artifact for each OS family, run `--version`, and test a small capture before announcing the release.
