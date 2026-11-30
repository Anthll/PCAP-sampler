package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime/debug"

	"github.com/Kopupugal/PCAP-sampler/internal/cli"
	"github.com/Kopupugal/PCAP-sampler/internal/sampler"
)

// Set at release build time with -ldflags '-X main.version=<version>'.
var version = "dev"

func buildVersion() string {
	if version != "dev" {
		return version
	}
	info, ok := debug.ReadBuildInfo()
	if ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version
}

func main() {
	cfg, err := cli.Parse(os.Args[1:], os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "pcap-sampler: %v\n", err)
		os.Exit(2)
	}
	if cfg.Version {
		fmt.Printf("pcap-sampler %s\n", buildVersion())
		return
	}

	if err := sampler.Run(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "pcap-sampler: %v\n", err)
		os.Exit(1)
	}
}
