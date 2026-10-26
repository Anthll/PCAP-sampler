package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/Anthll/PCAP-sampler/internal/cli"
	"github.com/Anthll/PCAP-sampler/internal/sampler"
)

func main() {
	cfg, err := cli.Parse(os.Args[1:], os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "pcap-sampler: %v\n", err)
		os.Exit(2)
	}

	if err := sampler.Run(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "pcap-sampler: %v\n", err)
		os.Exit(1)
	}
}
