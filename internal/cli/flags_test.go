package cli

import (
	"bytes"
	"errors"
	"flag"
	"strings"
	"testing"
)

func TestParseValidFlags(t *testing.T) {
	cfg, err := Parse([]string{
		"--input", "in.pcap",
		"--output", "out.pcapng",
		"--report", "flows.csv",
		"--limit", "5",
	}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Input != "in.pcap" || cfg.Output != "out.pcapng" || cfg.Report != "flows.csv" || cfg.Limit != 5 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestParseNormalizesOutputFormat(t *testing.T) {
	cfg, err := Parse([]string{"--input", "in.pcap", "--output", "out.pcap", "--report", "flows.csv", "--output-format", " PCAP "}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OutputFormat != "pcap" {
		t.Fatalf("output format = %q, want normalized pcap", cfg.OutputFormat)
	}
}

func TestParseDefaultLimit(t *testing.T) {
	cfg, err := Parse([]string{
		"--input", "-",
		"--output", "out.pcapng",
		"--report", "flows.csv",
	}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Limit != DefaultLimit {
		t.Fatalf("limit = %d, want %d", cfg.Limit, DefaultLimit)
	}
}

func TestParseHelp(t *testing.T) {
	out := &bytes.Buffer{}
	_, err := Parse([]string{"-h"}, out)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("err = %v, want flag.ErrHelp", err)
	}
	if !strings.Contains(out.String(), "--input") {
		t.Fatalf("help output missing --input: %s", out.String())
	}
}

func TestParseVersionWithoutRequiredPaths(t *testing.T) {
	cfg, err := Parse([]string{"--version"}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("Parse --version: %v", err)
	}
	if !cfg.Version {
		t.Fatal("Version flag was not set")
	}
}

func TestParseValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want error
	}{
		{name: "missing input", args: []string{"--output", "o", "--report", "r"}, want: ErrMissingInput},
		{name: "missing output", args: []string{"--input", "i", "--report", "r"}, want: ErrMissingOutput},
		{name: "missing report", args: []string{"--input", "i", "--output", "o"}, want: ErrMissingReport},
		{name: "zero limit", args: []string{"--input", "i", "--output", "o", "--report", "r", "--limit", "0"}, want: ErrInvalidLimit},
		{name: "same path", args: []string{"--input", "same.pcap", "--output", "same.pcap", "--report", "r"}, want: ErrSamePath},
		{name: "report conflicts with output", args: []string{"--input", "i", "--output", "same", "--report", "same"}, want: ErrReportPath},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.args, &bytes.Buffer{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}
