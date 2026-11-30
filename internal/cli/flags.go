package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const DefaultLimit = 10

var (
	ErrMissingInput  = errors.New("missing required flag: --input")
	ErrMissingOutput = errors.New("missing required flag: --output")
	ErrMissingReport = errors.New("missing required flag: --report")
	ErrInvalidLimit  = errors.New("--limit must be greater than 0")
	ErrInvalidFormat = errors.New("--output-format must be pcap or pcapng")
	ErrSamePath      = errors.New("--input and --output must not refer to the same file")
	ErrReportPath    = errors.New("--report must not refer to the input or output file")
)

// Config holds command-line options for pcap-sampler.
type Config struct {
	Input        string
	Output       string
	Report       string
	Limit        int
	OutputFormat string
	Version      bool
}

// Parse reads flags from args. When args is nil, os.Args[1:] is used.
func Parse(args []string, output io.Writer) (Config, error) {
	if output == nil {
		output = os.Stderr
	}
	if args == nil {
		args = os.Args[1:]
	}

	fs := flag.NewFlagSet("pcap-sampler", flag.ContinueOnError)
	fs.SetOutput(output)

	var cfg Config
	fs.StringVar(&cfg.Input, "input", "", "input capture path; use - for standard input")
	fs.StringVar(&cfg.Output, "output", "", "sampled capture output path")
	fs.StringVar(&cfg.Report, "report", "", "CSV report output path")
	fs.IntVar(&cfg.Limit, "limit", DefaultLimit, "maximum retained packets per flow")
	fs.StringVar(&cfg.OutputFormat, "output-format", "pcapng", "output capture format: pcapng or pcap")
	fs.BoolVar(&cfg.Version, "version", false, "print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(output, "Usage of pcap-sampler:\n")
		fmt.Fprintf(output, "  pcap-sampler --input capture.pcap --output sampled.pcapng --report flows.csv [--limit 10]\n\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	cfg.OutputFormat = strings.ToLower(strings.TrimSpace(cfg.OutputFormat))
	if cfg.Version {
		return cfg, nil
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks required fields and path constraints.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Input) == "" {
		return ErrMissingInput
	}
	if strings.TrimSpace(c.Output) == "" {
		return ErrMissingOutput
	}
	if strings.TrimSpace(c.Report) == "" {
		return ErrMissingReport
	}
	if c.Limit <= 0 {
		return ErrInvalidLimit
	}
	c.OutputFormat = strings.ToLower(strings.TrimSpace(c.OutputFormat))
	if c.OutputFormat != "pcap" && c.OutputFormat != "pcapng" {
		return ErrInvalidFormat
	}
	if sameFile(c.Input, c.Output) {
		return ErrSamePath
	}
	if sameFile(c.Input, c.Report) || sameFile(c.Output, c.Report) {
		return ErrReportPath
	}
	return nil
}

func sameFile(input, output string) bool {
	if input == "-" {
		return false
	}
	in, err1 := filepath.Abs(input)
	out, err2 := filepath.Abs(output)
	if err1 != nil || err2 != nil {
		return input == output
	}
	if in == out {
		return true
	}
	inputInfo, inputErr := os.Stat(in)
	outputInfo, outputErr := os.Stat(out)
	return inputErr == nil && outputErr == nil && os.SameFile(inputInfo, outputInfo)
}
