package report

import "errors"

var ErrNotImplemented = errors.New("report: not implemented")

// CSVColumns is the planned report header.
var CSVColumns = []string{
	"flow_id",
	"flow_type",
	"src_addr",
	"src_port",
	"dst_addr",
	"dst_port",
	"protocol",
	"packets_seen",
	"packets_saved",
	"packets_discarded",
	"corrupted_malformed",
}

// Writer writes flow statistics incrementally as CSV.
type Writer struct {
	path string
}

// NewWriter opens a CSV report destination. Phase 1 is a stub.
func NewWriter(path string) (*Writer, error) {
	if path == "" {
		return nil, errors.New("report: empty path")
	}
	return nil, ErrNotImplemented
}

// WriteFlow records or updates one flow row. Phase 1 is a stub.
func (w *Writer) WriteFlow(_ []string) error {
	return ErrNotImplemented
}

// Close flushes the report. Phase 1 is a stub.
func (w *Writer) Close() error {
	return ErrNotImplemented
}
