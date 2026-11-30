package report

import (
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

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
	"truncated",
	"corrupted_malformed",
}

// Writer writes flow statistics incrementally as CSV.
type Writer struct {
	path string
	rows map[string][]string
}

// NewWriter creates a report writer. The report is refreshed atomically after
// every update so an interrupted run leaves a usable snapshot.
func NewWriter(path string) (*Writer, error) {
	if path == "" {
		return nil, errors.New("report: empty path")
	}
	return &Writer{path: path, rows: make(map[string][]string)}, nil
}

// WriteFlow records or updates a row. The first column is the flow ID.
func (w *Writer) WriteFlow(row []string) error {
	if err := w.UpdateFlow(row); err != nil {
		return err
	}
	return w.Flush()
}

// UpdateFlow updates the in-memory snapshot without performing disk I/O.
// Call Flush periodically and at process termination.
func (w *Writer) UpdateFlow(row []string) error {
	if w == nil || len(row) == 0 {
		return errors.New("report: empty flow row")
	}
	w.rows[row[0]] = append([]string(nil), row...)
	return nil
}

// WriteSummary writes global counters as a reserved summary row.
func (w *Writer) WriteSummary(seen, saved, discarded, dropped uint64) error {
	row := []string{"__summary__", "summary", "", "", "", "", "", fmt.Sprint(seen), fmt.Sprint(saved), fmt.Sprint(discarded), "false", fmt.Sprint(dropped)}
	return w.WriteFlow(row)
}

func (w *Writer) Flush() error {
	if w == nil {
		return errors.New("report: nil writer")
	}
	dir := filepath.Dir(w.path)
	if dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".pcap-sampler-report-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	cw := csv.NewWriter(tmp)
	if err := cw.Write(CSVColumns); err != nil {
		tmp.Close()
		return err
	}
	ids := make([]string, 0, len(w.rows))
	for id := range w.rows {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if err := cw.Write(w.rows[id]); err != nil {
			tmp.Close()
			return err
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, w.path)
}

func (w *Writer) Close() error {
	return w.Flush()
}
