package report

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"
)

func TestCSVWriterRefreshesFlowAndGlobalCounters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "flows.csv")
	w, err := NewWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteFlow([]string{"flow-a", "tcp", "192.0.2.1", "1", "192.0.2.2", "2", "TCP", "3", "2", "1", "true", "0"}); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteSummary(3, 2, 1, 0); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(file).ReadAll()
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want header + flow + summary", len(rows))
	}
	if rows[0][9] != "packets_discarded" || rows[0][10] != "truncated" || rows[0][11] != "corrupted_malformed" {
		t.Fatalf("unexpected CSV schema: %v", rows[0])
	}
	if rows[2][7] != "3" || rows[2][8] != "2" || rows[2][9] != "1" || rows[2][11] != "0" {
		t.Fatalf("unexpected summary row: %v", rows[2])
	}
}
