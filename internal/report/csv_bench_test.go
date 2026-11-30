package report

import (
	"fmt"
	"path/filepath"
	"testing"
)

func BenchmarkCSVRefresh100Flows(b *testing.B) {
	writer, err := NewWriter(filepath.Join(b.TempDir(), "flows.csv"))
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		id := fmt.Sprintf("flow-%03d", i)
		writer.rows[id] = []string{id, "tcp", "192.0.2.1", "1", "192.0.2.2", "2", "TCP", "1", "1", "0", "false", "0"}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := writer.Flush(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCSVUpdateOneOf100Flows(b *testing.B) {
	writer, err := NewWriter(filepath.Join(b.TempDir(), "flows.csv"))
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		id := fmt.Sprintf("flow-%03d", i)
		writer.rows[id] = []string{id, "tcp", "192.0.2.1", "1", "192.0.2.2", "2", "TCP", "1", "1", "0", "false", "0"}
	}
	row := []string{"flow-050", "tcp", "192.0.2.1", "1", "192.0.2.2", "2", "TCP", "2", "1", "1", "true", "0"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := writer.UpdateFlow(row); err != nil {
			b.Fatal(err)
		}
	}
}
