package tests

import (
	"bytes"
	"encoding/csv"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func ethernetFrame(payload byte) []byte {
	return []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x88, 0xb5, payload}
}

func writeSamplePCAPNG(t *testing.T, path string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	writer, err := pcapgo.NewNgWriter(file, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	for i := byte(0); i < 3; i++ {
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(int64(i+1), 0), CaptureLength: 15, Length: 15}
		if err := writer.WritePacket(ci, ethernetFrame(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
}

func findRow(rows [][]string, col int, want string) []string {
	for _, row := range rows[1:] {
		if len(row) > col && row[col] == want {
			return row
		}
	}
	return nil
}

func hasCounts(row []string) bool {
	return len(row) > 9 && row[7] == "3" && row[8] == "1" && row[9] == "2"
}

func TestPCAPNGInputSamplingAndReport(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	input := filepath.Join(dir, "input.pcapng")
	output := filepath.Join(dir, "output.pcapng")
	report := filepath.Join(dir, "flows.csv")
	writeSamplePCAPNG(t, input)

	mustRunTool(t, "--input", input, "--output", output, "--report", report, "--limit", "1")

	got := readPCAPNG(t, output)
	if len(got.packets) != 1 {
		t.Fatalf("retained packets = %d, want 1", len(got.packets))
	}
	if !bytes.Equal(got.packets[0].data, ethernetFrame(0)) {
		t.Fatalf("sampler did not retain the first packet: %x", got.packets[0].data)
	}
	if got.packets[0].sec != 1 {
		t.Fatalf("retained timestamp = %ds, want 1", got.packets[0].sec)
	}

	contents, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(contents)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 3 {
		t.Fatalf("report rows = %d, want header, flow, and summary", len(rows))
	}
	if flow := findRow(rows, 1, "ethernet"); !hasCounts(flow) {
		t.Fatalf("unexpected flow counts: %v", flow)
	}
	if summary := findRow(rows, 0, "__summary__"); !hasCounts(summary) {
		t.Fatalf("unexpected summary counts: %v", summary)
	}
}

func TestPCAPNGInputFromStdin(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	input := filepath.Join(dir, "input.pcapng")
	output := filepath.Join(dir, "stdin-output.pcapng")
	writeSamplePCAPNG(t, input)

	stdin, err := os.Open(input)
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()

	cmd := exec.Command(binPath, "--input", "-", "--output", output,
		"--report", filepath.Join(dir, "stdin-flows.csv"), "--limit", "1")
	cmd.Stdin = stdin
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("stdin run: %v\n%s", err, out)
	}

	got := readPCAPNG(t, output)
	if len(got.packets) != 1 || !bytes.Equal(got.packets[0].data, ethernetFrame(0)) {
		t.Fatalf("stdin run retained %d packets, want 1 matching the first frame", len(got.packets))
	}
}

func TestPCAPNGToPCAPDowngradeFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	input := filepath.Join(dir, "input.pcapng")
	output := filepath.Join(dir, "downgrade.pcap")
	writeSamplePCAPNG(t, input)

	out, err := runTool("--input", input, "--output", output,
		"--report", filepath.Join(dir, "downgrade.csv"), "--output-format", "pcap")
	if err == nil {
		t.Fatalf("expected PCAPNG-to-PCAP conversion to fail, output: %s", out)
	}
	if _, statErr := os.Stat(output); !os.IsNotExist(statErr) {
		t.Fatalf("unsupported downgrade created output file (stat err: %v)", statErr)
	}
}
