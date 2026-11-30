package tests

import (
	"bytes"
	"encoding/csv"
	"io"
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

func TestPCAPNGInputSamplingAndReport(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	input := filepath.Join(dir, "input.pcapng")
	output := filepath.Join(dir, "output.pcapng")
	report := filepath.Join(dir, "flows.csv")

	file, err := os.Create(input)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := pcapgo.NewNgWriter(file, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	for i := byte(0); i < 3; i++ {
		if err := writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(int64(i+1), 0), CaptureLength: 15, Length: 15}, ethernetFrame(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	bin := filepath.Join(dir, "pcap-sampler")
	build := exec.Command("go", "build", "-o", bin, "./cmd/pcap-sampler")
	build.Dir = root
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	cmd := exec.Command(bin, "--input", input, "--output", output, "--report", report, "--limit", "1")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run: %v\n%s", err, output)
	}

	outFile, err := os.Open(output)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := pcapgo.NewNgReader(outFile, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for {
		data, ci, err := reader.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if count == 0 {
			if !bytes.Equal(data, ethernetFrame(0)) {
				t.Fatalf("sampler did not retain the first packet: %x", data)
			}
			if ci.Timestamp.Unix() != 1 {
				t.Fatalf("retained timestamp = %v, want unix second 1", ci.Timestamp)
			}
		}
		count++
	}
	outFile.Close()
	if count != 1 {
		t.Fatalf("retained packets = %d, want 1", count)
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
	var flowRow []string
	for _, row := range rows[1:] {
		if row[1] == "ethernet" {
			flowRow = row
			break
		}
	}
	if len(flowRow) == 0 || flowRow[7] != "3" || flowRow[8] != "1" || flowRow[9] != "2" {
		t.Fatalf("unexpected flow counts: %v", flowRow)
	}
	var summary []string
	for _, row := range rows[1:] {
		if row[0] == "__summary__" {
			summary = row
			break
		}
	}
	if len(summary) == 0 || summary[7] != "3" || summary[8] != "1" || summary[9] != "2" {
		t.Fatalf("unexpected summary counts: %v", summary)
	}

	stdinOutput := filepath.Join(dir, "stdin-output.pcapng")
	stdinReport := filepath.Join(dir, "stdin-flows.csv")
	stdinCmd := exec.Command(bin, "--input", "-", "--output", stdinOutput, "--report", stdinReport, "--limit", "1")
	stdinFile, err := os.Open(input)
	if err != nil {
		t.Fatal(err)
	}
	stdinCmd.Stdin = stdinFile
	if output, err := stdinCmd.CombinedOutput(); err != nil {
		stdinFile.Close()
		t.Fatalf("stdin run: %v\n%s", err, output)
	}
	if err := stdinFile.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stdinOutput); err != nil {
		t.Fatalf("stdin output missing: %v", err)
	}
	downgradeOutput := filepath.Join(dir, "downgrade.pcap")
	downgradeCmd := exec.Command(bin, "--input", input, "--output", downgradeOutput, "--report", filepath.Join(dir, "downgrade.csv"), "--output-format", "pcap")
	if output, err := downgradeCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected PCAPNG-to-PCAP conversion to fail, output: %s", output)
	}
	if _, err := os.Stat(downgradeOutput); !os.IsNotExist(err) {
		t.Fatalf("unsupported downgrade created output file (stat err: %v)", err)
	}
}
