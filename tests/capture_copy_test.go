package tests

import (
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/gopacket/pcapgo"
)

func writeClassicPCAP(path string) error {
	order := binary.LittleEndian
	buf := make([]byte, 0, 64)
	hdr := make([]byte, 24)
	order.PutUint32(hdr[0:4], 0xa1b2c3d4)
	order.PutUint16(hdr[4:6], 2)
	order.PutUint16(hdr[6:8], 4)
	order.PutUint32(hdr[16:20], 65535)
	order.PutUint32(hdr[20:24], 1)
	buf = append(buf, hdr...)

	pkt := func(sec uint32, payload []byte) []byte {
		p := make([]byte, 16+len(payload))
		order.PutUint32(p[0:4], sec)
		order.PutUint32(p[8:12], uint32(len(payload)))
		order.PutUint32(p[12:16], uint32(len(payload)))
		copy(p[16:], payload)
		return p
	}
	frame1 := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x88, 0xb5, 1, 2}
	frame2 := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x88, 0xb5, 3, 4, 5}
	buf = append(buf, pkt(1, frame1)...)
	buf = append(buf, pkt(2, frame2)...)
	return os.WriteFile(path, buf, 0o644)
}

func TestCLICopiesClassicPCAP(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "pcap-sampler")
	inPath := filepath.Join(dir, "in.pcap")
	outPath := filepath.Join(dir, "out.pcap")
	report := filepath.Join(dir, "unused.csv")

	if err := writeClassicPCAP(inPath); err != nil {
		t.Fatal(err)
	}

	build := exec.Command("go", "build", "-o", bin, "./cmd/pcap-sampler")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	versionCmd := exec.Command(bin, "--version")
	versionOutput, err := versionCmd.CombinedOutput()
	if err != nil || !strings.HasPrefix(string(versionOutput), "pcap-sampler ") {
		t.Fatalf("version command: err=%v output=%q", err, versionOutput)
	}

	cmd := exec.Command(bin, "--input", inPath, "--output", outPath, "--report", report, "--output-format", "pcap")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run: %v\n%s", err, out)
	}

	inBytes, err := os.ReadFile(inPath)
	if err != nil {
		t.Fatal(err)
	}
	outBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(outBytes) != len(inBytes) {
		t.Fatalf("output size %d, input size %d", len(outBytes), len(inBytes))
	}

	convertedPath := filepath.Join(dir, "converted.pcapng")
	convertedReport := filepath.Join(dir, "converted.csv")
	convert := exec.Command(bin, "--input", inPath, "--output", convertedPath, "--report", convertedReport)
	if output, err := convert.CombinedOutput(); err != nil {
		t.Fatalf("PCAP-to-PCAPNG conversion: %v\n%s", err, output)
	}
	convertedFile, err := os.Open(convertedPath)
	if err != nil {
		t.Fatal(err)
	}
	ngReader, err := pcapgo.NewNgReader(convertedFile, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		convertedFile.Close()
		t.Fatalf("converted output is not valid PCAPNG: %v", err)
	}
	convertedInterface, err := ngReader.Interface(0)
	if err != nil {
		convertedFile.Close()
		t.Fatal(err)
	}
	if convertedInterface.SnapLength != 65535 {
		convertedFile.Close()
		t.Fatalf("converted interface snaplen = %d, want source snaplen 65535", convertedInterface.SnapLength)
	}
	count := 0
	for {
		if _, _, err := ngReader.ReadPacketData(); err == io.EOF {
			break
		} else if err != nil {
			convertedFile.Close()
			t.Fatal(err)
		}
		count++
	}
	if err := convertedFile.Close(); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("converted packet count = %d, want 2", count)
	}
}
