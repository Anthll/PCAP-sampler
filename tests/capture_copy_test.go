package tests

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/gopacket/pcapgo"
)

const (
	snapLen          = 65535
	linkTypeEthernet = 1
)

type fixturePacket struct {
	sec  uint32
	data []byte
}

var fixture = []fixturePacket{
	{sec: 1, data: []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x88, 0xb5, 1, 2}},
	{sec: 2, data: []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x88, 0xb5, 3, 4, 5}},
}

var binPath string

func TestMain(m *testing.M) {
	os.Exit(runMain(m))
}

func runMain(m *testing.M) int {
	root, err := filepath.Abs("..")
	if err != nil {
		fmt.Fprintln(os.Stderr, "abs:", err)
		return 1
	}
	dir, err := os.MkdirTemp("", "pcap-sampler-test-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, "mkdtemp:", err)
		return 1
	}
	defer os.RemoveAll(dir)

	binPath = filepath.Join(dir, "pcap-sampler")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	build := exec.Command("go", "build", "-o", binPath, "./cmd/pcap-sampler")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build failed: %v\n%s\n", err, out)
		return 1
	}
	return m.Run()
}

func writeClassicPCAP(t *testing.T, path string) {
	t.Helper()
	order := binary.LittleEndian

	var buf bytes.Buffer
	hdr := make([]byte, 24)
	order.PutUint32(hdr[0:4], 0xa1b2c3d4)
	order.PutUint16(hdr[4:6], 2)
	order.PutUint16(hdr[6:8], 4)
	order.PutUint32(hdr[16:20], snapLen)
	order.PutUint32(hdr[20:24], linkTypeEthernet)
	buf.Write(hdr)

	for _, p := range fixture {
		rec := make([]byte, 16)
		order.PutUint32(rec[0:4], p.sec)
		order.PutUint32(rec[8:12], uint32(len(p.data)))
		order.PutUint32(rec[12:16], uint32(len(p.data)))
		buf.Write(rec)
		buf.Write(p.data)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runTool(args ...string) ([]byte, error) {
	return exec.Command(binPath, args...).CombinedOutput()
}

func mustRunTool(t *testing.T, args ...string) []byte {
	t.Helper()
	out, err := runTool(args...)
	if err != nil {
		t.Fatalf("pcap-sampler %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

type ngCapture struct {
	snapLen    uint32
	linkType   int
	interfaces int
	packets    []fixturePacket
	capLens    []int
	origLens   []int
}

func readPCAPNG(t *testing.T, path string) ngCapture {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	r, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatalf("%s is not valid PCAPNG: %v", filepath.Base(path), err)
	}

	var c ngCapture
	for {
		data, ci, err := r.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("reading packet %d: %v", len(c.packets), err)
		}
		c.packets = append(c.packets, fixturePacket{sec: uint32(ci.Timestamp.Unix()), data: data})
		c.capLens = append(c.capLens, ci.CaptureLength)
		c.origLens = append(c.origLens, ci.Length)
	}

	c.interfaces = r.NInterfaces()
	if c.interfaces < 1 {
		t.Fatal("PCAPNG has no interface description block")
	}
	iface, err := r.Interface(0)
	if err != nil {
		t.Fatal(err)
	}
	c.snapLen = iface.SnapLength
	c.linkType = int(iface.LinkType)
	return c
}

func assertFixturePackets(t *testing.T, got ngCapture) {
	t.Helper()
	if len(got.packets) != len(fixture) {
		t.Fatalf("packet count = %d, want %d", len(got.packets), len(fixture))
	}
	for i, want := range fixture {
		g := got.packets[i]
		if !bytes.Equal(g.data, want.data) {
			t.Errorf("packet %d payload = % x, want % x", i, g.data, want.data)
		}
		if g.sec != want.sec {
			t.Errorf("packet %d timestamp = %ds, want %ds", i, g.sec, want.sec)
		}
		if got.capLens[i] != len(want.data) || got.origLens[i] != len(want.data) {
			t.Errorf("packet %d caplen/origlen = %d/%d, want %d/%d",
				i, got.capLens[i], got.origLens[i], len(want.data), len(want.data))
		}
	}
}

func TestVersion(t *testing.T) {
	t.Parallel()
	out := mustRunTool(t, "--version")
	if !strings.HasPrefix(string(out), "pcap-sampler ") {
		t.Fatalf("version output = %q, want prefix %q", out, "pcap-sampler ")
	}
}

func TestCopyClassicPCAPIsByteIdentical(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	in := filepath.Join(dir, "in.pcap")
	out := filepath.Join(dir, "out.pcap")
	writeClassicPCAP(t, in)

	mustRunTool(t, "--input", in, "--output", out,
		"--report", filepath.Join(dir, "report.csv"), "--output-format", "pcap")

	inBytes, err := os.ReadFile(in)
	if err != nil {
		t.Fatal(err)
	}
	outBytes, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(inBytes, outBytes) {
		t.Fatalf("output differs from input (sizes: in=%d out=%d)", len(inBytes), len(outBytes))
	}
}

func TestConvertClassicPCAPToPCAPNG(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		args func(out string) []string
	}{
		{"explicit format flag", func(out string) []string { return []string{"--output-format", "pcapng"} }},
		{"default format", func(out string) []string { return nil }},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			in := filepath.Join(dir, "in.pcap")
			out := filepath.Join(dir, "converted.pcapng")
			writeClassicPCAP(t, in)

			args := []string{"--input", in, "--output", out, "--report", filepath.Join(dir, "report.csv")}
			args = append(args, tc.args(out)...)
			mustRunTool(t, args...)

			got := readPCAPNG(t, out)
			if got.snapLen != snapLen {
				t.Errorf("snaplen = %d, want %d", got.snapLen, snapLen)
			}
			if got.linkType != linkTypeEthernet {
				t.Errorf("linktype = %d, want %d (Ethernet)", got.linkType, linkTypeEthernet)
			}
			if got.interfaces != 1 {
				t.Errorf("interface count = %d, want 1", got.interfaces)
			}
			assertFixturePackets(t, got)
		})
	}
}

func TestMissingInputFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	out := filepath.Join(dir, "out.pcap")

	output, err := runTool("--input", filepath.Join(dir, "does-not-exist.pcap"),
		"--output", out, "--report", filepath.Join(dir, "report.csv"))
	if err == nil {
		t.Fatalf("expected non-zero exit for missing input, got success\n%s", output)
	}
	if _, statErr := os.Stat(out); statErr == nil {
		t.Error("output file should not be created when input is missing")
	}
}

func TestGarbageInputFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	in := filepath.Join(dir, "garbage.pcap")
	if err := os.WriteFile(in, []byte("this is not a capture file at all"), 0o644); err != nil {
		t.Fatal(err)
	}

	output, err := runTool("--input", in, "--output", filepath.Join(dir, "out.pcapng"),
		"--report", filepath.Join(dir, "report.csv"))
	if err == nil {
		t.Fatalf("expected non-zero exit for invalid input, got success\n%s", output)
	}
}
