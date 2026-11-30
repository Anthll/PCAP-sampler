package capture

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func encodeFileHeader(order binary.ByteOrder, nano bool, linkType, snaplen uint32) []byte {
	magic := uint32(pcapMagicMicroseconds)
	if nano {
		magic = pcapMagicNanoseconds
	}
	buf := make([]byte, 24)
	order.PutUint32(buf[0:4], magic)
	order.PutUint16(buf[4:6], 2)
	order.PutUint16(buf[6:8], 4)
	order.PutUint32(buf[16:20], snaplen)
	order.PutUint32(buf[20:24], linkType)
	return buf
}

func encodePacket(order binary.ByteOrder, ts time.Time, nano bool, orig uint32, payload []byte) []byte {
	var frac uint32
	if nano {
		frac = uint32(ts.Nanosecond())
	} else {
		frac = uint32(ts.Nanosecond() / int(time.Microsecond))
	}
	buf := make([]byte, 16+len(payload))
	order.PutUint32(buf[0:4], uint32(ts.Unix()))
	order.PutUint32(buf[4:8], frac)
	order.PutUint32(buf[8:12], uint32(len(payload)))
	order.PutUint32(buf[12:16], orig)
	copy(buf[16:], payload)
	return buf
}

func TestRoundTripLittleEndian(t *testing.T) {
	ts := time.Unix(1_700_000_000, 123_456_000).UTC()
	payload := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02}
	raw := append(encodeFileHeader(binary.LittleEndian, false, 1, 65535),
		encodePacket(binary.LittleEndian, ts, false, 100, payload)...)

	in, err := NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	rec, err := in.Next()
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if rec.LinkType != 1 || rec.OriginalLength != 100 || !bytes.Equal(rec.Data, payload) {
		t.Fatalf("record mismatch: %+v data=%x", rec, rec.Data)
	}
	if rec.Timestamp != ts {
		t.Fatalf("timestamp = %v, want %v", rec.Timestamp, ts)
	}
	if _, err := in.Next(); err != io.EOF {
		t.Fatalf("second Next: %v, want EOF", err)
	}

	var out bytes.Buffer
	w, err := NewWriter(&out, in.Header())
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if err := w.Write(rec); err != nil {
		t.Fatalf("Write: %v", err)
	}

	in2, err := NewReader(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatalf("re-read: %v", err)
	}
	rec2, err := in2.Next()
	if err != nil {
		t.Fatalf("re-read Next: %v", err)
	}
	if !bytes.Equal(rec2.Data, payload) || rec2.Timestamp != ts || rec2.OriginalLength != 100 {
		t.Fatalf("round-trip mismatch: %+v", rec2)
	}
}

func TestBigEndianAndNanosecond(t *testing.T) {
	ts := time.Unix(50, 999_000_001).UTC()
	payload := []byte("pcap")
	raw := append(encodeFileHeader(binary.BigEndian, true, 1, 128),
		encodePacket(binary.BigEndian, ts, true, 4, payload)...)

	in, err := NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	if !in.Header().Nanosecond {
		t.Fatal("expected nanosecond timestamp resolution")
	}
	rec, err := in.Next()
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if rec.Timestamp != ts {
		t.Fatalf("timestamp = %v, want %v", rec.Timestamp, ts)
	}
}

func TestRejectInvalidPCAPRecordLengths(t *testing.T) {
	cases := []struct {
		name string
		snap uint32
		orig uint32
	}{
		{name: "captured exceeds snaplen", snap: 2, orig: 4},
		{name: "original smaller than captured", snap: 64, orig: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := append(encodeFileHeader(binary.LittleEndian, false, 1, tc.snap), encodePacket(binary.LittleEndian, time.Unix(1, 0), false, tc.orig, []byte{1, 2, 3, 4})...)
			r, err := NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.Next(); !errors.Is(err, ErrInvalidRecord) {
				t.Fatalf("Next error = %v, want invalid record", err)
			}
		})
	}
}

func TestCopyMultiplePackets(t *testing.T) {
	order := binary.LittleEndian
	p1 := encodePacket(order, time.Unix(1, 0).UTC(), false, 2, []byte{1, 2})
	p2 := encodePacket(order, time.Unix(2, 0).UTC(), false, 3, []byte{3, 4, 5})
	raw := append(encodeFileHeader(order, false, 1, 65535), p1...)
	raw = append(raw, p2...)

	src, err := NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	var buf bytes.Buffer
	dst, err := NewWriter(&buf, src.Header())
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	n, err := Copy(dst, src)
	if err != nil {
		t.Fatalf("Copy: %v", err)
	}
	if n != 2 {
		t.Fatalf("copied %d, want 2", n)
	}
}

func TestOpenReaderStdinPathUsesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.pcap")
	raw := append(encodeFileHeader(binary.LittleEndian, false, 1, 64),
		encodePacket(binary.LittleEndian, time.Unix(10, 0).UTC(), false, 1, []byte{0xab})...)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	r, err := OpenReader(path)
	if err != nil {
		t.Fatalf("OpenReader: %v", err)
	}
	defer r.Close()
	rec, err := r.Next()
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if rec.Data[0] != 0xab {
		t.Fatalf("payload = %x", rec.Data)
	}

	outPath := filepath.Join(dir, "out.pcap")
	w, err := OpenWriter(outPath, r.Header())
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	if err := w.Write(rec); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Fatal(err)
	}
}

func TestDetectFormat(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "a.pcap")
	raw := encodeFileHeader(binary.LittleEndian, false, 1, 64)
	if err := os.WriteFile(pcapPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := DetectFormat(pcapPath)
	if err != nil || got != FormatPCAP {
		t.Fatalf("DetectFormat pcap: got %s err=%v", got, err)
	}

	ngPath := filepath.Join(dir, "a.pcapng")
	if err := os.WriteFile(ngPath, []byte{0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0}, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = DetectFormat(ngPath)
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("pcapng err = %v, want ErrUnsupported", err)
	}
}

func TestRejectsPCAPNGAndTruncation(t *testing.T) {
	_, err := NewReader(bytes.NewReader([]byte{0x0a, 0x0d, 0x0d, 0x0a}))
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("pcapng: %v", err)
	}

	_, err = NewReader(bytes.NewReader([]byte{0xd4, 0xc3, 0xb2}))
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("short magic: %v", err)
	}

	hdr := encodeFileHeader(binary.LittleEndian, false, 1, 64)
	pkt := encodePacket(binary.LittleEndian, time.Unix(1, 0).UTC(), false, 4, []byte{1, 2, 3, 4})
	r, err := NewReader(bytes.NewReader(append(hdr, pkt[:10]...)))
	if err != nil {
		t.Fatalf("header ok: %v", err)
	}
	_, err = r.Next()
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("truncated packet: %v", err)
	}
}

func TestStdinReaderAutoDetectsPCAPNG(t *testing.T) {
	var raw bytes.Buffer
	writer, err := pcapgo.NewNgWriter(&raw, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	packet := []byte{0, 1, 2, 3}
	if err := writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100, 123_000_000), CaptureLength: len(packet), Length: len(packet)}, packet); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}

	r, err := openReader("-", bytes.NewReader(raw.Bytes()))
	if err != nil {
		t.Fatalf("open stdin: %v", err)
	}
	if r.Header().Format != FormatPCAPNG {
		t.Fatalf("format = %v, want PCAPNG", r.Header().Format)
	}
	rec, err := r.Next()
	if err != nil {
		t.Fatal(err)
	}
	if rec.LinkType != uint32(layers.LinkTypeEthernet) || rec.Timestamp.Unix() != 100 || rec.Timestamp.Nanosecond() != 123_000_000 {
		t.Fatalf("stdin record metadata not retained: %+v", rec)
	}
}

func TestPCAPNGMultipleInterfacesPreserveExposedMetadata(t *testing.T) {
	var input bytes.Buffer
	writer, err := pcapgo.NewNgWriterInterface(&input, pcapgo.NgInterface{
		Name: "eth0", Comment: "uplink", Description: "primary", Filter: "tcp", OS: "test-os",
		LinkType: layers.LinkTypeEthernet, SnapLength: 65535, TimestampOffset: 3,
	}, pcapgo.DefaultNgWriterOptions)
	if err != nil {
		t.Fatal(err)
	}
	rawInterface, err := writer.AddInterface(pcapgo.NgInterface{Name: "raw0", LinkType: layers.LinkTypeRaw, SnapLength: 4096})
	if err != nil {
		t.Fatal(err)
	}
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(10, 987_654_321), CaptureLength: 4, Length: 7}
	if err := writer.WritePacket(ci, []byte{1, 2, 3, 4}); err != nil {
		t.Fatal(err)
	}
	ci.InterfaceIndex = rawInterface
	if err := writer.WritePacket(ci, []byte{5, 6, 7, 8}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}

	r, err := NewAutoReader(bytes.NewReader(input.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	first, err := r.Next()
	if err != nil {
		t.Fatal(err)
	}
	second, err := r.Next()
	if err != nil {
		t.Fatal(err)
	}
	if first.Interface.Name != "eth0" || first.Interface.Comment != "uplink" || first.Interface.Filter != "tcp" || first.Interface.TimestampOffset != 3 {
		t.Fatalf("first interface metadata lost: %+v", first.Interface)
	}
	if second.LinkType != uint32(layers.LinkTypeRaw) || second.Interface.Name != "raw0" || second.InterfaceID != 1 {
		t.Fatalf("second interface metadata lost: %+v", second)
	}

	var output bytes.Buffer
	out, err := NewWriterFormat(&output, Header{Format: FormatPCAPNG, Network: uint32(layers.LinkTypeEthernet)}, FormatPCAPNG)
	if err != nil {
		t.Fatal(err)
	}
	if err := out.Write(first); err != nil {
		t.Fatal(err)
	}
	if err := out.Write(second); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	check, err := NewAutoReader(bytes.NewReader(output.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	for i, wantName := range []string{"eth0", "raw0"} {
		rec, err := check.Next()
		if err != nil {
			t.Fatal(err)
		}
		if rec.Interface.Name != wantName {
			t.Fatalf("output interface %d name = %q, want %q", i, rec.Interface.Name, wantName)
		}
		if i == 0 && !rec.Timestamp.Equal(first.Timestamp) {
			t.Fatalf("timestamp after interface offset round-trip = %v, want %v", rec.Timestamp, first.Timestamp)
		}
	}
}

func TestPCAPOutputRejectsMismatchedLinkType(t *testing.T) {
	var output bytes.Buffer
	w, err := NewWriter(&output, DefaultHeader(uint32(layers.LinkTypeEthernet)))
	if err != nil {
		t.Fatal(err)
	}
	err = w.Write(&Record{LinkType: uint32(layers.LinkTypeRaw), CapturedLength: 1, OriginalLength: 1, Data: []byte{1}})
	if !errors.Is(err, ErrLinkTypeMismatch) {
		t.Fatalf("write error = %v, want link-type mismatch", err)
	}
}

func TestEmptyPCAPNGOutputIsValid(t *testing.T) {
	var output bytes.Buffer
	w, err := NewWriterFormat(&output, Header{Network: uint32(layers.LinkTypeEthernet)}, FormatPCAPNG)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := pcapgo.NewNgReader(bytes.NewReader(output.Bytes()), pcapgo.DefaultNgReaderOptions); err != nil {
		t.Fatalf("empty output is not valid PCAPNG: %v", err)
	}
}

func TestPCAPNGMultipleSectionsKeepRepeatedInterfaceIDsDistinct(t *testing.T) {
	makeSection := func(name string, timestamp int64, packet []byte) []byte {
		t.Helper()
		var section bytes.Buffer
		writer, err := pcapgo.NewNgWriterInterface(&section, pcapgo.NgInterface{
			Name: name, LinkType: layers.LinkTypeEthernet, SnapLength: 128,
		}, pcapgo.DefaultNgWriterOptions)
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(timestamp, 0), CaptureLength: len(packet), Length: len(packet)}, packet); err != nil {
			t.Fatal(err)
		}
		if err := writer.Flush(); err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), section.Bytes()...)
	}
	packetA := []byte{0, 1, 2, 3}
	packetB := []byte{4, 5, 6, 7}
	inputBytes := append(makeSection("section-zero", 10, packetA), makeSection("section-one", 20, packetB)...)
	input, err := NewAutoReader(bytes.NewReader(inputBytes))
	if err != nil {
		t.Fatal(err)
	}
	first, err := input.Next()
	if err != nil {
		t.Fatal(err)
	}
	second, err := input.Next()
	if err != nil {
		t.Fatal(err)
	}
	if first.SectionID != 0 || second.SectionID != 1 || first.InterfaceID != 0 || second.InterfaceID != 0 {
		t.Fatalf("section/interface IDs = (%d,%d), (%d,%d); want (0,0), (1,0)", first.SectionID, first.InterfaceID, second.SectionID, second.InterfaceID)
	}

	var outputBytes bytes.Buffer
	output, err := NewWriterFormat(&outputBytes, input.Header(), FormatPCAPNG)
	if err != nil {
		t.Fatal(err)
	}
	if err := output.Write(first); err != nil {
		t.Fatal(err)
	}
	if err := output.Write(second); err != nil {
		t.Fatal(err)
	}
	if err := output.Close(); err != nil {
		t.Fatal(err)
	}

	outputReader, err := NewAutoReader(bytes.NewReader(outputBytes.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct {
		name string
		data []byte
	}{{"section-zero", packetA}, {"section-one", packetB}} {
		record, err := outputReader.Next()
		if err != nil {
			t.Fatal(err)
		}
		if record.Interface.Name != want.name || !bytes.Equal(record.Data, want.data) {
			t.Fatalf("output record %d = interface %q data %v, want %q data %v", i, record.Interface.Name, record.Data, want.name, want.data)
		}
	}
}
