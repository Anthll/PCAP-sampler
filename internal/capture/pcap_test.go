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
