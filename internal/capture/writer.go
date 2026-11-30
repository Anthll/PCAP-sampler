package capture

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Writer writes retained capture records as classic PCAP.
type Writer interface {
	Write(*Record) error
	Flush() error
	Close() error
}

type pcapWriter struct {
	w      io.Writer
	closer io.Closer
	hdr    Header
	order  binary.ByteOrder
}

// OpenWriter creates a classic PCAP file using hdr for the global header.
func OpenWriter(path string, hdr Header) (Writer, error) {
	return OpenWriterFormat(path, hdr, FormatPCAP)
}

// OpenWriterFormat creates a writer for the requested output format.
func OpenWriterFormat(path string, hdr Header, format Format) (Writer, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	w, err := NewWriterFormat(f, hdr, format)
	if err != nil {
		f.Close()
		return nil, err
	}
	switch v := w.(type) {
	case *pcapWriter:
		v.closer = f
	case *pcapngWriter:
		v.closer = f
	}
	return w, nil
}

// NewWriter writes a PCAP global header to w and returns a packet writer.
func NewWriter(w io.Writer, hdr Header) (Writer, error) {
	return NewWriterFormat(w, hdr, FormatPCAP)
}

// NewWriterFormat creates a writer without taking ownership of w.
func NewWriterFormat(w io.Writer, hdr Header, format Format) (Writer, error) {
	if format == FormatPCAPNG {
		return &pcapngWriter{raw: w, hdr: hdr, interfaces: make(map[interfaceKey]int)}, nil
	}
	if format != FormatPCAP {
		return nil, fmt.Errorf("%w: output %s", ErrUnsupported, format)
	}
	if hdr.ByteOrder == nil {
		hdr.ByteOrder = binary.LittleEndian
	}
	if hdr.VersionMajor == 0 {
		hdr.VersionMajor = 2
		hdr.VersionMinor = 4
	}
	if hdr.SnapLen == 0 {
		hdr.SnapLen = 262144
	}
	hdr.Format = FormatPCAP

	magic := uint32(pcapMagicMicroseconds)
	if hdr.Nanosecond {
		magic = pcapMagicNanoseconds
	}

	buf := make([]byte, 24)
	hdr.ByteOrder.PutUint32(buf[0:4], magic)
	hdr.ByteOrder.PutUint16(buf[4:6], hdr.VersionMajor)
	hdr.ByteOrder.PutUint16(buf[6:8], hdr.VersionMinor)
	hdr.ByteOrder.PutUint32(buf[8:12], uint32(hdr.ThisZone))
	hdr.ByteOrder.PutUint32(buf[12:16], hdr.SigFigs)
	hdr.ByteOrder.PutUint32(buf[16:20], hdr.SnapLen)
	hdr.ByteOrder.PutUint32(buf[20:24], hdr.Network)
	if _, err := w.Write(buf); err != nil {
		return nil, err
	}

	return &pcapWriter{w: w, hdr: hdr, order: hdr.ByteOrder}, nil
}

func (p *pcapWriter) Write(rec *Record) error {
	if rec == nil {
		return fmt.Errorf("%w: nil record", ErrInvalidRecord)
	}
	if rec.LinkType != p.hdr.Network {
		return fmt.Errorf("%w: PCAP output link type %d, packet link type %d", ErrLinkTypeMismatch, p.hdr.Network, rec.LinkType)
	}
	if uint32(len(rec.Data)) < rec.CapturedLength {
		return fmt.Errorf("%w: captured length %d exceeds data length %d", ErrInvalidRecord, rec.CapturedLength, len(rec.Data))
	}
	if rec.OriginalLength < rec.CapturedLength {
		return fmt.Errorf("%w: original length %d is smaller than captured length %d", ErrInvalidRecord, rec.OriginalLength, rec.CapturedLength)
	}
	data := rec.Data
	incl := rec.CapturedLength
	if incl > p.hdr.SnapLen && p.hdr.SnapLen > 0 {
		incl = p.hdr.SnapLen
		data = data[:incl]
	} else {
		data = data[:incl]
	}

	ts := rec.Timestamp
	if ts.IsZero() {
		ts = time.Unix(0, 0).UTC()
	}
	sec := uint32(ts.Unix())
	var frac uint32
	if p.hdr.Nanosecond {
		frac = uint32(ts.Nanosecond())
	} else {
		frac = uint32(ts.Nanosecond() / int(time.Microsecond))
	}

	orig := rec.OriginalLength
	var hdr [16]byte
	p.order.PutUint32(hdr[0:4], sec)
	p.order.PutUint32(hdr[4:8], frac)
	p.order.PutUint32(hdr[8:12], incl)
	p.order.PutUint32(hdr[12:16], orig)
	if _, err := p.w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := p.w.Write(data)
	return err
}

func (p *pcapWriter) Close() error {
	if p.closer != nil {
		return p.closer.Close()
	}
	return nil
}

func (p *pcapWriter) Flush() error { return nil }

type pcapngWriter struct {
	raw        io.Writer
	w          *pcapgo.NgWriter
	closer     io.Closer
	hdr        Header
	interfaces map[interfaceKey]int
}

type interfaceKey struct {
	sectionID   uint32
	interfaceID uint32
}

func (p *pcapngWriter) Write(rec *Record) error {
	if rec == nil {
		return fmt.Errorf("%w: nil record", ErrInvalidRecord)
	}
	if uint32(len(rec.Data)) < rec.CapturedLength {
		return fmt.Errorf("%w: captured length %d exceeds data length %d", ErrInvalidRecord, rec.CapturedLength, len(rec.Data))
	}
	if rec.OriginalLength < rec.CapturedLength {
		return fmt.Errorf("%w: original length %d is smaller than captured length %d", ErrInvalidRecord, rec.OriginalLength, rec.CapturedLength)
	}
	key := interfaceKey{sectionID: rec.SectionID, interfaceID: rec.InterfaceID}
	interfaceID, ok := p.interfaces[key]
	if !ok {
		intf := ngInterfaceFromRecord(rec, p.hdr.SnapLen)
		if p.w == nil {
			ng, err := pcapgo.NewNgWriterInterface(p.raw, intf, pcapgo.DefaultNgWriterOptions)
			if err != nil {
				return err
			}
			p.w = ng
			interfaceID = 0
		} else {
			id, err := p.w.AddInterface(intf)
			if err != nil {
				return err
			}
			interfaceID = id
		}
		p.interfaces[key] = interfaceID
	}
	n := minInt(int(rec.CapturedLength), len(rec.Data))
	timestamp := rec.Timestamp
	if rec.Interface.TimestampOffset > uint64(^uint64(0)>>1) {
		return fmt.Errorf("%w: timestamp offset %d exceeds supported range", ErrInvalidRecord, rec.Interface.TimestampOffset)
	}
	if rec.Interface.TimestampOffset > 0 {
		offset := int64(rec.Interface.TimestampOffset)
		seconds := timestamp.Unix()
		if seconds < (-1<<63)+offset {
			return fmt.Errorf("%w: timestamp offset underflows packet timestamp", ErrInvalidRecord)
		}
		timestamp = time.Unix(seconds-offset, int64(timestamp.Nanosecond())).UTC()
	}
	return p.w.WritePacket(gopacket.CaptureInfo{
		Timestamp:      timestamp,
		CaptureLength:  n,
		Length:         int(rec.OriginalLength),
		InterfaceIndex: interfaceID,
	}, rec.Data[:n])
}

func ngInterfaceFromRecord(rec *Record, defaultSnapLength uint32) pcapgo.NgInterface {
	info := rec.Interface
	linkType := rec.LinkType
	snapLength := uint32(0)
	if info.Valid {
		linkType = info.LinkType
		snapLength = info.SnapLength
	} else {
		snapLength = defaultSnapLength
		if snapLength == 0 {
			snapLength = rec.CapturedLength
		}
	}
	return pcapgo.NgInterface{
		Name: info.Name, Comment: info.Comment, Description: info.Description,
		Filter: info.Filter, OS: info.OS, TimestampOffset: info.TimestampOffset,
		LinkType: layers.LinkType(linkType), SnapLength: snapLength,
	}
}

func (p *pcapngWriter) ensureWriter() error {
	if p.w != nil {
		return nil
	}
	ng, err := pcapgo.NewNgWriter(p.raw, layers.LinkType(p.hdr.Network))
	if err != nil {
		return err
	}
	p.w = ng
	return nil
}

func (p *pcapngWriter) Flush() error {
	if err := p.ensureWriter(); err != nil {
		return err
	}
	return p.w.Flush()
}

func (p *pcapngWriter) Close() error {
	if err := p.ensureWriter(); err != nil {
		return err
	}
	if err := p.w.Flush(); err != nil {
		return err
	}
	if p.closer != nil {
		return p.closer.Close()
	}
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Copy writes every record from src to dst until EOF.
func Copy(dst Writer, src Reader) (int, error) {
	n := 0
	for {
		rec, err := src.Next()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		if err := dst.Write(rec); err != nil {
			return n, err
		}
		n++
	}
}
