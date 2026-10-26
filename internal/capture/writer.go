package capture

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"time"
)

// Writer writes retained capture records as classic PCAP.
type Writer interface {
	Write(*Record) error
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
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	w, err := NewWriter(f, hdr)
	if err != nil {
		f.Close()
		return nil, err
	}
	w.(*pcapWriter).closer = f
	return w, nil
}

// NewWriter writes a PCAP global header to w and returns a packet writer.
func NewWriter(w io.Writer, hdr Header) (Writer, error) {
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
	data := rec.Data
	incl := rec.CapturedLength
	if uint32(len(data)) < incl {
		incl = uint32(len(data))
	}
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
	if orig < incl {
		orig = incl
	}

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
