package capture

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

const maxCapturedLength = 16 << 20 // 16 MiB per packet, defensive cap

// Record is one capture packet plus the metadata needed to rewrite it.
type Record struct {
	Timestamp      time.Time
	CapturedLength uint32
	OriginalLength uint32
	LinkType       uint32
	InterfaceID    uint32
	SectionID      uint32
	Interface      InterfaceInfo
	Data           []byte
}

// InterfaceInfo contains PCAPNG interface options exposed by pcapgo.
type InterfaceInfo struct {
	Valid           bool
	Name            string
	Comment         string
	Description     string
	Filter          string
	OS              string
	LinkType        uint32
	SnapLength      uint32
	TimestampOffset uint64
}

// Reader yields capture records incrementally.
type Reader interface {
	Header() Header
	Next() (*Record, error)
	Close() error
}

type pcapReader struct {
	r      io.Reader
	closer io.Closer
	hdr    Header
}

// OpenReader opens a capture file or stdin ("-").
func OpenReader(path string) (Reader, error) {
	return openReader(path, os.Stdin)
}

func openReader(path string, stdin io.Reader) (Reader, error) {
	if path == "-" {
		return NewAutoReader(stdin)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	r, err := NewAutoReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	switch v := r.(type) {
	case *pcapReader:
		v.closer = f
	case *pcapngReader:
		v.closer = f
	}
	return r, nil
}

// NewAutoReader detects PCAP or PCAPNG from the stream prefix and reads records
// incrementally. The supplied reader is never closed by this function.
func NewAutoReader(r io.Reader) (Reader, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(4)
	if err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, ErrTruncated
		}
		return nil, err
	}
	if binary.LittleEndian.Uint32(magic) == pcapngMagic {
		ngReader := &pcapngReader{}
		ng, err := pcapgo.NewNgReader(br, pcapgo.NgReaderOptions{
			WantMixedLinkType: true,
			SectionEndCallback: func([]pcapgo.NgInterface, pcapgo.NgSectionInfo) {
				ngReader.sectionID++
			},
		})
		if err != nil {
			return nil, err
		}
		ngReader.r = ng
		ngReader.hdr = Header{Format: FormatPCAPNG, SnapLen: 262144, Network: uint32(ng.LinkType())}
		return ngReader, nil
	}
	return NewReader(br)
}

// NewReader starts an incremental classic PCAP reader from r.
func NewReader(r io.Reader) (Reader, error) {
	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, ErrTruncated
		}
		return nil, err
	}

	format, order, nano, err := parseMagic(magic)
	if err != nil {
		return nil, err
	}
	if format != FormatPCAP {
		return nil, fmt.Errorf("%w: %s", ErrUnsupported, format)
	}

	rest := make([]byte, 20)
	if _, err := io.ReadFull(r, rest); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, ErrTruncated
		}
		return nil, err
	}

	hdr := Header{
		Format:       FormatPCAP,
		ByteOrder:    order,
		Nanosecond:   nano,
		VersionMajor: order.Uint16(rest[0:2]),
		VersionMinor: order.Uint16(rest[2:4]),
		ThisZone:     int32(order.Uint32(rest[4:8])),
		SigFigs:      order.Uint32(rest[8:12]),
		SnapLen:      order.Uint32(rest[12:16]),
		Network:      order.Uint32(rest[16:20]),
	}
	if hdr.VersionMajor != 2 {
		return nil, fmt.Errorf("capture: unsupported pcap version %d.%d", hdr.VersionMajor, hdr.VersionMinor)
	}

	return &pcapReader{r: r, hdr: hdr}, nil
}

func (p *pcapReader) Header() Header { return p.hdr }

func (p *pcapReader) Next() (*Record, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(p.r, hdr[:]); err != nil {
		if err == io.EOF {
			return nil, io.EOF
		}
		if err == io.ErrUnexpectedEOF {
			return nil, ErrTruncated
		}
		return nil, err
	}

	order := p.hdr.ByteOrder
	tsSec := order.Uint32(hdr[0:4])
	tsFrac := order.Uint32(hdr[4:8])
	inclLen := order.Uint32(hdr[8:12])
	origLen := order.Uint32(hdr[12:16])

	if inclLen > maxCapturedLength {
		return nil, fmt.Errorf("%w: captured length %d exceeds %d", ErrInvalidRecord, inclLen, maxCapturedLength)
	}
	if p.hdr.SnapLen > 0 && inclLen > p.hdr.SnapLen {
		return nil, fmt.Errorf("%w: captured length %d exceeds snaplen %d", ErrInvalidRecord, inclLen, p.hdr.SnapLen)
	}
	if origLen < inclLen {
		return nil, fmt.Errorf("%w: original length %d is smaller than captured length %d", ErrInvalidRecord, origLen, inclLen)
	}

	var nsec int64
	if p.hdr.Nanosecond {
		nsec = int64(tsFrac)
	} else {
		nsec = int64(tsFrac) * int64(time.Microsecond)
	}
	if nsec < 0 || nsec >= int64(time.Second) {
		return nil, fmt.Errorf("%w: timestamp fraction %d", ErrInvalidRecord, tsFrac)
	}

	data := make([]byte, inclLen)
	if _, err := io.ReadFull(p.r, data); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, ErrTruncated
		}
		return nil, err
	}

	return &Record{
		Timestamp:      time.Unix(int64(tsSec), nsec).UTC(),
		CapturedLength: inclLen,
		OriginalLength: origLen,
		LinkType:       p.hdr.Network,
		Data:           data,
	}, nil
}

func (p *pcapReader) Close() error {
	if p.closer != nil {
		return p.closer.Close()
	}
	return nil
}

type pcapngReader struct {
	r         *pcapgo.NgReader
	closer    io.Closer
	hdr       Header
	sectionID uint32
}

func (p *pcapngReader) Header() Header { return p.hdr }

func (p *pcapngReader) Next() (*Record, error) {
	data, ci, err := p.r.ReadPacketData()
	if err != nil {
		return nil, err
	}
	linkType := layers.LinkType(p.hdr.Network)
	if len(ci.AncillaryData) > 0 {
		switch value := ci.AncillaryData[0].(type) {
		case layers.LinkType:
			linkType = value
		case int:
			linkType = layers.LinkType(value)
		}
	}
	intf, err := p.r.Interface(ci.InterfaceIndex)
	if err != nil {
		return nil, fmt.Errorf("capture: read PCAPNG interface %d: %w", ci.InterfaceIndex, err)
	}
	return &Record{
		Timestamp:      ci.Timestamp,
		CapturedLength: uint32(ci.CaptureLength),
		OriginalLength: uint32(ci.Length),
		LinkType:       uint32(linkType),
		InterfaceID:    uint32(ci.InterfaceIndex),
		SectionID:      p.sectionID,
		Interface: InterfaceInfo{
			Valid: true,
			Name:  intf.Name, Comment: intf.Comment, Description: intf.Description,
			Filter: intf.Filter, OS: intf.OS, LinkType: uint32(intf.LinkType),
			SnapLength: intf.SnapLength, TimestampOffset: intf.TimestampOffset,
		},
		Data: append([]byte(nil), data...),
	}, nil
}

func (p *pcapngReader) Close() error {
	if p.closer != nil {
		return p.closer.Close()
	}
	return nil
}
