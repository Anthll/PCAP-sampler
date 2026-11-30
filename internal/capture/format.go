package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

// Format identifies a packet-capture container type.
type Format int

const (
	FormatUnknown Format = iota
	FormatPCAP
	FormatPCAPNG
)

const (
	pcapMagicMicroseconds = 0xa1b2c3d4
	pcapMagicNanoseconds  = 0xa1b23c4d
	pcapngMagic           = 0x0a0d0d0a
)

func (f Format) String() string {
	switch f {
	case FormatPCAP:
		return "pcap"
	case FormatPCAPNG:
		return "pcapng"
	default:
		return "unknown"
	}
}

var (
	ErrInvalidMagic     = errors.New("capture: unrecognized file magic")
	ErrUnsupported      = errors.New("capture: unsupported format")
	ErrTruncated        = errors.New("capture: truncated record")
	ErrInvalidRecord    = errors.New("capture: invalid packet record")
	ErrLinkTypeMismatch = errors.New("capture: output format cannot represent mixed link types")
)

// Header is the classic PCAP file header.
type Header struct {
	Format       Format
	ByteOrder    binary.ByteOrder
	Nanosecond   bool
	VersionMajor uint16
	VersionMinor uint16
	ThisZone     int32
	SigFigs      uint32
	SnapLen      uint32
	Network      uint32
}

// DefaultHeader returns a little-endian microsecond PCAP header.
func DefaultHeader(linkType uint32) Header {
	return Header{
		Format:       FormatPCAP,
		ByteOrder:    binary.LittleEndian,
		VersionMajor: 2,
		VersionMinor: 4,
		SnapLen:      262144,
		Network:      linkType,
	}
}

// DetectFormat inspects the first bytes of a capture file. Path "-" is not supported.
func DetectFormat(path string) (Format, error) {
	if path == "" || path == "-" {
		return FormatUnknown, fmt.Errorf("capture: cannot detect format of %q", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return FormatUnknown, err
	}
	defer f.Close()

	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return FormatUnknown, ErrTruncated
		}
		return FormatUnknown, err
	}
	format, _, _, err := parseMagic(magic)
	return format, err
}

func parseMagic(magic [4]byte) (Format, binary.ByteOrder, bool, error) {
	le := binary.LittleEndian.Uint32(magic[:])
	be := binary.BigEndian.Uint32(magic[:])
	switch {
	case le == pcapMagicMicroseconds:
		return FormatPCAP, binary.LittleEndian, false, nil
	case le == pcapMagicNanoseconds:
		return FormatPCAP, binary.LittleEndian, true, nil
	case be == pcapMagicMicroseconds:
		return FormatPCAP, binary.BigEndian, false, nil
	case be == pcapMagicNanoseconds:
		return FormatPCAP, binary.BigEndian, true, nil
	case be == pcapngMagic || le == pcapngMagic:
		return FormatPCAPNG, nil, false, fmt.Errorf("%w: pcapng", ErrUnsupported)
	default:
		return FormatUnknown, nil, false, fmt.Errorf("%w: 0x%08x", ErrInvalidMagic, be)
	}
}
