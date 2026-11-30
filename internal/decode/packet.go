package decode

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"github.com/Kopupugal/PCAP-sampler/internal/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// DecodedPacket holds decoded link/network/transport fields for flow detection.
type DecodedPacket struct {
	Record      *capture.Record
	Category    string
	SrcAddr     string
	DstAddr     string
	SrcPort     uint16
	DstPort     uint16
	Protocol    string
	IPVersion   uint8
	LinkType    uint32
	InterfaceID uint32
	SectionID   uint32
}

// Decode validates and classifies a packet. It never trusts header lengths
// before GoPacket has validated the captured bytes.
func Decode(record *capture.Record) (*DecodedPacket, error) {
	if record == nil {
		return nil, errors.New("decode: nil record")
	}
	if record.CapturedLength > uint32(len(record.Data)) {
		return nil, errors.New("decode: captured length exceeds data length")
	}
	if record.OriginalLength < record.CapturedLength {
		return nil, errors.New("decode: original length is smaller than captured length")
	}
	linkType := layers.LinkType(record.LinkType)
	metadata := layers.LinkTypeMetadata[linkType]
	if metadata.DecodeWith == nil {
		return nil, fmt.Errorf("decode: unsupported link type %d", linkType)
	}
	packet := gopacket.NewPacket(record.Data[:record.CapturedLength], metadata.DecodeWith, gopacket.Default)

	if network := packet.NetworkLayer(); network != nil {
		var version uint8
		src, dst := network.NetworkFlow().Endpoints()
		protocol := ""
		switch network.LayerType() {
		case layers.LayerTypeIPv4:
			version = 4
			ip4, ok := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
			if !ok || ip4.Version != 4 || ip4.IHL < 5 || ip4.Length < uint16(ip4.IHL)*4 || len(ip4.Contents) < int(ip4.IHL)*4 {
				return ethernetFallback(record, packet, errors.New("decode: malformed IPv4 header"))
			}
			protocol = fmt.Sprintf("%d", ip4.Protocol)
		case layers.LayerTypeIPv6:
			version = 6
			ip6, ok := packet.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
			if !ok || ip6.Version != 6 || len(ip6.Contents) < 40 {
				return ethernetFallback(record, packet, errors.New("decode: malformed IPv6 header"))
			}
			protocol = fmt.Sprintf("%d", ip6.NextHeader)
			for _, layer := range packet.Layers() {
				switch extension := layer.(type) {
				case *layers.IPv6HopByHop:
					protocol = fmt.Sprintf("%d", extension.NextHeader)
				case *layers.IPv6Routing:
					protocol = fmt.Sprintf("%d", extension.NextHeader)
				case *layers.IPv6Destination:
					protocol = fmt.Sprintf("%d", extension.NextHeader)
				case *layers.IPv6Fragment:
					protocol = fmt.Sprintf("%d", extension.NextHeader)
				}
			}
		default:
			return ethernetFallback(record, packet, errors.New("decode: unsupported network layer"))
		}
		category := "ip"
		var srcPort, dstPort uint16
		if packet.ErrorLayer() == nil {
			if transport := packet.TransportLayer(); transport != nil {
				switch typed := transport.(type) {
				case *layers.TCP:
					if len(typed.Contents) >= 20 && typed.DataOffset >= 5 && len(typed.Contents) >= int(typed.DataOffset)*4 {
						category, protocol = "tcp", "TCP"
						srcPort, dstPort = uint16(typed.SrcPort), uint16(typed.DstPort)
					}
				case *layers.UDP:
					if len(typed.Contents) >= 8 && (typed.Length == 0 || typed.Length >= 8) {
						category, protocol = "udp", "UDP"
						srcPort, dstPort = uint16(typed.SrcPort), uint16(typed.DstPort)
					}
				}
			}
		}
		return &DecodedPacket{Record: record, Category: category, SrcAddr: src.String(), DstAddr: dst.String(), SrcPort: srcPort, DstPort: dstPort, Protocol: protocol, IPVersion: version}, nil
	}

	return ethernetFallback(record, packet, errors.New("decode: packet has no supported network layer"))
}

func ethernetFallback(record *capture.Record, packet gopacket.Packet, cause error) (*DecodedPacket, error) {
	if ethernet, ok := packet.LinkLayer().(*layers.Ethernet); ok {
		if len(record.Data) < 14 {
			return nil, fmt.Errorf("decode: truncated Ethernet header: %w", cause)
		}
		src, dst := ethernet.LinkFlow().Endpoints()
		return &DecodedPacket{Record: record, Category: "ethernet", SrcAddr: src.String(), DstAddr: dst.String(), Protocol: ethernet.EthernetType.String(), LinkType: record.LinkType, InterfaceID: record.InterfaceID, SectionID: record.SectionID}, nil
	}
	if layers.LinkType(record.LinkType) == layers.LinkTypeEthernet && len(record.Data) >= 14 {
		return &DecodedPacket{
			Record: record, Category: "ethernet",
			SrcAddr:  net.HardwareAddr(record.Data[6:12]).String(),
			DstAddr:  net.HardwareAddr(record.Data[0:6]).String(),
			Protocol: fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(record.Data[12:14])),
			LinkType: record.LinkType, InterfaceID: record.InterfaceID, SectionID: record.SectionID,
		}, nil
	}
	return nil, cause
}
