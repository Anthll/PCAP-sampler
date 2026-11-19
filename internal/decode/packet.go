package decode

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"github.com/Anthll/PCAP-sampler/internal/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// DecodedPacket holds decoded link/network/transport fields for flow detection.
type DecodedPacket struct {
	Record    *capture.Record
	Category  string
	SrcAddr   string
	DstAddr   string
	SrcPort   uint16
	DstPort   uint16
	Protocol  string
	IPVersion uint8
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
	linkType := layers.LinkType(record.LinkType)
	metadata := layers.LinkTypeMetadata[linkType]
	if metadata.DecodeWith == nil {
		return nil, fmt.Errorf("decode: unsupported link type %d", linkType)
	}
	packet := gopacket.NewPacket(record.Data[:record.CapturedLength], metadata.DecodeWith, gopacket.Default)
	if packet.Metadata().Truncated {
		return nil, fmt.Errorf("decode: truncated packet")
	}

	if network := packet.NetworkLayer(); network != nil {
		if packet.ErrorLayer() != nil {
			return nil, fmt.Errorf("decode: malformed network packet: %v", packet.ErrorLayer())
		}
		var version uint8
		src, dst := network.NetworkFlow().Endpoints()
		protocol := ""
		switch network.LayerType() {
		case layers.LayerTypeIPv4:
			version = 4
			protocol = fmt.Sprintf("%d", packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4).Protocol)
		case layers.LayerTypeIPv6:
			version = 6
			protocol = fmt.Sprintf("%d", packet.Layer(layers.LayerTypeIPv6).(*layers.IPv6).NextHeader)
		default:
			return nil, errors.New("decode: unsupported network layer")
		}
		category := "ip"
		var srcPort, dstPort uint16
		if transport := packet.TransportLayer(); transport != nil {
			switch transport.LayerType() {
			case layers.LayerTypeTCP:
				tcp := transport.(*layers.TCP)
				category, protocol = "tcp", "TCP"
				srcPort, dstPort = uint16(tcp.SrcPort), uint16(tcp.DstPort)
			case layers.LayerTypeUDP:
				udp := transport.(*layers.UDP)
				category, protocol = "udp", "UDP"
				srcPort, dstPort = uint16(udp.SrcPort), uint16(udp.DstPort)
			default:
				protocol = transport.LayerType().String()
			}
		}
		return &DecodedPacket{Record: record, Category: category, SrcAddr: src.String(), DstAddr: dst.String(), SrcPort: srcPort, DstPort: dstPort, Protocol: protocol, IPVersion: version}, nil
	}

	if ethernet, ok := packet.LinkLayer().(*layers.Ethernet); ok {
		if len(record.Data) < 14 {
			return nil, errors.New("decode: truncated Ethernet header")
		}
		src, dst := ethernet.LinkFlow().Endpoints()
		return &DecodedPacket{Record: record, Category: "ethernet", SrcAddr: src.String(), DstAddr: dst.String(), Protocol: ethernet.EthernetType.String()}, nil
	}
	if linkType == layers.LinkTypeEthernet && len(record.Data) >= 14 {
		return &DecodedPacket{
			Record: record, Category: "ethernet",
			SrcAddr:  net.HardwareAddr(record.Data[6:12]).String(),
			DstAddr:  net.HardwareAddr(record.Data[0:6]).String(),
			Protocol: fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(record.Data[12:14])),
		}, nil
	}
	return nil, errors.New("decode: packet has no supported flow layer")
}
