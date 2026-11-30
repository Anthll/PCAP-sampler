package decode

import (
	"testing"

	"github.com/Kopupugal/PCAP-sampler/internal/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func ethernetPacket(t *testing.T, vlan bool, networkLayer gopacket.SerializableLayer, transport gopacket.SerializableLayer) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0, 1, 2, 3, 4, 5},
		DstMAC:       []byte{6, 7, 8, 9, 10, 11},
		EthernetType: layers.EthernetTypeIPv4,
	}
	if ip, ok := networkLayer.(*layers.IPv4); ok {
		ip.Version = 4
		ip.IHL = 5
		ip.TTL = 64
		switch layer := transport.(type) {
		case *layers.TCP:
			layer.SetNetworkLayerForChecksum(ip)
		case *layers.UDP:
			layer.SetNetworkLayerForChecksum(ip)
		}
	}
	var layersToSerialize []gopacket.SerializableLayer
	layersToSerialize = append(layersToSerialize, eth)
	if vlan {
		eth.EthernetType = layers.EthernetTypeDot1Q
		layersToSerialize = append(layersToSerialize, &layers.Dot1Q{VLANIdentifier: 42, Type: layers.EthernetTypeIPv4})
	}
	layersToSerialize = append(layersToSerialize, networkLayer)
	if transport != nil {
		layersToSerialize = append(layersToSerialize, transport)
	}
	layersToSerialize = append(layersToSerialize, gopacket.Payload([]byte{1, 2, 3, 4, 5, 6, 7, 8}))
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, layersToSerialize...); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func decodeRecord(t *testing.T, data []byte) *DecodedPacket {
	t.Helper()
	decoded, err := Decode(&capture.Record{CapturedLength: uint32(len(data)), OriginalLength: uint32(len(data)), LinkType: uint32(layers.LinkTypeEthernet), Data: data})
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestDecodeDirectionalTCPKeyFields(t *testing.T) {
	ip := &layers.IPv4{SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{198, 51, 100, 1}, Protocol: layers.IPProtocolTCP}
	tcp := &layers.TCP{SrcPort: 1234, DstPort: 443}
	decoded := decodeRecord(t, ethernetPacket(t, false, ip, tcp))
	if decoded.Category != "tcp" || decoded.SrcAddr != "192.0.2.1" || decoded.DstAddr != "198.51.100.1" || decoded.SrcPort != 1234 || decoded.DstPort != 443 {
		t.Fatalf("unexpected TCP decode: %+v", decoded)
	}
}

func TestDecodeVLANUDP(t *testing.T) {
	ip := &layers.IPv4{SrcIP: []byte{192, 0, 2, 10}, DstIP: []byte{192, 0, 2, 20}, Protocol: layers.IPProtocolUDP}
	udp := &layers.UDP{SrcPort: 5000, DstPort: 5001}
	decoded := decodeRecord(t, ethernetPacket(t, true, ip, udp))
	if decoded.Category != "udp" || decoded.SrcPort != 5000 || decoded.DstPort != 5001 {
		t.Fatalf("unexpected VLAN UDP decode: %+v", decoded)
	}
}

func TestDecodeOtherIPUsesProtocolIdentifier(t *testing.T) {
	ip := &layers.IPv4{SrcIP: []byte{203, 0, 113, 1}, DstIP: []byte{203, 0, 113, 2}, Protocol: layers.IPProtocolICMPv4}
	decoded := decodeRecord(t, ethernetPacket(t, false, ip, nil))
	if decoded.Category != "ip" || decoded.Protocol != "1" {
		t.Fatalf("unexpected other-IP decode: %+v", decoded)
	}
}

func TestDecodeRejectsTruncatedPacket(t *testing.T) {
	if _, err := Decode(&capture.Record{CapturedLength: 10, OriginalLength: 10, LinkType: uint32(layers.LinkTypeEthernet), Data: make([]byte, 10)}); err == nil {
		t.Fatal("expected truncated packet error")
	}
}

func TestDecodeRejectsUnsupportedLinkType(t *testing.T) {
	if _, err := Decode(&capture.Record{CapturedLength: 1, OriginalLength: 1, LinkType: 65535, Data: []byte{0}}); err == nil {
		t.Fatal("expected unsupported link-type error")
	}
}

func TestDecodeRejectsSnaplenTruncation(t *testing.T) {
	if _, err := Decode(&capture.Record{CapturedLength: 10, OriginalLength: 20, LinkType: uint32(layers.LinkTypeEthernet), Data: make([]byte, 10)}); err == nil {
		t.Fatal("expected snaplen-truncated packet error")
	}
}

func TestDecodeFallsBackToIPWhenTCPHeaderIsTruncated(t *testing.T) {
	ip := &layers.IPv4{SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}, Protocol: layers.IPProtocolTCP}
	frame := ethernetPacket(t, false, ip, &layers.TCP{SrcPort: 1234, DstPort: 443})
	frame = frame[:14+20+10]
	record := &capture.Record{CapturedLength: uint32(len(frame)), OriginalLength: uint32(len(frame)), LinkType: uint32(layers.LinkTypeEthernet), Data: frame}
	decoded, err := Decode(record)
	if err != nil {
		t.Fatalf("expected IP-level fallback, got error: %v", err)
	}
	if decoded.Category != "ip" || decoded.Protocol != "6" || decoded.SrcAddr != "192.0.2.1" {
		t.Fatalf("unexpected fallback classification: %+v", decoded)
	}
}

func TestDecodeFallsBackToIPWhenUDPHeaderIsMalformed(t *testing.T) {
	ip := &layers.IPv4{SrcIP: []byte{192, 0, 2, 10}, DstIP: []byte{192, 0, 2, 20}, Protocol: layers.IPProtocolUDP}
	frame := ethernetPacket(t, false, ip, &layers.UDP{SrcPort: 5000, DstPort: 5001})
	udpLengthOffset := 14 + 20 + 4
	frame[udpLengthOffset], frame[udpLengthOffset+1] = 0, 6
	record := &capture.Record{CapturedLength: uint32(len(frame)), OriginalLength: uint32(len(frame)), LinkType: uint32(layers.LinkTypeEthernet), Data: frame}
	decoded, err := Decode(record)
	if err != nil {
		t.Fatalf("expected IP-level fallback, got error: %v", err)
	}
	if decoded.Category != "ip" || decoded.Protocol != "17" {
		t.Fatalf("unexpected fallback classification: %+v", decoded)
	}
}

func TestDecodeFallsBackToEthernetWhenIPv4HeaderIsMalformed(t *testing.T) {
	ip := &layers.IPv4{SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}, Protocol: layers.IPProtocolUDP}
	frame := ethernetPacket(t, false, ip, &layers.UDP{SrcPort: 5000, DstPort: 5001})
	frame[16], frame[17] = 0, 10 // Invalid IPv4 total length, but Ethernet remains valid.
	record := &capture.Record{CapturedLength: uint32(len(frame)), OriginalLength: uint32(len(frame)), LinkType: uint32(layers.LinkTypeEthernet), Data: frame}
	decoded, err := Decode(record)
	if err != nil {
		t.Fatalf("expected Ethernet-level fallback, got error: %v", err)
	}
	if decoded.Category != "ethernet" || decoded.SrcAddr != "00:01:02:03:04:05" {
		t.Fatalf("unexpected fallback classification: %+v", decoded)
	}
}

func TestDecodeKeepsTransportKeyForSnaplenTruncatedPayload(t *testing.T) {
	ip := &layers.IPv4{SrcIP: []byte{192, 0, 2, 30}, DstIP: []byte{192, 0, 2, 40}, Protocol: layers.IPProtocolTCP}
	frame := ethernetPacket(t, false, ip, &layers.TCP{SrcPort: 2345, DstPort: 443})
	record := &capture.Record{CapturedLength: uint32(len(frame)), OriginalLength: uint32(len(frame) + 32), LinkType: uint32(layers.LinkTypeEthernet), Data: frame}
	decoded, err := Decode(record)
	if err != nil {
		t.Fatalf("complete transport header should be classifiable: %v", err)
	}
	if decoded.Category != "tcp" || decoded.SrcPort != 2345 || decoded.DstPort != 443 {
		t.Fatalf("unexpected classification: %+v", decoded)
	}
}

func TestDecodeIPv6HopByHopUDP(t *testing.T) {
	ip := &layers.IPv6{
		Version: 6, HopLimit: 64, SrcIP: []byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		DstIP: []byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}, NextHeader: layers.IPProtocolIPv6HopByHop,
	}
	udp := &layers.UDP{SrcPort: 53000, DstPort: 53001}
	udp.SetNetworkLayerForChecksum(ip)
	eth := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv6}
	buf := gopacket.NewSerializeBuffer()
	hopByHop := gopacket.Payload([]byte{byte(layers.IPProtocolUDP), 0, 1, 4, 0, 0, 0, 0})
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, hopByHop, udp, gopacket.Payload(make([]byte, 12))); err != nil {
		t.Fatal(err)
	}
	decoded := decodeRecord(t, buf.Bytes())
	if decoded.Category != "udp" || decoded.SrcPort != 53000 || decoded.DstPort != 53001 || decoded.IPVersion != 6 {
		t.Fatalf("unexpected IPv6 extension decode: %+v", decoded)
	}
}

func TestDecodeNonInitialIPv4FragmentAsIPFlow(t *testing.T) {
	ip := &layers.IPv4{
		SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2},
		Protocol: layers.IPProtocolUDP, Flags: layers.IPv4MoreFragments, FragOffset: 1,
	}
	decoded := decodeRecord(t, ethernetPacket(t, false, ip, nil))
	if decoded.Category != "ip" || decoded.Protocol != "17" || decoded.SrcPort != 0 || decoded.DstPort != 0 {
		t.Fatalf("unexpected fragment fallback: %+v", decoded)
	}
}

func TestDecodeNonInitialIPv6FragmentUsesEncapsulatedProtocol(t *testing.T) {
	ip := &layers.IPv6{
		Version: 6, HopLimit: 64,
		SrcIP:      []byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		DstIP:      []byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
		NextHeader: layers.IPProtocolIPv6Fragment,
	}
	eth := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv6}
	fragment := gopacket.Payload([]byte{byte(layers.IPProtocolUDP), 0, 0, 9, 0x12, 0x34, 0x56, 0x78})
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, eth, ip, fragment, gopacket.Payload(make([]byte, 8))); err != nil {
		t.Fatal(err)
	}
	decoded := decodeRecord(t, buf.Bytes())
	if decoded.Category != "ip" || decoded.Protocol != "17" || decoded.SrcPort != 0 || decoded.DstPort != 0 {
		t.Fatalf("unexpected IPv6 fragment classification: %+v", decoded)
	}
}
