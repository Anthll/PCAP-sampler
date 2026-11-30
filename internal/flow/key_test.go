package flow

import (
	"testing"

	"github.com/Kopupugal/PCAP-sampler/internal/decode"
)

func TestEthernetKeyIncludesCaptureContext(t *testing.T) {
	packetA := &decode.DecodedPacket{Category: "ethernet", SrcAddr: "00:01:02:03:04:05", DstAddr: "06:07:08:09:0a:0b", Protocol: "ARP", LinkType: 1, InterfaceID: 0}
	packetB := &decode.DecodedPacket{Category: "ethernet", SrcAddr: packetA.SrcAddr, DstAddr: packetA.DstAddr, Protocol: packetA.Protocol, LinkType: 101, InterfaceID: 2}
	keyA, ok := KeyFromDecoded(packetA)
	if !ok {
		t.Fatal("could not create Ethernet flow key")
	}
	keyB, ok := KeyFromDecoded(packetB)
	if !ok {
		t.Fatal("could not create Ethernet flow key")
	}
	if keyA == keyB {
		t.Fatal("different capture contexts merged into one Ethernet flow")
	}
	if keyA.String() == keyB.String() {
		t.Fatal("flow IDs do not expose distinct capture contexts")
	}
	packetC := *packetA
	packetC.SectionID = 1
	keyC, ok := KeyFromDecoded(&packetC)
	if !ok || keyA == keyC {
		t.Fatalf("otherwise identical packet from another PCAPNG section merged: %+v", keyC)
	}
}

func TestDefaultRegistryClassifiesDirectionalCategories(t *testing.T) {
	registry := NewDefaultRegistry()
	forward := &decode.DecodedPacket{Category: "tcp", SrcAddr: "192.0.2.1", SrcPort: 1000, DstAddr: "192.0.2.2", DstPort: 443, Protocol: "TCP", IPVersion: 4}
	reverse := &decode.DecodedPacket{Category: "tcp", SrcAddr: forward.DstAddr, SrcPort: forward.DstPort, DstAddr: forward.SrcAddr, DstPort: forward.SrcPort, Protocol: "TCP", IPVersion: 4}
	forwardKey, ok := registry.Detect(forward)
	if !ok || forwardKey.Type != FlowTypeTCP {
		t.Fatalf("TCP detector did not match: %+v, %v", forwardKey, ok)
	}
	reverseKey, ok := registry.Detect(reverse)
	if !ok || reverseKey == forwardKey {
		t.Fatalf("reverse direction was not kept separate: %+v, %v", reverseKey, ok)
	}

	cases := []struct {
		category string
		want     FlowType
	}{
		{category: "udp", want: FlowTypeUDP},
		{category: "ip", want: FlowTypeIP},
		{category: "ethernet", want: FlowTypeEthernet},
	}
	for _, tc := range cases {
		key, ok := registry.Detect(&decode.DecodedPacket{Category: tc.category, LinkType: 1, InterfaceID: 2})
		if !ok || key.Type != tc.want {
			t.Errorf("category %q produced key %+v, matched=%v", tc.category, key, ok)
		}
	}
}
