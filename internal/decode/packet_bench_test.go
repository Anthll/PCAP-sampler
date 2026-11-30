package decode

import (
	"testing"

	"github.com/Kopupugal/PCAP-sampler/internal/capture"
	"github.com/google/gopacket/layers"
)

func BenchmarkDecodeEthernetFallback(b *testing.B) {
	data := make([]byte, 60)
	copy(data[:6], []byte{0, 1, 2, 3, 4, 5})
	copy(data[6:12], []byte{6, 7, 8, 9, 10, 11})
	data[12], data[13] = 0x88, 0xb5
	record := &capture.Record{CapturedLength: uint32(len(data)), OriginalLength: uint32(len(data)), LinkType: uint32(layers.LinkTypeEthernet), Data: data}
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Decode(record); err != nil {
			b.Fatal(err)
		}
	}
}
