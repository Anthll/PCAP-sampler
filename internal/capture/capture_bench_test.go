package capture

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
	"time"
)

func BenchmarkReadClassicPCAP(b *testing.B) {
	const packets = 1024
	payload := bytes.Repeat([]byte{0x5a}, 256)
	var input bytes.Buffer
	input.Write(encodeFileHeader(binary.LittleEndian, false, 1, 65535))
	for i := 0; i < packets; i++ {
		input.Write(encodePacket(binary.LittleEndian, time.Unix(int64(i), 123_000_000), false, uint32(len(payload)), payload))
	}
	raw := input.Bytes()
	b.SetBytes(int64(len(raw) - 24))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, err := NewReader(bytes.NewReader(raw))
		if err != nil {
			b.Fatal(err)
		}
		for {
			if _, err := r.Next(); err == io.EOF {
				break
			} else if err != nil {
				b.Fatal(err)
			}
		}
	}
}
