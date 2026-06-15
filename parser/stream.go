package parser

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/tcpassembly"
	"github.com/google/gopacket/tcpassembly/tcpreader"
)

// TCPStreamFactory creates a new TCPStream for every reassembled TCP flow.
// Assembled payloads are silently drained — no stdout output.
// When TCP payload inspection is needed (e.g. HTTP/banner parsing), replace
// the DiscardBytesToEOF call in run() with the appropriate reader logic.
type TCPStreamFactory struct{}

type TCPStream struct {
	reader tcpreader.ReaderStream
}

func (f *TCPStreamFactory) New(
	netFlow,
	tcpFlow gopacket.Flow,
) tcpassembly.Stream {
	s := &TCPStream{
		reader: tcpreader.NewReaderStream(),
	}
	go s.run()
	return &s.reader
}

// run drains the reassembled stream bytes and discards them.
// This keeps the tcpassembly machinery happy (it blocks if the reader
// stalls) without printing anything to stdout.
func (s *TCPStream) run() {
	tcpreader.DiscardBytesToEOF(&s.reader)
}
