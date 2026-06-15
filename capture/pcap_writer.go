package capture

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

const (
	pcapMagic        = 0xa1b2c3d4
	pcapVersionMajor = 2
	pcapVersionMinor = 4
	pcapSnapLen      = 65535
	pcapLinkEthernet = 1
)

type PCAPWriter struct {
	mu      sync.Mutex
	f       *os.File
	snaplen uint32
	written uint64
	closed  bool
}

func OpenPCAP(path string) (*PCAPWriter, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, fmt.Errorf("pcap: create %q: %w", path, err)
	}

	w := &PCAPWriter{
		f:       f,
		snaplen: pcapSnapLen,
	}

	if err := w.writeGlobalHeader(); err != nil {
		f.Close()
		return nil, fmt.Errorf("pcap: write global header: %w", err)
	}

	return w, nil
}

func (w *PCAPWriter) WritePacket(data []byte, ts time.Time, origLen uint32) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return fmt.Errorf("pcap: writer is closed")
	}

	if origLen == 0 {
		origLen = uint32(len(data))
	}

	captured := data
	if uint32(len(captured)) > w.snaplen {
		captured = captured[:w.snaplen]
	}

	inclLen := uint32(len(captured))

	sec := uint32(ts.Unix())
	usec := uint32(ts.Nanosecond() / 1000)

	hdr := make([]byte, 16)

	binary.LittleEndian.PutUint32(hdr[0:], sec)
	binary.LittleEndian.PutUint32(hdr[4:], usec)
	binary.LittleEndian.PutUint32(hdr[8:], inclLen)
	binary.LittleEndian.PutUint32(hdr[12:], origLen)

	if _, err := w.f.Write(hdr); err != nil {
		return fmt.Errorf("pcap: write packet header: %w", err)
	}

	if _, err := w.f.Write(captured); err != nil {
		return fmt.Errorf("pcap: write packet data: %w", err)
	}

	w.written++

	return nil
}

func (w *PCAPWriter) Written() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()

	return w.written
}

func (w *PCAPWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}

	w.closed = true

	if err := w.f.Sync(); err != nil {
		return err
	}

	return w.f.Close()
}

func (w *PCAPWriter) writeGlobalHeader() error {
	hdr := make([]byte, 24)

	binary.LittleEndian.PutUint32(hdr[0:], pcapMagic)
	binary.LittleEndian.PutUint16(hdr[4:], pcapVersionMajor)
	binary.LittleEndian.PutUint16(hdr[6:], pcapVersionMinor)
	binary.LittleEndian.PutUint32(hdr[8:], 0)
	binary.LittleEndian.PutUint32(hdr[12:], 0)
	binary.LittleEndian.PutUint32(hdr[16:], w.snaplen)
	binary.LittleEndian.PutUint32(hdr[20:], pcapLinkEthernet)

	_, err := w.f.Write(hdr)
	return err
}

type RawPacket struct {
	Timestamp time.Time
	Data      []byte
	OrigLen   uint32
}

type PCAPReader struct {
	r       io.Reader
	file    *os.File
	snaplen uint32
}

func OpenPCAPReader(path string) (*PCAPReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("pcap: open %q: %w", path, err)
	}

	r := &PCAPReader{
		r:    f,
		file: f,
	}

	if err := r.readGlobalHeader(); err != nil {
		f.Close()
		return nil, fmt.Errorf("pcap: read global header: %w", err)
	}

	return r, nil
}

func (r *PCAPReader) Close() error {
	if r.file != nil {
		return r.file.Close()
	}
	return nil
}

func (r *PCAPReader) ReadPacket() (*RawPacket, error) {
	hdr := make([]byte, 16)

	if _, err := io.ReadFull(r.r, hdr); err != nil {
		if err == io.EOF {
			return nil, io.EOF
		}

		if err == io.ErrUnexpectedEOF {
			return nil, fmt.Errorf("pcap: truncated packet header")
		}

		return nil, err
	}

	sec := binary.LittleEndian.Uint32(hdr[0:])
	usec := binary.LittleEndian.Uint32(hdr[4:])
	inclLen := binary.LittleEndian.Uint32(hdr[8:])
	origLen := binary.LittleEndian.Uint32(hdr[12:])

	if usec >= 1000000 {
		return nil, fmt.Errorf(
			"pcap: invalid timestamp microseconds %d",
			usec,
		)
	}

	if inclLen > r.snaplen {
		return nil, fmt.Errorf(
			"pcap: invalid incl_len %d exceeds snaplen %d",
			inclLen,
			r.snaplen,
		)
	}

	data := make([]byte, inclLen)

	if _, err := io.ReadFull(r.r, data); err != nil {
		return nil, fmt.Errorf("pcap: read packet data: %w", err)
	}

	ts := time.Unix(int64(sec), int64(usec)*1000).UTC()

	return &RawPacket{
		Timestamp: ts,
		Data:      data,
		OrigLen:   origLen,
	}, nil
}

func (r *PCAPReader) readGlobalHeader() error {
	hdr := make([]byte, 24)

	if _, err := io.ReadFull(r.r, hdr); err != nil {
		return err
	}

	magic := binary.LittleEndian.Uint32(hdr[0:])

	if magic != pcapMagic {
		return fmt.Errorf(
			"unsupported pcap magic 0x%08x (expected 0x%08x)",
			magic,
			pcapMagic,
		)
	}

	r.snaplen = binary.LittleEndian.Uint32(hdr[16:])

	return nil
}
