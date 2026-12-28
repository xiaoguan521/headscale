package derpserver

import (
	"bytes"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/derp"
	"tailscale.com/types/key"
)

func TestPacketGateRefusalDoesNotWriteOrCountSent(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()

	var called bool

	s.PacketGate = func(src, dst key.NodePublic, size int) bool { called = true; return false }

	var output bytes.Buffer

	c := &sclient{s: s, key: key.NewNode().Public(), bw: &lazyBufioWriter{w: &output}}
	err := c.sendPacket(key.NewNode().Public(), []byte("refused"))
	if err != nil {
		t.Fatal(err)
	}

	if !called || output.Len() != 0 || s.packetsSent.Value() != 0 ||
		c.bytesSent.Load() != 0 {
		t.Fatal("quota refusal wrote a frame or incremented sent statistics")
	}
}

// Both clients are real authenticated DERP clients. A refused payload is
// followed by an allowed sentinel on the same connections: receiving only the
// sentinel proves the gate dropped that payload and preserved the transport.
func TestPacketGateOnLiveDERPConnections(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()

	var refused atomic.Int64

	s.PacketGate = func(src, dst key.NodePublic, size int) bool {
		if size == len("refused") {
			refused.Add(1)
			return false
		}

		return true
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	a := newWriterTestClient(t, s, ln)
	defer a.close()

	b := newWriterTestClient(t, s, ln)
	defer b.close()

	if err := b.nc.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	if _, err := b.c.Recv(); err != nil {
		t.Fatal(err)
	} // Initial ServerInfo: destination is registered.

	if err := a.c.Send(b.key.Public(), []byte("refused")); err != nil {
		t.Fatal(err)
	}

	if err := a.c.Send(b.key.Public(), []byte("sentinel")); err != nil {
		t.Fatal(err)
	}

	if err := b.nc.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	for {
		msg, err := b.c.Recv()
		if err != nil {
			t.Fatal(err)
		}

		if packet, ok := msg.(derp.ReceivedPacket); ok {
			if string(packet.Data) != "sentinel" || refused.Load() != 1 {
				t.Fatal("gate did not filter live payload")
			}

			break
		}
	}
}
