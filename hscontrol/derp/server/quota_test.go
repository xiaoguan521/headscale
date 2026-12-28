package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/derp/quota"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/net/netmon"
	"tailscale.com/types/key"
)

func TestEmbeddedRelayQuota(t *testing.T) {
	keys := []key.NodePrivate{key.NewNode(), key.NewNode(), key.NewNode()}

	nodes := map[key.NodePublic]quota.Node{}
	for i, k := range keys {
		nodes[k.Public()] = quota.Node{ID: uint64(i + 1), Authorized: true}
	}

	dir := quota.Directory{
		ByKey: func(k key.NodePublic) (quota.Node, bool) { n, ok := nodes[k]; return n, ok },
		ByID: func(id uint64) (quota.Node, bool) {
			for _, n := range nodes {
				if n.ID == id {
					return n, true
				}
			}

			return quota.Node{}, false
		},
	}
	m, err := quota.Open(
		t.Context(),
		filepath.Join(t.TempDir(), "quota.db"),
		quota.Options{
			LimitBytes: 3, Action: quota.DenyRelay, NodeIDs: []uint64{1},
		},
		dir,
		nil,
	)
	require.NoError(t, err)

	defer m.Close()

	d, err := NewDERPServer("http://localhost", key.NewNode(), &types.DERPConfig{})
	require.NoError(t, err)

	defer d.Close()

	refused := make(chan struct{}, 1)

	d.SetPacketGate(func(src, dst key.NodePublic, size int) bool {
		ok := m.Allow(src, dst, size)
		if !ok {
			select {
			case refused <- struct{}{}:
			default:
			}
		}

		return ok
	})

	hs := httptest.NewServer(http.HandlerFunc(d.DERPHandler))
	defer hs.Close()

	clients := make([]*derphttp.Client, 0, len(keys))
	for _, k := range keys {
		c, err := derphttp.NewClient(k, hs.URL+"/derp", t.Logf, netmon.NewStatic())
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
		require.NoError(t, c.Connect(t.Context()))
		msg, err := c.Recv()
		require.NoError(t, err)
		require.IsType(t, derp.ServerInfoMessage{}, msg)

		clients = append(clients, c)
	}

	messages := make(chan string, 4)

	go func() {
		for {
			msg, err := clients[1].Recv()
			if err != nil {
				messages <- fmt.Sprintf("recv error: %v", err)
				return
			}

			if packet, ok := msg.(derp.ReceivedPacket); ok {
				messages <- string(packet.Data)
			}
		}
	}()

	want := func(expected string) {
		t.Helper()

		select {
		case got := <-messages:
			require.Equal(t, expected, got)
		case <-time.After(5 * time.Second):
			t.Fatal("relay receive timed out")
		}
	}

	require.NoError(t, clients[0].Send(keys[1].Public(), []byte("abc")))
	want("abc")
	require.NoError(t, clients[0].Send(keys[1].Public(), []byte("exhausted")))

	select {
	case <-refused:
	case <-time.After(5 * time.Second):
		t.Fatal("the exhausted relay was not gated")
	}

	require.NoError(t, clients[2].Send(keys[1].Public(), []byte("sentinel")))
	want("sentinel")

	s, err := m.Status(1)
	require.NoError(t, err)
	require.EqualValues(t, 3, s.UsedBytes)
	require.True(t, s.Blocked)
	s, err = m.Status(2)
	require.NoError(t, err)
	require.Zero(t, s.UsedBytes)
}
