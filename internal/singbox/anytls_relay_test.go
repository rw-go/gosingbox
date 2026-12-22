//go:build with_v2ray_api && with_clash_api

package singbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/anytls/sing-anytls/session"
	"github.com/rwnode/rwnode-gosingbox/internal/contract"
	"github.com/rwnode/rwnode-gosingbox/internal/testutil"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/v2rayapi"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/service"
)

// Observe the final MTU through the real routing and statistics wrappers.
type relayProbe struct {
	adapter.ConnectionTracker
	mtu chan int
}

func (p relayProbe) RoutedConnection(_ context.Context, c net.Conn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	if s, ok := common.Cast[*session.Stream](c); ok {
		p.mtu <- s.WriterMTU()
	} else {
		p.mtu <- -1
	}
	return c
}

func TestAnyTLSRelayFullBlock(t *testing.T) {
	const method = "2022-blake3-aes-256-gcm"
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{23}, 32))
	ss := testutil.Port(t)
	start := func(cfg map[string]any, clash string) *Engine {
		t.Helper()
		e := NewEngine(Options{ClashAddr: clash, LogLevel: "warn"})
		if err := e.ApplyConfigForFormat(cfg, contract.SingBoxConfig); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { e.Shutdown() })
		return e
	}
	addr := func() string { return fmt.Sprintf("127.0.0.1:%d", testutil.Port(t)) }
	start(map[string]any{
		"inbounds":  []any{map[string]any{"type": "shadowsocks", "tag": "relay", "listen": "127.0.0.1", "listen_port": ss, "method": method, "password": key}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	}, addr())
	port, clash := testutil.Port(t), addr()
	tls := testutil.TLS(t)
	tls["server_name"] = "localhost"
	dst := testutil.Echo(t)
	relayPort := netip.MustParseAddrPort(dst).Port()
	e := start(map[string]any{
		"inbounds": []any{map[string]any{"type": "anytls", "tag": "in", "listen": "127.0.0.1", "listen_port": port, "shared_listener": "sni", "tls": tls, "users": []any{map[string]any{"name": "speedtest", "password": testutil.UUID1}}}},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "plain"},
			map[string]any{"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": ss, "method": method, "password": key},
		},
		"route":        map[string]any{"rules": []any{map[string]any{"port": relayPort, "action": "route", "outbound": "ss"}}},
		"experimental": map[string]any{"clash_api": map[string]any{"external_controller": clash}, "v2ray_api": map[string]any{"listen": "127.0.0.1:0", "stats": map[string]any{"enabled": true, "users": []string{"speedtest"}, "outbounds": []string{"ss"}}}},
	}, clash)
	probe := relayProbe{mtu: make(chan int, 2)}
	e.box.Router().AppendTracker(probe)
	client := testutil.NewClient(t, port, testutil.UUID1)
	exchange := func(target string, mtu int, payload []byte) {
		t.Helper()
		c, err := client.Open(target)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(8 * time.Second))
		done := make(chan error, 1)
		go func() { _, err := c.Write(payload); done <- err }()
		got := make([]byte, len(payload))
		if _, err = io.ReadFull(c, got); err != nil {
			t.Fatal(err)
		}
		if err = <-done; err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch: %v", err)
		}
		select {
		case actual := <-probe.mtu:
			if actual != mtu {
				t.Fatalf("writer MTU %d, want %d", actual, mtu)
			}
		case <-time.After(time.Second):
			t.Fatal("missing routed stream")
		}
		if err := testutil.Ping(c); err != nil {
			t.Fatal(err)
		}
	}
	data := make([]byte, 1<<20+7)
	for i := range data {
		data[i] = byte(i * 13)
	}
	exchange(dst, 65535, data)
	exchange(testutil.Echo(t), 0, []byte("direct"))
	stats := service.FromContext[adapter.V2RayServer](e.ctx).StatsService().(*v2rayapi.StatsService)
	reply, err := stats.QueryStats(e.ctx, &v2rayapi.QueryStatsRequest{Patterns: []string{"outbound>>>ss>>>traffic>>>downlink"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Stat) != 1 || reply.Stat[0].Value != int64(len(data)+4) {
		t.Fatalf("downlink statistics %v", reply.Stat)
	}
}
