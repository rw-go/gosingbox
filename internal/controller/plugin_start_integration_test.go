//go:build with_v2ray_api && with_clash_api

package controller

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rwnode/rwnode-gosingbox/internal/app"
	"github.com/rwnode/rwnode-gosingbox/internal/nftables"
	"github.com/rwnode/rwnode-gosingbox/internal/testutil"
)

func TestPluginPostStartFollowsCoreLifecycle(t *testing.T) {
	h := newNativeHarness(t, app.WithNftablesOptions(nftables.WithCommandRunner(func(...string) ([]byte, error) { return nil, nil })))
	NewPlugin(h.app, slog.New(slog.NewTextHandler(io.Discard, nil))).Router(h.mux)
	events := make(chan int, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Event    string
			Metadata struct{ ID int }
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Event != "service.core_started" {
			t.Errorf("unexpected event %q, err=%v", body.Event, err)
		}
		events <- body.Metadata.ID
	}))
	defer srv.Close()
	syncPlugin := func(body any, accepted bool) {
		t.Helper()
		rr := h.call(http.MethodPost, "/node/plugin/sync", body)
		var result struct{ Response struct{ Accepted *bool } }
		if err := json.Unmarshal(rr.Body.Bytes(), &result); err != nil || result.Response.Accepted == nil || *result.Response.Accepted != accepted {
			t.Fatalf("plugin sync: %s", rr.Body.String())
		}
	}
	start := func(id int, force bool, expectEvent bool) {
		t.Helper()
		rr := h.call(http.MethodPost, "/node/xray/start", map[string]any{
			"xrayConfig": h.config,
			"coreType":   "singbox",
			"internals":  map[string]any{"forceRestart": force, "metadata": map[string]any{"id": id}},
		})
		var result struct {
			Response struct {
				IsStarted       bool
				NodeInformation struct{ Version string }
			}
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &result); err != nil || !result.Response.IsStarted || result.Response.NodeInformation.Version != app.PackageVersion {
			t.Fatalf("start %d: %s", id, rr.Body.String())
		}
		timeout := 150 * time.Millisecond
		if expectEvent {
			timeout = 3 * time.Second
		}
		select {
		case got := <-events:
			if !expectEvent || got != id {
				t.Fatalf("unexpected callback id=%d on request %d", got, id)
			}
		case <-time.After(timeout):
			if expectEvent {
				t.Fatalf("missing callback for request %d", id)
			}
		}
	}
	syncPlugin(map[string]any{"plugin": map[string]any{
		"uuid": "00000000-0000-4000-8000-000000000001", "name": "test",
		"config": map[string]any{"postStart": map[string]any{
			"enabled": true, "webhook": map[string]any{"enabled": true, "url": srv.URL},
		}},
	}}, true)
	start(1, false, true)
	client := testutil.NewClient(t, h.port, testutil.UUID1)
	conn, err := client.Open(testutil.Echo(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = testutil.Ping(conn); err != nil {
		t.Fatal(err)
	}
	start(2, false, false)
	nativeInbound(h.config)["users"] = []any{map[string]any{"name": "1", "password": testutil.UUID1}}
	start(3, false, false)
	if err = testutil.Ping(conn); err != nil {
		t.Fatal(err)
	}
	syncPlugin(map[string]any{}, false)
	start(4, true, true)
	syncPlugin(map[string]any{"plugin": nil}, true)
	if !h.engine.IsRunning() {
		t.Fatal("plugin reset interrupted the data plane")
	}
	start(5, true, false)
	start(6, true, false)
	syncPlugin(map[string]any{"plugin": nil}, false)
}
