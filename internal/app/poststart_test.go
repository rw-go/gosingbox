package app

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rwnode/rwnode-gosingbox/internal/nftables"
	"github.com/rwnode/rwnode-gosingbox/internal/singbox"
)

func newTestApp(opts ...Option) *App {
	return New(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		singbox.NewEngine(singbox.Options{}),
		nil,
		0,
		false,
		opts...,
	)
}

func TestSyncPluginsCachesPostStartWebhook(t *testing.T) {
	a := newTestApp()
	a.SyncPlugins(PluginSpec{PostStart: &PostStartSpec{
		Enabled: true,
		Webhook: &PostStartWebhookSpec{Enabled: true, URL: "http://example.test/hook"},
	}})
	a.pluginMu.RLock()
	webhook := a.postWebhook
	a.pluginMu.RUnlock()
	if webhook == nil || !webhook.Enabled || webhook.URL != "http://example.test/hook" {
		t.Fatalf("postStart webhook not cached: %#v", webhook)
	}

	a.SyncPlugins(PluginSpec{PostStart: &PostStartSpec{Enabled: false}})
	a.pluginMu.RLock()
	webhook = a.postWebhook
	a.pluginMu.RUnlock()
	if webhook != nil {
		t.Fatalf("disabled postStart must clear the webhook: %#v", webhook)
	}
}

func TestRunPostStartSendsCoreStartedWebhook(t *testing.T) {
	received := make(chan map[string]any, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode webhook body: %v", err)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("content-type = %q", r.Header.Get("Content-Type"))
		}
		received <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	a := newTestApp()
	a.SyncPlugins(PluginSpec{PostStart: &PostStartSpec{
		Enabled: true,
		Webhook: &PostStartWebhookSpec{Enabled: true, URL: server.URL},
	}})

	a.RunPostStart(json.RawMessage(`{"name":"node-1","uuid":"abc","id":7,"tags":["a"],"countryCode":"HK"}`))

	select {
	case body := <-received:
		if body["scope"] != "service" || body["event"] != "service.core_started" {
			t.Fatalf("unexpected payload: %#v", body)
		}
		if body["timestamp"] == "" {
			t.Fatal("missing timestamp")
		}
		metadata, ok := body["metadata"].(map[string]any)
		if !ok || metadata["name"] != "node-1" || metadata["uuid"] != "abc" {
			t.Fatalf("metadata not forwarded: %#v", body["metadata"])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("webhook was not delivered")
	}
}

func TestRunPostStartSkipsWhenDisabled(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	a := newTestApp()
	a.RunPostStart(nil)
	a.SyncPlugins(PluginSpec{})
	a.RunPostStart(json.RawMessage(`{}`))
	a.SyncPlugins(PluginSpec{PostStart: &PostStartSpec{
		Enabled: true,
		Webhook: &PostStartWebhookSpec{Enabled: false, URL: server.URL},
	}})
	a.RunPostStart(json.RawMessage(`{}`))

	time.Sleep(100 * time.Millisecond)
	if called {
		t.Fatal("webhook must not fire when disabled")
	}
}

func TestResetPluginsClearsCachedEffectsEvenOnFirewallFailure(t *testing.T) {
	fail := false
	a := newTestApp(WithNftablesOptions(nftables.WithCommandRunner(func(args ...string) ([]byte, error) {
		if fail {
			return nil, errors.New("nft failed")
		}
		return nil, nil
	})))
	t.Cleanup(a.Stop)
	const ip = "192.0.2.12"
	config := PluginSpec{
		PreStart:       &PreStartSpec{Enabled: true, CleanupSockets: &CleanupSocketsSpec{Enabled: true}},
		PostStart:      &PostStartSpec{Enabled: true, Webhook: &PostStartWebhookSpec{Enabled: true, URL: "http://example.test/hook"}},
		ConnectionDrop: &ConnectionDropSpec{Enabled: true, WhitelistIPs: []string{ip}},
	}
	if a.ResetPlugins() {
		t.Fatal("empty reset accepted without active plugin")
	}
	if !a.SyncPlugins(config) || !a.isIgnoredIP(ip) || a.preCleanup == nil || a.postWebhook == nil {
		t.Fatal("plugin was not applied")
	}
	fail = true
	if a.ResetPlugins() {
		t.Fatal("firewall failure reported as success")
	}
	if a.preCleanup != nil || a.postWebhook != nil || a.isIgnoredIP(ip) || !a.isIgnoredIP("127.0.0.1") {
		t.Fatal("incorrect state after failed cleanup")
	}
	fail = false
	if !a.ResetPlugins() || a.ResetPlugins() {
		t.Fatal("expected one successful cleanup retry")
	}
	if !a.SyncPlugins(config) || !a.ResetPlugins() || a.preCleanup != nil || a.postWebhook != nil || a.isIgnoredIP(ip) {
		t.Fatal("re-enable/reset failed")
	}
}
