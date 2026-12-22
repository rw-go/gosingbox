//go:build with_v2ray_api && with_clash_api

package controller

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/rwnode/rwnode-gosingbox/internal/app"
	"github.com/rwnode/rwnode-gosingbox/internal/nftables"
)

func TestPanelVersions(t *testing.T) {
	h := newNativeHarness(t, app.WithNftablesOptions(nftables.WithCommandRunner(func(...string) ([]byte, error) { return nil, nil })))
	// The panel runs semver.lt on health.nodeVersion and caches the separate
	// start.nodeInformation.version for its dashboard, even on a hot refresh.
	for i := 0; i < 2; i++ {
		start := h.call(http.MethodPost, "/node/xray/start", map[string]any{
			"coreType": "singbox", "xrayConfig": h.config, "internals": map[string]any{},
		})
		var result struct {
			Response struct {
				IsStarted       bool
				Version         string
				NodeInformation struct{ Version string }
			}
		}
		if err := json.Unmarshal(start.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		s := result.Response
		if !s.IsStarted || s.NodeInformation.Version != app.PackageVersion || s.Version != h.engine.Version() {
			t.Fatalf("unexpected start response: %s", start.Body.String())
		}

		health := h.call(http.MethodGet, "/node/xray/healthcheck", nil)
		var status struct {
			Response struct{ NodeVersion, XrayVersion string }
		}
		if err := json.Unmarshal(health.Body.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
		if status.Response.NodeVersion != app.NodeVersion || status.Response.NodeVersion == s.NodeInformation.Version || status.Response.XrayVersion != s.Version {
			t.Fatalf("unexpected health response: %s", health.Body.String())
		}
	}
}
