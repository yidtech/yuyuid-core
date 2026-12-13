package server

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/YIDTech/yuyuid-core/config"
)

func TestCORSPreflightAllowsStandardAndExtraHeaders(t *testing.T) {
	cfg := &config.Config{
		App: config.AppConfig{
			Name:             "test-service",
			Env:              "development",
			CORSAllowOrigins: "http://localhost:4001",
		},
		Auth: config.AuthConfig{Mode: config.AuthModeDev},
	}

	app, err := NewAppWithOptions(cfg, slog.Default(), nil, nil, WithCORSAllowHeaders("x-custom-header"))
	if err != nil {
		t.Fatalf("NewAppWithOptions: %v", err)
	}

	req := httptest.NewRequest(http.MethodOptions, "/api/v1/user/profile", nil)
	req.Header.Set("Origin", "http://localhost:4001")
	req.Header.Set("Access-Control-Request-Method", http.MethodGet)
	req.Header.Set("Access-Control-Request-Headers", "authorization,x-state,x-workspace-id,idempotency-key,x-custom-header")

	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test: %v", err)
	}
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}
	allowHeaders := strings.ToLower(resp.Header.Get("Access-Control-Allow-Headers"))
	for _, want := range []string{"x-workspace-id", "idempotency-key", "x-state", "authorization", "x-custom-header"} {
		if !strings.Contains(allowHeaders, want) {
			t.Fatalf("Access-Control-Allow-Headers = %q, missing %q", allowHeaders, want)
		}
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "http://localhost:4001" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want http://localhost:4001", got)
	}
}
