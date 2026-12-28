package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/gofiber/fiber/v2"

	"github.com/YIDTech/yuyuid-core/config"
	"github.com/YIDTech/yuyuid-core/platform/keycloak"
	"github.com/YIDTech/yuyuid-core/utils/response"
)

func permCfg() *config.Config {
	cfg := keycloakCfg()
	cfg.Keycloak.ResourceClient = "invitation-api"
	return cfg
}

func TestRequirePermission(t *testing.T) {
	v := stubVerifier{
		"reader": keycloak.VerifiedClaims{Sub: "u1", ResourceRoles: map[string][]string{"invitation-api": {"invitation.read"}}},
		"both":   keycloak.VerifiedClaims{Sub: "u2", ResourceRoles: map[string][]string{"invitation-api": {"invitation.read", "invitation.delete"}}},
		"other":  keycloak.VerifiedClaims{Sub: "u3", ResourceRoles: map[string][]string{"other-api": {"invitation.read"}}},
		"none":   keycloak.VerifiedClaims{Sub: "u4"},
	}
	app := newTestApp()
	ok := func(c *fiber.Ctx) error { return response.OK(c, response.Schema{Message: "general.success"}, nil) }
	app.Get("/read", RequireAuth(permCfg(), nil, v), RequirePermission("invitation.read"), ok)
	app.Get("/delete", RequireAuth(permCfg(), nil, v), RequirePermission("invitation.read", "invitation.delete"), ok)
	app.Get("/noauth", RequirePermission("invitation.read"), ok)

	cases := []struct {
		path, token string
		status      int
	}{
		{"/read", "reader", 200},
		{"/delete", "reader", 403},
		{"/delete", "both", 200},
		{"/read", "other", 403},
		{"/read", "none", 403},
	}
	for _, tc := range cases {
		status, env := do(t, app, tc.path, map[string]string{"Authorization": "Bearer " + tc.token})
		if status != tc.status {
			t.Fatalf("%s as %s: got %d, want %d", tc.path, tc.token, status, tc.status)
		}
		if status == 403 && (env.Schema.Code != response.CodeForbidden || env.Schema.Message == "") {
			t.Fatalf("%s as %s: forbidden envelope = %+v", tc.path, tc.token, env.Schema)
		}
	}
	if status, _ := do(t, app, "/noauth", nil); status != 401 {
		t.Fatalf("without RequireAuth: got %d, want 401", status)
	}
}

func TestRequireAnyPermissionAndHasAnyPermission(t *testing.T) {
	v := stubVerifier{
		"billing": keycloak.VerifiedClaims{Sub: "u1", ResourceRoles: map[string][]string{"invitation-api": {"bo.billing.read"}}},
		"voucher": keycloak.VerifiedClaims{Sub: "u2", ResourceRoles: map[string][]string{"invitation-api": {"bo.voucher.manage"}}},
		"other":   keycloak.VerifiedClaims{Sub: "u3", ResourceRoles: map[string][]string{"invitation-api": {"bo.user.read"}}},
		"none":    keycloak.VerifiedClaims{Sub: "u4"},
	}
	app := newTestApp()
	ok := func(c *fiber.Ctx) error {
		if !HasAnyPermission(c, "bo.billing.read", "bo.voucher.manage") {
			t.Fatal("HasAnyPermission should be true inside guarded handler")
		}
		return response.OK(c, response.Schema{Message: "general.success"}, nil)
	}
	app.Get("/vouchers", RequireAuth(permCfg(), nil, v), RequireAnyPermission("bo.billing.read", "bo.voucher.manage"), ok)
	app.Get("/open", RequireAuth(permCfg(), nil, v), RequireAnyPermission(), func(c *fiber.Ctx) error {
		return c.SendStatus(204)
	})
	app.Get("/noauth", RequireAnyPermission("bo.billing.read"), ok)

	for _, tc := range []struct {
		path, token string
		status      int
	}{
		{"/vouchers", "billing", 200},
		{"/vouchers", "voucher", 200},
		{"/vouchers", "other", 403},
		{"/vouchers", "none", 403},
		{"/open", "none", 204},
	} {
		status, env := do(t, app, tc.path, map[string]string{"Authorization": "Bearer " + tc.token})
		if status != tc.status {
			t.Fatalf("%s as %s: got %d, want %d", tc.path, tc.token, status, tc.status)
		}
		if status == 403 && env.Schema.Code != response.CodeForbidden {
			t.Fatalf("%s as %s: code = %q, want %q", tc.path, tc.token, env.Schema.Code, response.CodeForbidden)
		}
	}
	if status, _ := do(t, app, "/noauth", nil); status != 401 {
		t.Fatalf("without RequireAuth: got %d, want 401", status)
	}
}

func TestPermissionsIgnoredWithoutResourceClient(t *testing.T) {
	v := stubVerifier{"t": keycloak.VerifiedClaims{Sub: "u1", ResourceRoles: map[string][]string{"invitation-api": {"invitation.read"}}}}
	app := newTestApp()
	app.Get("/", RequireAuth(keycloakCfg(), nil, v), func(c *fiber.Ctx) error {
		if HasPermission(c, "invitation.read") || len(User(c).Permissions) != 0 {
			t.Fatalf("permissions leaked without ResourceClient: %v", User(c).Permissions)
		}
		return c.SendStatus(204)
	})
	if status, _ := do(t, app, "/", map[string]string{"Authorization": "Bearer t"}); status != 204 {
		t.Fatalf("status = %d", status)
	}
}

func TestHasPermission(t *testing.T) {
	v := stubVerifier{"t": keycloak.VerifiedClaims{Sub: "u1", ResourceRoles: map[string][]string{"invitation-api": {"billing.manage"}}}}
	app := newTestApp()
	app.Get("/", RequireAuth(permCfg(), nil, v), func(c *fiber.Ctx) error {
		if !HasPermission(c, "billing.manage") || HasPermission(c, "billing.read") {
			t.Fatal("HasPermission mismatch")
		}
		return c.SendStatus(204)
	})
	app.Get("/anon", func(c *fiber.Ctx) error {
		if HasPermission(c, "billing.manage") {
			t.Fatal("anonymous caller has permission")
		}
		return c.SendStatus(204)
	})
	do(t, app, "/", map[string]string{"Authorization": "Bearer t"})
	do(t, app, "/anon", nil)
}

func TestDevModePermissions(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			Mode:               config.AuthModeDev,
			DevUserID:          "usr_001",
			DevUserPermissions: []string{"invitation.read", "guest.read"},
		},
		Keycloak: config.KeycloakConfig{ResourceClient: "invitation-api"},
	}
	withAccess := "eyJhbGciOiJSUzI1NiJ9." + b64(`{"sub":"kc-1","resource_access":{"invitation-api":{"roles":["checkin.scan"]}}}`) + ".sig"
	withoutAccess := "eyJhbGciOiJSUzI1NiJ9." + b64(`{"sub":"kc-2"}`) + ".sig"

	app := newTestApp()
	app.Get("/", func(c *fiber.Ctx) error { return c.JSON(authenticateDev(c, cfg)) })

	for _, tc := range []struct {
		name string
		auth string
		want []string
	}{
		{"token claims win", "Bearer " + withAccess, []string{"checkin.scan"}},
		{"fallback when token has none", "Bearer " + withoutAccess, []string{"invitation.read", "guest.read"}},
		{"fallback without token", "", []string{"invitation.read", "guest.read"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			resp, _ := app.Test(req)
			var p Principal
			_ = json.NewDecoder(resp.Body).Decode(&p)
			if !slices.Equal(p.Permissions, tc.want) {
				t.Fatalf("permissions = %v, want %v", p.Permissions, tc.want)
			}
		})
	}
}
