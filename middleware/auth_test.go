package middleware

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
	"gorm.io/gorm"

	"github.com/YIDTech/yuyuid-core/config"
	"github.com/YIDTech/yuyuid-core/platform/keycloak"
	"github.com/YIDTech/yuyuid-core/utils/response"
)

type stubVerifier map[string]any

func (s stubVerifier) Verify(_ context.Context, raw string) (keycloak.VerifiedClaims, error) {
	switch v := s[raw].(type) {
	case keycloak.VerifiedClaims:
		return v, nil
	case error:
		return keycloak.VerifiedClaims{}, v
	}
	return keycloak.VerifiedClaims{}, fmt.Errorf("%w: unknown", keycloak.ErrTokenInvalid)
}

type envelope struct {
	Schema struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"schema"`
	Data json.RawMessage `json:"data"`
}

func do(t *testing.T, app *fiber.App, path string, headers map[string]string) (int, envelope) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var env envelope
	_ = json.Unmarshal(body, &env)
	return resp.StatusCode, env
}

func keycloakCfg() *config.Config {
	return &config.Config{
		App:  config.AppConfig{Env: "development"},
		Auth: config.AuthConfig{Mode: config.AuthModeKeycloak},
	}
}

func newTestApp() *fiber.App {
	return fiber.New(fiber.Config{ErrorHandler: response.ErrorHandler})
}

func TestKeycloakModeFailures(t *testing.T) {
	v := stubVerifier{
		"expired": fmt.Errorf("%w: expired", keycloak.ErrTokenExpired),
		"invalid": fmt.Errorf("%w: wrong_issuer", keycloak.ErrTokenInvalid),
		"nokeys":  fmt.Errorf("%w: jwks_fetch_failed", keycloak.ErrJWKSUnavailable),
	}
	app := newTestApp()
	app.Get("/me", RequireAuth(keycloakCfg(), nil, v), func(c *fiber.Ctx) error {
		return c.SendString(User(c).UserID)
	})

	cases := []struct {
		name    string
		headers map[string]string
		status  int
		code    string
	}{
		{"no header", nil, 401, response.CodeUnauthorized},
		{"x-user-id without token is not trusted", map[string]string{"x-user-id": "usr_001"}, 401, response.CodeUnauthorized},
		{"basic auth", map[string]string{"Authorization": "Basic abc"}, 401, response.CodeUnauthorized},
		{"expired", map[string]string{"Authorization": "Bearer expired"}, 401, response.CodeTokenExpired},
		{"invalid", map[string]string{"Authorization": "Bearer invalid"}, 401, response.CodeUnauthorized},
		{"jwks unavailable", map[string]string{"Authorization": "Bearer nokeys"}, 503, response.CodeGeneral},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, env := do(t, app, "/me", tc.headers)
			if status != tc.status || env.Schema.Code != tc.code {
				t.Fatalf("got %d %s, want %d %s", status, env.Schema.Code, tc.status, tc.code)
			}
		})
	}
}

func TestKeycloakModeWithoutVerifier(t *testing.T) {
	app := newTestApp()
	app.Get("/me", RequireAuth(keycloakCfg(), nil, nil), func(c *fiber.Ctx) error { return nil })
	if status, _ := do(t, app, "/me", map[string]string{"Authorization": "Bearer x"}); status != 503 {
		t.Fatalf("status = %d, want 503", status)
	}
}

func TestRequireRoles(t *testing.T) {
	v := stubVerifier{
		"user": keycloak.VerifiedClaims{Sub: "u1", Roles: []string{"member"}},
		"adm":  keycloak.VerifiedClaims{Sub: "u2", Roles: []string{"admin"}},
	}
	app := newTestApp()
	app.Get("/admin", RequireAuth(keycloakCfg(), nil, v), RequireRoles("admin"), func(c *fiber.Ctx) error {
		return response.OK(c, response.Schema{Message: "general.success"}, nil)
	})

	if status, env := do(t, app, "/admin", map[string]string{"Authorization": "Bearer user"}); status != 403 || env.Schema.Code != response.CodeForbidden {
		t.Fatalf("member got %d %s, want 403 %s", status, env.Schema.Code, response.CodeForbidden)
	}
	if status, _ := do(t, app, "/admin", map[string]string{"Authorization": "Bearer adm"}); status != 200 {
		t.Fatalf("admin got %d, want 200", status)
	}
}

func TestDevModeReadsKeycloakClaims(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			Mode:         config.AuthModeDev,
			DevUserID:    "usr_001",
			DevUserName:  "Dev",
			DevUserRoles: []string{"admin"},
		},
	}
	payload := `{"sub":"kc-sub-1","name":"","preferred_username":"dev","email":"dev@example.test","realm_access":{"roles":["editor"]}}`
	raw := "eyJhbGciOiJSUzI1NiJ9." + b64(payload) + ".sig"

	app := newTestApp()
	app.Get("/", func(c *fiber.Ctx) error {
		return c.JSON(authenticateDev(c, cfg))
	})

	for _, tc := range []struct {
		headers map[string]string
		wantID  string
	}{
		{map[string]string{"Authorization": "Bearer " + raw}, "kc-sub-1"},
		{map[string]string{"Authorization": "Bearer " + raw, "x-user-id": "usr_x"}, "usr_x"},
		{nil, "usr_001"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		resp, _ := app.Test(req)
		var p Principal
		_ = json.NewDecoder(resp.Body).Decode(&p)
		if p.UserID != tc.wantID {
			t.Fatalf("dev user ID = %q, want %q", p.UserID, tc.wantID)
		}
	}
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestRequireAuthWithUserValidator(t *testing.T) {
	v := stubVerifier{
		"active":    keycloak.VerifiedClaims{Sub: "u-active"},
		"suspended": keycloak.VerifiedClaims{Sub: "u-suspended"},
	}
	checkStatus := WithUserValidator(func(_ context.Context, _ *gorm.DB, p *Principal) error {
		if p.UserID == "u-suspended" {
			return response.Forbidden("auth.account.suspended")
		}
		return nil
	})
	app := newTestApp()
	app.Get("/me", RequireAuthWithOptions(keycloakCfg(), nil, v, checkStatus), func(c *fiber.Ctx) error {
		return response.OK(c, response.Schema{Message: "general.success"}, fiber.Map{"id": User(c).UserID})
	})

	if status, _ := do(t, app, "/me", map[string]string{"Authorization": "Bearer active"}); status != 200 {
		t.Fatalf("active user got %d, want 200", status)
	}
	if status, env := do(t, app, "/me", map[string]string{"Authorization": "Bearer suspended"}); status != 403 || env.Schema.Code != response.CodeForbidden {
		t.Fatalf("suspended user got %d %s, want 403 %s", status, env.Schema.Code, response.CodeForbidden)
	}
}
