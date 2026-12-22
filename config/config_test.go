package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestValidate(t *testing.T) {
	kc := func(mut func(*Config)) *Config {
		c := &Config{
			App:  AppConfig{Env: "development"},
			Auth: AuthConfig{Mode: AuthModeKeycloak},
			Keycloak: KeycloakConfig{
				IssuerURL:    "http://localhost:8080/realms/yuyuid",
				JWKSURL:      "http://keycloak:8080/realms/yuyuid/protocol/openid-connect/certs",
				ClientID:     "app-web",
				JWKSCacheTTL: time.Hour,
			},
		}
		if mut != nil {
			mut(c)
		}
		return c
	}

	cases := map[string]struct {
		cfg     *Config
		wantErr bool
	}{
		"keycloak ok":             {kc(nil), false},
		"keycloak in production":  {kc(func(c *Config) { c.App.Env = "production" }), false},
		"keycloak missing issuer": {kc(func(c *Config) { c.Keycloak.IssuerURL = "" }), true},
		"keycloak missing jwks":   {kc(func(c *Config) { c.Keycloak.JWKSURL = "" }), true},
		"keycloak missing client": {kc(func(c *Config) { c.Keycloak.ClientID = "" }), true},
		"keycloak bad ttl":        {kc(func(c *Config) { c.Keycloak.JWKSCacheTTL = 0 }), true},
		"dev in development":      {&Config{App: AppConfig{Env: "development"}, Auth: AuthConfig{Mode: AuthModeDev}}, false},
		"dev in production":       {&Config{App: AppConfig{Env: "production"}, Auth: AuthConfig{Mode: AuthModeDev}}, true},
		"removed iam mode":        {&Config{App: AppConfig{Env: "development"}, Auth: AuthConfig{Mode: "iam"}}, true},
		"empty mode":              {&Config{App: AppConfig{Env: "development"}, Auth: AuthConfig{Mode: ""}}, true},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if err := tc.cfg.Validate(); (err != nil) != tc.wantErr {
				t.Fatalf("Validate() err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestValidateAccountFlows(t *testing.T) {
	full := func() Config {
		return Config{
			App:  AppConfig{Env: "development"},
			Auth: AuthConfig{Mode: AuthModeKeycloak},
			Keycloak: KeycloakConfig{
				IssuerURL:           "http://localhost:8080/realms/yuyuid",
				JWKSURL:             "http://kc/certs",
				ClientID:            "app-web",
				JWKSCacheTTL:        time.Hour,
				AccountFlowsEnabled: true,
				AdminURL:            "http://127.0.0.1:8080",
				Realm:               "yuyuid",
				AdminClientID:       "app-admin",
				AdminClientSecret:   "x",
				AppPublicURL:        "http://localhost:3000",
			},
			SMTP: SMTPConfig{
				Host: "127.0.0.1",
				Port: "1025",
				From: "no-reply@example.local",
			},
		}
	}

	c := full()
	if err := c.Validate(); err != nil {
		t.Fatalf("complete config: %v", err)
	}

	c = full()
	c.Keycloak.AdminClientSecret, c.SMTP.Host = "", ""
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "KEYCLOAK_ADMIN_CLIENT_SECRET, SMTP_HOST") {
		t.Fatalf("missing env must be listed, got %v", err)
	}

	c = full()
	c.Auth.Mode = AuthModeDev
	if err := c.Validate(); err == nil {
		t.Fatal("account flows need AUTH_MODE=keycloak")
	}

	c = full()
	c.App.Env = "production"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "SMTP_REQUIRE_TLS") {
		t.Fatalf("production needs TLS, got %v", err)
	}

	c = full()
	c.Keycloak.AccountFlowsEnabled = false
	c.SMTP.Host = ""
	if err := c.Validate(); err != nil {
		t.Fatalf("disabled flows need nothing: %v", err)
	}
}

func TestLoadWithOptions(t *testing.T) {
	t.Setenv("APP_NAME", "")
	t.Setenv("DB_NAME", "")

	cfg, err := LoadWithOptions(
		WithDefaultAppName("orders-service"),
		WithDefaultDBName("orders_db"),
	)
	if err != nil {
		t.Fatalf("LoadWithOptions: %v", err)
	}
	if cfg.App.Name != "orders-service" || cfg.DB.Name != "orders_db" {
		t.Fatalf("unexpected defaults: app=%q db=%q", cfg.App.Name, cfg.DB.Name)
	}

	_, err = LoadWithOptions(WithCustomValidator(func(*Config) error {
		return errors.New("custom project check failed")
	}))
	if err == nil || !strings.Contains(err.Error(), "custom project check failed") {
		t.Fatalf("expected custom validator error, got %v", err)
	}
}

func TestKeycloakAdminConfigured(t *testing.T) {
	full := KeycloakConfig{
		AdminURL:          "http://127.0.0.1:8080",
		Realm:             "yuyuid",
		AdminClientID:     "invitation-admin",
		AdminClientSecret: "secret",
	}
	if !full.AdminConfigured() {
		t.Fatal("expected AdminConfigured() == true when all 4 fields are set")
	}
	missingSecret := full
	missingSecret.AdminClientSecret = ""
	if missingSecret.AdminConfigured() {
		t.Fatal("expected AdminConfigured() == false when secret is empty")
	}
	empty := KeycloakConfig{}
	if empty.AdminConfigured() {
		t.Fatal("expected AdminConfigured() == false for empty config")
	}
}
