package config

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/joho/godotenv"

	"github.com/YIDTech/yuyuid-core/utils"
)

const (
	AuthModeDev      = "dev"
	AuthModeKeycloak = "keycloak"
)

type Config struct {
	App      AppConfig
	DB       DBConfig
	Redis    RedisConfig
	Auth     AuthConfig
	Keycloak KeycloakConfig
	SMTP     SMTPConfig
}

type AppConfig struct {
	Name             string
	Env              string
	Port             string
	URL              string
	CORSAllowOrigins string
}

type DBConfig struct {
	Host     string
	Port     string
	User     string
	Password string
	Name     string
	SSLMode  string
}

type RedisConfig struct {
	Host     string
	Port     string
	Password string
	DB       int
}

type AuthConfig struct {
	Mode         string
	DevUserID    string
	DevUserName  string
	DevUserEmail string
	DevUserRoles []string
	// DevUserPermissions are the client-role permissions given to the dev principal when the
	// request carries none (env DEV_USER_PERMISSIONS, comma separated). Dev mode only.
	DevUserPermissions []string
}

type KeycloakConfig struct {
	IssuerURL string
	JWKSURL   string
	ClientID  string
	// AllowedClientIDs: extra accepted azp values (KEYCLOAK_ALLOWED_CLIENTS, csv).
	AllowedClientIDs    []string
	Audience            string
	JWKSCacheTTL        time.Duration
	AccountFlowsEnabled bool
	AdminURL            string
	Realm               string
	AdminClientID       string
	AdminClientSecret   string
	AppPublicURL        string
	// ResourceClient is the Keycloak client whose client roles are the caller's permissions
	// (resource_access[ResourceClient].roles, env KEYCLOAK_RESOURCE_CLIENT). Empty = none.
	ResourceClient string
}

type SMTPConfig struct {
	Host       string
	Port       string
	Username   string
	Password   string
	From       string
	RequireTLS bool
}

// Option customizes core config defaults or adds project-level validation.
type Option func(*loadOptions)

type loadOptions struct {
	defaultAppName string
	defaultDBName  string
	validators     []func(*Config) error
}

// WithDefaultAppName overrides the fallback APP_NAME when unset in env.
func WithDefaultAppName(name string) Option {
	return func(o *loadOptions) {
		if strings.TrimSpace(name) != "" {
			o.defaultAppName = strings.TrimSpace(name)
		}
	}
}

// WithDefaultDBName overrides the fallback DB_NAME when unset in env.
func WithDefaultDBName(name string) Option {
	return func(o *loadOptions) {
		if strings.TrimSpace(name) != "" {
			o.defaultDBName = strings.TrimSpace(name)
		}
	}
}

// WithCustomValidator appends project-level validation executed after core Validate().
func WithCustomValidator(fn func(*Config) error) Option {
	return func(o *loadOptions) {
		if fn != nil {
			o.validators = append(o.validators, fn)
		}
	}
}

// LoadDotEnv loads a .env file if present, ignoring missing-file errors.
func LoadDotEnv() {
	_ = godotenv.Load()
}

func Load() (*Config, error) {
	return LoadWithOptions()
}

// LoadWithOptions loads core configuration with optional project defaults and validators.
func LoadWithOptions(opts ...Option) (*Config, error) {
	LoadDotEnv()

	lo := loadOptions{
		defaultAppName: "boilerplate-service-go",
		defaultDBName:  "boilerplate_go",
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&lo)
		}
	}

	cfg := &Config{
		App: AppConfig{
			Name:             utils.GetEnv("APP_NAME", lo.defaultAppName),
			Env:              utils.GetEnv("APP_ENV", "development"),
			Port:             utils.GetEnv("PORT", "8080"),
			URL:              strings.TrimRight(utils.GetEnv("APP_URL", "http://localhost:8080"), "/"),
			CORSAllowOrigins: utils.GetEnv("CORS_ALLOW_ORIGINS", "http://localhost:3000"),
		},
		DB: DBConfig{
			Host:     utils.GetEnv("DB_HOST", "127.0.0.1"),
			Port:     utils.GetEnv("DB_PORT", "5432"),
			User:     utils.GetEnv("DB_USER", "postgres"),
			Password: utils.GetEnvRaw("DB_PASSWORD", "postgres"),
			Name:     utils.GetEnv("DB_NAME", lo.defaultDBName),
			SSLMode:  utils.GetEnv("DB_SSLMODE", "disable"),
		},
		Redis: RedisConfig{
			Host:     utils.GetEnvRaw("REDIS_HOST", "127.0.0.1"),
			Port:     utils.GetEnv("REDIS_PORT", "6379"),
			Password: utils.GetEnvRaw("REDIS_PASSWORD", ""),
			DB:       utils.GetEnvInt("REDIS_DB", 0),
		},
		Auth: AuthConfig{
			Mode:               strings.ToLower(strings.TrimSpace(utils.GetEnv("AUTH_MODE", AuthModeDev))),
			DevUserID:          utils.GetEnv("DEV_USER_ID", "usr_001"),
			DevUserName:        utils.GetEnv("DEV_USER_NAME", "Developer"),
			DevUserEmail:       utils.GetEnv("DEV_USER_EMAIL", "dev@example.test"),
			DevUserRoles:       splitCSV(utils.GetEnvRaw("DEV_USER_ROLES", "admin")),
			DevUserPermissions: splitCSV(utils.GetEnvRaw("DEV_USER_PERMISSIONS", "")),
		},
		Keycloak: KeycloakConfig{
			IssuerURL:           strings.TrimRight(strings.TrimSpace(utils.GetEnvRaw("KEYCLOAK_ISSUER_URL", "")), "/"),
			JWKSURL:             strings.TrimSpace(utils.GetEnvRaw("KEYCLOAK_JWKS_URL", "")),
			ClientID:            strings.TrimSpace(utils.GetEnvRaw("KEYCLOAK_CLIENT_ID", "")),
			AllowedClientIDs:    splitCSV(utils.GetEnvRaw("KEYCLOAK_ALLOWED_CLIENTS", "")),
			Audience:            strings.TrimSpace(utils.GetEnvRaw("KEYCLOAK_AUDIENCE", "")),
			JWKSCacheTTL:        time.Duration(utils.GetEnvInt("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", 3600)) * time.Second,
			AccountFlowsEnabled: utils.GetEnvBool("ACCOUNT_FLOWS_ENABLED", false),
			AdminURL:            strings.TrimRight(strings.TrimSpace(utils.GetEnvRaw("KEYCLOAK_ADMIN_URL", "")), "/"),
			Realm:               strings.TrimSpace(utils.GetEnvRaw("KEYCLOAK_REALM", "")),
			AdminClientID:       strings.TrimSpace(utils.GetEnvRaw("KEYCLOAK_ADMIN_CLIENT_ID", "")),
			AdminClientSecret:   utils.GetEnvRaw("KEYCLOAK_ADMIN_CLIENT_SECRET", ""),
			AppPublicURL:        strings.TrimRight(strings.TrimSpace(utils.GetEnvRaw("APP_PUBLIC_URL", "")), "/"),
			ResourceClient:      strings.TrimSpace(utils.GetEnvRaw("KEYCLOAK_RESOURCE_CLIENT", "")),
		},
		SMTP: SMTPConfig{
			Host:       strings.TrimSpace(utils.GetEnvRaw("SMTP_HOST", "")),
			Port:       strings.TrimSpace(utils.GetEnv("SMTP_PORT", "1025")),
			Username:   utils.GetEnvRaw("SMTP_USERNAME", ""),
			Password:   utils.GetEnvRaw("SMTP_PASSWORD", ""),
			From:       strings.TrimSpace(utils.GetEnvRaw("SMTP_FROM", "")),
			RequireTLS: utils.GetEnvBool("SMTP_REQUIRE_TLS", false),
		},
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	for _, fn := range lo.validators {
		if err := fn(cfg); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// Validate fails fast on unsafe or incomplete auth configuration.
func (c *Config) Validate() error {
	switch c.Auth.Mode {
	case AuthModeKeycloak:
		var missing []string
		if c.Keycloak.IssuerURL == "" {
			missing = append(missing, "KEYCLOAK_ISSUER_URL")
		}
		if c.Keycloak.JWKSURL == "" {
			missing = append(missing, "KEYCLOAK_JWKS_URL")
		}
		if c.Keycloak.ClientID == "" {
			missing = append(missing, "KEYCLOAK_CLIENT_ID")
		}
		if len(missing) > 0 {
			return fmt.Errorf("config: AUTH_MODE=keycloak requires %s", strings.Join(missing, ", "))
		}
		if c.Keycloak.JWKSCacheTTL <= 0 {
			return errors.New("config: KEYCLOAK_JWKS_CACHE_TTL_SECONDS must be > 0")
		}
	case AuthModeDev:
		if c.App.IsProduction() {
			return errors.New("config: AUTH_MODE=dev is not allowed when APP_ENV=production")
		}
	default:
		return fmt.Errorf("config: unsupported AUTH_MODE %q (use dev or keycloak)", c.Auth.Mode)
	}

	return c.validateAccountFlows()
}

func (c *Config) validateAccountFlows() error {
	if !c.Keycloak.AccountFlowsEnabled {
		return nil
	}
	if c.Auth.Mode != AuthModeKeycloak {
		return errors.New("config: ACCOUNT_FLOWS_ENABLED=true requires AUTH_MODE=keycloak")
	}
	var missing []string
	for name, v := range map[string]string{
		"KEYCLOAK_ADMIN_URL":           c.Keycloak.AdminURL,
		"KEYCLOAK_REALM":               c.Keycloak.Realm,
		"KEYCLOAK_ADMIN_CLIENT_ID":     c.Keycloak.AdminClientID,
		"KEYCLOAK_ADMIN_CLIENT_SECRET": c.Keycloak.AdminClientSecret,
		"APP_PUBLIC_URL":               c.Keycloak.AppPublicURL,
		"SMTP_HOST":                    c.SMTP.Host,
		"SMTP_PORT":                    c.SMTP.Port,
		"SMTP_FROM":                    c.SMTP.From,
	} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("config: ACCOUNT_FLOWS_ENABLED=true requires %s", strings.Join(missing, ", "))
	}
	if c.App.IsProduction() && !c.SMTP.RequireTLS {
		return errors.New("config: SMTP_REQUIRE_TLS=true is required when APP_ENV=production")
	}
	return nil
}

func (a AppConfig) IsProduction() bool {
	return strings.EqualFold(a.Env, "production")
}

// AdminConfigured reports whether Keycloak Admin REST credentials are fully configured,
// independently of AccountFlowsEnabled (so back-office modules can use AdminClient even when
// self-service account flows are disabled).
func (k KeycloakConfig) AdminConfigured() bool {
	return k.AdminURL != "" && k.Realm != "" && k.AdminClientID != "" && k.AdminClientSecret != ""
}

func (d DBConfig) DSN() string {
	parts := []string{
		"host=" + d.Host,
		"port=" + d.Port,
		"user=" + d.User,
		"dbname=" + d.Name,
		"sslmode=" + d.SSLMode,
	}

	if d.Password != "" {
		parts = append(parts[:3], append([]string{"password=" + d.Password}, parts[3:]...)...)
	}

	return strings.Join(parts, " ")
}

func (r RedisConfig) Addr() string {
	return fmt.Sprintf("%s:%s", r.Host, r.Port)
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}
