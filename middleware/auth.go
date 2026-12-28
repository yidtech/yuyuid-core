package middleware

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"gorm.io/gorm"

	"github.com/YIDTech/yuyuid-core/config"
	"github.com/YIDTech/yuyuid-core/platform/keycloak"
	"github.com/YIDTech/yuyuid-core/utils/response"
)

// TokenVerifier verifies an access token (implemented by *keycloak.Verifier).
type TokenVerifier interface {
	Verify(ctx context.Context, rawToken string) (keycloak.VerifiedClaims, error)
}

// UserValidator runs after token verification (and ensureUser when db != nil) to enforce
// service-specific account checks (e.g. rejecting users with status = 'suspended').
// Returning a non-nil error aborts the request through Fiber's ErrorHandler.
type UserValidator func(ctx context.Context, db *gorm.DB, p *Principal) error

// AuthOption customizes RequireAuthWithOptions.
type AuthOption func(*authOptions)

type authOptions struct {
	validators []UserValidator
}

// WithUserValidator appends a custom user validator to RequireAuthWithOptions.
func WithUserValidator(fn UserValidator) AuthOption {
	return func(o *authOptions) {
		if fn != nil {
			o.validators = append(o.validators, fn)
		}
	}
}

// RequireAuth authenticates requests in "keycloak" mode (verified RS256 access
// token, identity = sub) or "dev" mode (local only). When db is non-nil, it
// ensures the user row exists in PostgreSQL and rejects soft-deleted accounts.
func RequireAuth(cfg *config.Config, db *gorm.DB, verifier TokenVerifier) fiber.Handler {
	return RequireAuthWithOptions(cfg, db, verifier)
}

// RequireAuthWithOptions is like RequireAuth but accepts optional AuthOption hooks
// (such as WithUserValidator to reject suspended accounts).
func RequireAuthWithOptions(cfg *config.Config, db *gorm.DB, verifier TokenVerifier, opts ...AuthOption) fiber.Handler {
	var ao authOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&ao)
		}
	}
	return func(c *fiber.Ctx) error {
		var principal *Principal

		if cfg.Auth.Mode == config.AuthModeKeycloak {
			if verifier == nil {
				return response.ServiceUnavailable("auth.credential.unavailable")
			}
			claims, err := verifier.Verify(c.UserContext(), extractBearer(c.Get(fiber.HeaderAuthorization)))
			if err != nil {
				return authFailure(c, err)
			}
			principal = principalFromClaims(claims, cfg.Keycloak.ResourceClient)
		} else {
			principal = authenticateDev(c, cfg)
		}

		if db != nil {
			deleted, err := ensureUser(c.UserContext(), db, principal)
			if err != nil {
				slog.Error("auth: failed to provision user", "error", err, "requestId", c.Locals("requestId"))
				return response.Internal("general.update.failure")
			}
			if deleted {
				return response.Unauthorized("auth.credential.invalid")
			}
		}

		for _, validate := range ao.validators {
			if err := validate(c.UserContext(), db, principal); err != nil {
				return err
			}
		}

		setUser(c, principal)
		return c.Next()
	}
}

// RequireRoles guards a route by Keycloak realm roles (chain it after RequireAuth).
func RequireRoles(roles ...string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		u := User(c)
		if u == nil {
			return response.Unauthorized("auth.headers.token.notfound")
		}
		if !hasAnyRole(u.Roles, roles) {
			return response.Forbidden("auth.permission.denied")
		}
		return c.Next()
	}
}

// RequirePermission guards a route by permissions (client roles of the configured resource
// client). Every key must be present. Chain it after RequireAuth.
func RequirePermission(keys ...string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		u := User(c)
		if u == nil {
			return response.Unauthorized("auth.headers.token.notfound")
		}
		for _, k := range keys {
			if !slices.Contains(u.Permissions, k) {
				return response.Forbidden("auth.permission.denied")
			}
		}
		return c.Next()
	}
}

// RequireAnyPermission guards a route by permissions where holding at least one
// of the listed keys grants access (OR semantics). Chain it after RequireAuth.
func RequireAnyPermission(keys ...string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		u := User(c)
		if u == nil {
			return response.Unauthorized("auth.headers.token.notfound")
		}
		if len(keys) == 0 || HasAnyPermission(c, keys...) {
			return c.Next()
		}
		return response.Forbidden("auth.permission.denied")
	}
}

// HasPermission reports whether the authenticated caller holds the permission key.
func HasPermission(c *fiber.Ctx, key string) bool {
	u := User(c)
	return u != nil && slices.Contains(u.Permissions, key)
}

// HasAnyPermission reports whether the authenticated caller holds at least one of the keys.
func HasAnyPermission(c *fiber.Ctx, keys ...string) bool {
	u := User(c)
	if u == nil {
		return false
	}
	for _, k := range keys {
		if slices.Contains(u.Permissions, k) {
			return true
		}
	}
	return false
}

func authFailure(c *fiber.Ctx, err error) error {
	reqID, _ := c.Locals("requestId").(string)
	switch {
	case errors.Is(err, keycloak.ErrJWKSUnavailable):
		slog.Warn("auth: signing keys unavailable", "reason", err.Error(), "requestId", reqID)
		return response.ServiceUnavailable("auth.credential.unavailable")
	case errors.Is(err, keycloak.ErrTokenExpired):
		return response.NewError(fiber.StatusUnauthorized, response.CodeTokenExpired, "auth.credential.expired")
	default:
		slog.Info("auth: bearer credential rejected", "reason", err.Error(), "requestId", reqID)
		return response.Unauthorized("auth.credential.invalid")
	}
}

func principalFromClaims(claims keycloak.VerifiedClaims, resourceClient string) *Principal {
	return &Principal{
		UserID:      claims.Sub,
		Username:    claims.Username,
		Email:       claims.Email,
		Name:        firstNonEmpty(claims.Name, claims.Username, claims.Sub),
		ClientID:    claims.ClientID,
		SessionID:   claims.SessionID,
		Scope:       claims.Scope,
		Roles:       claims.Roles,
		Permissions: clientRoles(claims.ResourceRoles, resourceClient),
	}
}

func clientRoles(byClient map[string][]string, client string) []string {
	if client == "" {
		return nil
	}
	return byClient[client]
}

type devClaims struct {
	Sub               string `json:"sub"`
	Name              string `json:"name"`
	PreferredUsername string `json:"preferred_username"`
	Email             string `json:"email"`
	RealmAccess       struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
	ResourceAccess map[string]struct {
		Roles []string `json:"roles"`
	} `json:"resource_access"`
}

func authenticateDev(c *fiber.Ctx, cfg *config.Config) *Principal {
	p := &Principal{}

	if raw := extractBearer(c.Get(fiber.HeaderAuthorization)); raw != "" {
		if claims := decodeUnverifiedClaims(raw); claims != nil && strings.TrimSpace(claims.Sub) != "" {
			p.UserID = strings.TrimSpace(claims.Sub)
			p.Username = strings.TrimSpace(claims.PreferredUsername)
			p.Name = firstNonEmpty(claims.Name, claims.PreferredUsername)
			p.Email = strings.TrimSpace(claims.Email)
			p.Roles = claims.RealmAccess.Roles
			if c := cfg.Keycloak.ResourceClient; c != "" {
				p.Permissions = claims.ResourceAccess[c].Roles
			}
		}
	}

	if headerUID := strings.TrimSpace(c.Get("x-user-id")); headerUID != "" {
		p.UserID = headerUID
	}

	if p.UserID == "" {
		p.UserID = cfg.Auth.DevUserID
		if p.Name == "" {
			p.Name = cfg.Auth.DevUserName
		}
		if p.Email == "" {
			p.Email = cfg.Auth.DevUserEmail
		}
		if len(p.Roles) == 0 {
			p.Roles = cfg.Auth.DevUserRoles
		}
	}
	if len(p.Permissions) == 0 {
		p.Permissions = cfg.Auth.DevUserPermissions
	}
	if p.Name == "" {
		p.Name = p.UserID
	}
	return p
}

func extractBearer(header string) string {
	header = strings.TrimSpace(header)
	if len(header) > 7 && strings.EqualFold(header[:7], "Bearer ") {
		return strings.TrimSpace(header[7:])
	}
	return ""
}

func decodeUnverifiedClaims(raw string) *devClaims {
	parts := strings.Split(raw, ".")
	if len(parts) < 2 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims devClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil
	}
	return &claims
}

func ensureUser(ctx context.Context, db *gorm.DB, p *Principal) (deleted bool, err error) {
	var row struct {
		DeletedAt *time.Time `gorm:"column:deleted_at"`
	}
	res := db.WithContext(ctx).
		Table("users").
		Select("deleted_at").
		Where("id = ?", p.UserID).
		Limit(1).
		Scan(&row)
	if res.Error != nil {
		return false, res.Error
	}
	if res.RowsAffected > 0 {
		return row.DeletedAt != nil, nil
	}

	now := time.Now().UTC()
	err = db.WithContext(ctx).Exec(`
		INSERT INTO users (id, name, email, avatar_url, created_at, updated_at)
		VALUES (?, ?, ?, NULL, ?, ?)
		ON CONFLICT (id) DO NOTHING
	`, p.UserID, p.Name, p.Email, now, now).Error
	return false, err
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func hasAnyRole(owned, required []string) bool {
	for _, r := range required {
		if slices.Contains(owned, r) {
			return true
		}
	}
	return false
}
