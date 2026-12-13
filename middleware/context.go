package middleware

import "github.com/gofiber/fiber/v2"

const localsUserKey = "user"

// Principal represents the authenticated caller extracted from Keycloak claims
// (or dev-mode fallback).
type Principal struct {
	UserID    string   `json:"user_id"`
	Username  string   `json:"username,omitempty"`
	Email     string   `json:"email,omitempty"`
	Name      string   `json:"name,omitempty"`
	ClientID  string   `json:"client_id,omitempty"`
	SessionID string   `json:"session_id,omitempty"`
	Scope     string   `json:"scope,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	// Permissions are the client roles of the configured resource client
	// (config.Keycloak.ResourceClient), i.e. resource_access[<client>].roles.
	Permissions []string `json:"permissions,omitempty"`
}

func setUser(c *fiber.Ctx, p *Principal) {
	c.Locals(localsUserKey, p)
}

// User returns the authenticated principal attached by RequireAuth, or nil when
// the request did not pass through the auth middleware.
func User(c *fiber.Ctx) *Principal {
	if p, ok := c.Locals(localsUserKey).(*Principal); ok {
		return p
	}
	return nil
}
