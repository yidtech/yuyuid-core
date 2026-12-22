package server

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/gofiber/fiber/v2/middleware/requestid"
	"gorm.io/gorm"

	"github.com/YIDTech/yuyuid-core/config"
	"github.com/YIDTech/yuyuid-core/middleware"
	"github.com/YIDTech/yuyuid-core/platform/keycloak"
	platformredis "github.com/YIDTech/yuyuid-core/platform/redis"
	"github.com/YIDTech/yuyuid-core/utils/response"
)

// AppOption customizes the Fiber application built by NewAppWithOptions.
type AppOption func(*appOptions)

type appOptions struct {
	fiberConfigHooks []func(*fiber.Config)
	appHooks         []func(app *fiber.App, v1 fiber.Router)
	extraCORSHeaders []string
}

// WithCORSAllowHeaders appends extra allowed request headers to the CORS middleware.
func WithCORSAllowHeaders(headers ...string) AppOption {
	return func(o *appOptions) {
		for _, h := range headers {
			if trimmed := strings.TrimSpace(h); trimmed != "" {
				o.extraCORSHeaders = append(o.extraCORSHeaders, trimmed)
			}
		}
	}
}

// WithFiberConfig lets a service tweak Fiber settings (e.g., BodyLimit or timeouts).
func WithFiberConfig(fn func(*fiber.Config)) AppOption {
	return func(o *appOptions) {
		if fn != nil {
			o.fiberConfigHooks = append(o.fiberConfigHooks, fn)
		}
	}
}

// WithRouterHook lets a service mount custom middleware or routes on app / v1.
func WithRouterHook(fn func(app *fiber.App, v1 fiber.Router)) AppOption {
	return func(o *appOptions) {
		if fn != nil {
			o.appHooks = append(o.appHooks, fn)
		}
	}
}

// NewApp builds the Fiber application: global middleware, health/readiness probes,
// the centralized error handler, and every registered module under /api/v1.
func NewApp(cfg *config.Config, log *slog.Logger, db *gorm.DB, rdb *platformredis.Client) (*fiber.App, error) {
	return NewAppWithOptions(cfg, log, db, rdb)
}

// NewAppWithOptions is like NewApp but accepts project-level AppOption hooks.
func NewAppWithOptions(cfg *config.Config, log *slog.Logger, db *gorm.DB, rdb *platformredis.Client, opts ...AppOption) (*fiber.App, error) {
	var ao appOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&ao)
		}
	}
	var verifier middleware.TokenVerifier
	if cfg.Auth.Mode == config.AuthModeKeycloak {
		var cache keycloak.Cache
		if rdb != nil {
			cache = keycloak.RedisCache{Client: rdb}
		}
		v, err := keycloak.NewVerifier(keycloak.VerifierConfig{
			IssuerURL:        cfg.Keycloak.IssuerURL,
			JWKSURL:          cfg.Keycloak.JWKSURL,
			ClientID:         cfg.Keycloak.ClientID,
			AllowedClientIDs: cfg.Keycloak.AllowedClientIDs,
			Audience:         cfg.Keycloak.Audience,
			CacheTTL:         cfg.Keycloak.JWKSCacheTTL,
		}, cache, nil)
		if err != nil {
			return nil, err
		}
		verifier = v
	}

	var admin *keycloak.AdminClient
	if cfg.Keycloak.AccountFlowsEnabled || cfg.Keycloak.AdminConfigured() {
		admin = keycloak.NewAdminClient(keycloak.AdminConfig{
			BaseURL:      cfg.Keycloak.AdminURL,
			Realm:        cfg.Keycloak.Realm,
			ClientID:     cfg.Keycloak.AdminClientID,
			ClientSecret: cfg.Keycloak.AdminClientSecret,
		}, nil)
	}

	fiberCfg := fiber.Config{
		AppName:      cfg.App.Name,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
		ErrorHandler: response.ErrorHandler,
	}
	for _, hook := range ao.fiberConfigHooks {
		hook(&fiberCfg)
	}

	app := fiber.New(fiberCfg)

	app.Use(requestid.New(requestid.Config{ContextKey: "requestId"}))
	app.Use(recover.New())
	app.Use(middleware.RequestLogger(log))

	allowHeaders := []string{
		"Origin", "Content-Type", "Accept", "Authorization", "Accept-Language",
		"x-forwarded-for", "x-state", "x-workspace-id", "x-user-id", "Idempotency-Key",
	}
	allowHeaders = append(allowHeaders, ao.extraCORSHeaders...)

	app.Use(cors.New(cors.Config{
		AllowOrigins:     cfg.App.CORSAllowOrigins,
		AllowCredentials: cfg.App.CORSAllowOrigins != "*",
		AllowMethods:     "GET,POST,PUT,PATCH,DELETE,OPTIONS",
		AllowHeaders:     strings.Join(allowHeaders, ","),
	}))

	// Liveness & readiness probes
	app.Get("/health", healthHandler(cfg))
	app.Get("/ready", readyHandler(db, rdb))

	deps := Deps{
		DB:       db,
		Redis:    rdb,
		Cfg:      cfg,
		Verifier: verifier,
		Admin:    admin,
	}

	api := app.Group("/api")
	v1 := api.Group("/v1")
	v1.Get("/health", healthHandler(cfg))
	v1.Get("/ready", readyHandler(db, rdb))

	for _, m := range buildModules(deps) {
		m.RegisterRoutes(v1)
	}
	for _, hook := range ao.appHooks {
		hook(app, v1)
	}

	return app, nil
}

func healthHandler(cfg *config.Config) fiber.Handler {
	return func(c *fiber.Ctx) error {
		return response.OK(c, response.Schema{
			Message: "Service is healthy",
			Code:    response.CodeReady,
		}, fiber.Map{
			"status":    "ok",
			"service":   cfg.App.Name,
			"auth_mode": cfg.Auth.Mode,
		})
	}
}

func readyHandler(db *gorm.DB, rdb *platformredis.Client) fiber.Handler {
	return func(c *fiber.Ctx) error {
		ctx, cancel := context.WithTimeout(c.UserContext(), 3*time.Second)
		defer cancel()

		if db != nil {
			sqlDB, err := db.DB()
			if err != nil || sqlDB.PingContext(ctx) != nil {
				return response.NewError(fiber.StatusServiceUnavailable, response.CodeNotReady, "database unavailable")
			}
		}

		redisStatus := "disabled"
		if rdb != nil {
			if err := rdb.Ping(ctx); err != nil {
				return response.NewError(fiber.StatusServiceUnavailable, response.CodeNotReady, "redis unavailable")
			}
			redisStatus = "ok"
		}

		return response.OK(c, response.Schema{
			Message: "Service is ready",
			Code:    response.CodeReady,
		}, fiber.Map{
			"status":   "ready",
			"postgres": "ok",
			"redis":    redisStatus,
		})
	}
}
