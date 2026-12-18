// Package keycloak verifies Keycloak (OIDC) access tokens locally: RS256 only,
// public keys from the realm JWKS, cached in memory (L1) and Redis (L2).
package keycloak

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/singleflight"
)

var (
	// ErrTokenExpired: signature is valid but the token is past exp (+leeway).
	ErrTokenExpired = errors.New("keycloak: token expired")
	// ErrTokenInvalid: missing/malformed token, bad signature, wrong alg/iss/azp/aud/typ, empty sub, unknown kid.
	ErrTokenInvalid = errors.New("keycloak: token invalid")
	// ErrJWKSUnavailable: the signing key is not cached and the JWKS endpoint cannot be reached.
	ErrJWKSUnavailable = errors.New("keycloak: jwks unavailable")
)

const (
	defaultCacheTTL     = time.Hour
	defaultHTTPTimeout  = 5 * time.Second
	defaultRefreshCool  = 10 * time.Second
	defaultLeeway       = 30 * time.Second
	maxJWKSResponseSize = 1 << 20
)

// VerifierConfig configures a Verifier.
type VerifierConfig struct {
	IssuerURL string // public issuer, compared to iss exactly
	JWKSURL   string // internal JWKS endpoint used for fetching keys
	ClientID  string // expected azp
	// AllowedClientIDs are extra accepted azp values (e.g. a back-office client calling the same API).
	// ClientID is always accepted; empty keeps the single-client behaviour.
	AllowedClientIDs []string
	Audience         string        // optional: when set, aud must contain it
	CacheTTL         time.Duration // JWKS cache TTL (L1 + Redis); default 1h
	HTTPTimeout      time.Duration // JWKS fetch timeout; default 5s
	RefreshCooldown  time.Duration // min interval between unknown-kid refreshes; default 10s
}

// VerifiedClaims is the identity extracted from a verified access token.
type VerifiedClaims struct {
	Sub           string
	Name          string
	Username      string
	Email         string
	EmailVerified bool
	ClientID      string
	SessionID     string
	Scope         string
	Roles         []string
	// ResourceRoles are the client roles per client id (resource_access). Nil when absent.
	ResourceRoles map[string][]string
}

// Cache is the shared (L2) JWKS cache. Implementations must be safe for concurrent use.
type Cache interface {
	Get(ctx context.Context, key string) ([]byte, bool, error)
	Set(ctx context.Context, key string, val []byte, ttl time.Duration) error
}

// Verifier verifies Keycloak access tokens.
type Verifier struct {
	cfg      VerifierConfig
	cache    Cache
	client   *http.Client
	cacheKey string
	now      func() time.Time
	sf       singleflight.Group

	mu        sync.RWMutex
	keys      map[string]*rsa.PublicKey
	loadedAt  time.Time
	lastFetch time.Time
}

// NewVerifier builds a Verifier. cache may be nil (L1 only); client may be nil (default client).
func NewVerifier(cfg VerifierConfig, cache Cache, client *http.Client) (*Verifier, error) {
	cfg.IssuerURL = strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	cfg.JWKSURL = strings.TrimSpace(cfg.JWKSURL)
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.Audience = strings.TrimSpace(cfg.Audience)
	allowed := make([]string, 0, len(cfg.AllowedClientIDs))
	for _, id := range cfg.AllowedClientIDs {
		if id = strings.TrimSpace(id); id != "" && id != cfg.ClientID && !contains(allowed, id) {
			allowed = append(allowed, id)
		}
	}
	cfg.AllowedClientIDs = allowed
	if cfg.IssuerURL == "" || cfg.JWKSURL == "" || cfg.ClientID == "" {
		return nil, errors.New("keycloak: issuer url, jwks url and client id are required")
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = defaultCacheTTL
	}
	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = defaultHTTPTimeout
	}
	if cfg.RefreshCooldown <= 0 {
		cfg.RefreshCooldown = defaultRefreshCool
	}
	if client == nil {
		client = &http.Client{Timeout: cfg.HTTPTimeout}
	}
	sum := sha256.Sum256([]byte(cfg.JWKSURL))
	return &Verifier{
		cfg:      cfg,
		cache:    cache,
		client:   client,
		cacheKey: "auth:jwks:" + hex.EncodeToString(sum[:])[:16],
		now:      time.Now,
		keys:     map[string]*rsa.PublicKey{},
	}, nil
}

// CacheKey returns the Redis key used for the JWKS document.
func (v *Verifier) CacheKey() string { return v.cacheKey }

type tokenClaims struct {
	jwt.RegisteredClaims
	Typ               string `json:"typ"`
	Azp               string `json:"azp"`
	SessionID         string `json:"sid"`
	Scope             string `json:"scope"`
	Name              string `json:"name"`
	PreferredUsername string `json:"preferred_username"`
	Email             string `json:"email"`
	EmailVerified     bool   `json:"email_verified"`
	RealmAccess       struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
	ResourceAccess map[string]struct {
		Roles []string `json:"roles"`
	} `json:"resource_access"`
}

// Verify validates rawToken and returns its identity claims.
func (v *Verifier) Verify(ctx context.Context, rawToken string) (VerifiedClaims, error) {
	if strings.TrimSpace(rawToken) == "" {
		return VerifiedClaims{}, fmt.Errorf("%w: missing_token", ErrTokenInvalid)
	}

	claims := &tokenClaims{}
	_, err := jwt.ParseWithClaims(rawToken, claims,
		func(t *jwt.Token) (any, error) {
			kid, _ := t.Header["kid"].(string)
			if kid == "" {
				return nil, fmt.Errorf("%w: missing_kid", ErrTokenInvalid)
			}
			return v.key(ctx, kid)
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(v.cfg.IssuerURL),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(defaultLeeway),
		jwt.WithTimeFunc(v.now),
	)
	if err != nil {
		switch {
		case errors.Is(err, ErrJWKSUnavailable):
			return VerifiedClaims{}, fmt.Errorf("%w: jwks_fetch_failed", ErrJWKSUnavailable)
		case errors.Is(err, ErrTokenInvalid):
			return VerifiedClaims{}, err
		case errors.Is(err, jwt.ErrTokenExpired):
			return VerifiedClaims{}, fmt.Errorf("%w: expired", ErrTokenExpired)
		case errors.Is(err, jwt.ErrTokenInvalidIssuer):
			return VerifiedClaims{}, fmt.Errorf("%w: wrong_issuer", ErrTokenInvalid)
		case errors.Is(err, jwt.ErrTokenSignatureInvalid):
			return VerifiedClaims{}, fmt.Errorf("%w: bad_signature", ErrTokenInvalid)
		case errors.Is(err, jwt.ErrTokenNotValidYet), errors.Is(err, jwt.ErrTokenUsedBeforeIssued):
			return VerifiedClaims{}, fmt.Errorf("%w: not_yet_valid", ErrTokenInvalid)
		case errors.Is(err, jwt.ErrTokenMalformed):
			return VerifiedClaims{}, fmt.Errorf("%w: malformed", ErrTokenInvalid)
		case errors.Is(err, jwt.ErrTokenUnverifiable):
			return VerifiedClaims{}, fmt.Errorf("%w: unverifiable", ErrTokenInvalid)
		default:
			return VerifiedClaims{}, fmt.Errorf("%w: invalid", ErrTokenInvalid)
		}
	}

	if !strings.EqualFold(claims.Typ, "Bearer") {
		return VerifiedClaims{}, fmt.Errorf("%w: wrong_typ", ErrTokenInvalid)
	}
	if claims.Azp != v.cfg.ClientID && !contains(v.cfg.AllowedClientIDs, claims.Azp) {
		return VerifiedClaims{}, fmt.Errorf("%w: wrong_azp", ErrTokenInvalid)
	}
	if v.cfg.Audience != "" && !contains(claims.Audience, v.cfg.Audience) {
		return VerifiedClaims{}, fmt.Errorf("%w: wrong_audience", ErrTokenInvalid)
	}
	sub := strings.TrimSpace(claims.Subject)
	if sub == "" {
		return VerifiedClaims{}, fmt.Errorf("%w: missing_sub", ErrTokenInvalid)
	}

	return VerifiedClaims{
		Sub:           sub,
		Name:          strings.TrimSpace(claims.Name),
		Username:      strings.TrimSpace(claims.PreferredUsername),
		Email:         strings.TrimSpace(claims.Email),
		EmailVerified: claims.EmailVerified,
		ClientID:      strings.TrimSpace(claims.Azp),
		SessionID:     strings.TrimSpace(claims.SessionID),
		Scope:         strings.TrimSpace(claims.Scope),
		Roles:         claims.RealmAccess.Roles,
		ResourceRoles: resourceRoles(claims.ResourceAccess),
	}, nil
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func (v *Verifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if k, fresh := v.lookup(kid); k != nil && fresh {
		return k, nil
	}

	if !v.l1Fresh() {
		if raw, ok := v.cacheGet(ctx); ok {
			if keys, err := parseJWKS(raw); err == nil && len(keys) > 0 {
				v.store(keys, false)
				if k, _ := v.lookup(kid); k != nil {
					return k, nil
				}
			}
		}
	}

	stale, _ := v.lookup(kid)
	if err := v.refresh(ctx); err != nil {
		if stale != nil {
			return stale, nil
		}
		if errors.Is(err, errCooldown) {
			return nil, fmt.Errorf("%w: unknown_kid", ErrTokenInvalid)
		}
		return nil, ErrJWKSUnavailable
	}
	if k, _ := v.lookup(kid); k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("%w: unknown_kid", ErrTokenInvalid)
}

var errCooldown = errors.New("keycloak: jwks refresh in cooldown")

func (v *Verifier) lookup(kid string) (*rsa.PublicKey, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.keys[kid], !v.loadedAt.IsZero() && v.now().Sub(v.loadedAt) < v.cfg.CacheTTL
}

func (v *Verifier) l1Fresh() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return !v.loadedAt.IsZero() && v.now().Sub(v.loadedAt) < v.cfg.CacheTTL
}

func (v *Verifier) store(keys map[string]*rsa.PublicKey, fetched bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.keys = keys
	v.loadedAt = v.now()
	if fetched {
		v.lastFetch = v.loadedAt
	}
}

func (v *Verifier) refresh(ctx context.Context) error {
	_, err, _ := v.sf.Do("jwks", func() (any, error) {
		v.mu.RLock()
		last := v.lastFetch
		v.mu.RUnlock()
		if !last.IsZero() && v.now().Sub(last) < v.cfg.RefreshCooldown {
			return nil, errCooldown
		}
		v.mu.Lock()
		v.lastFetch = v.now()
		v.mu.Unlock()

		raw, err := v.fetch(ctx)
		if err != nil {
			return nil, err
		}
		keys, err := parseJWKS(raw)
		if err != nil {
			return nil, err
		}
		if len(keys) == 0 {
			return nil, errors.New("keycloak: jwks has no RS256 signing keys")
		}
		v.store(keys, true)
		v.cacheSet(ctx, raw)
		return nil, nil
	})
	return err
}

func (v *Verifier) fetch(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), v.cfg.HTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("keycloak: jwks status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxJWKSResponseSize))
}

func (v *Verifier) cacheGet(ctx context.Context) ([]byte, bool) {
	if v.cache == nil {
		return nil, false
	}
	raw, ok, err := v.cache.Get(ctx, v.cacheKey)
	if err != nil || !ok {
		return nil, false
	}
	return raw, true
}

func (v *Verifier) cacheSet(ctx context.Context, raw []byte) {
	if v.cache == nil {
		return
	}
	_ = v.cache.Set(context.WithoutCancel(ctx), v.cacheKey, raw, v.cfg.CacheTTL)
}

type jwk struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func parseJWKS(raw []byte) (map[string]*rsa.PublicKey, error) {
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("keycloak: decode jwks: %w", err)
	}
	out := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kid == "" || k.Kty != "RSA" {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.Alg != "" && k.Alg != "RS256" {
			continue
		}
		pub, err := rsaPublicKey(k.N, k.E)
		if err != nil {
			continue
		}
		out[k.Kid] = pub
	}
	return out, nil
}

func rsaPublicKey(nB64, eB64 string) (*rsa.PublicKey, error) {
	nb, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil || len(nb) == 0 {
		return nil, errors.New("invalid n")
	}
	eb, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil || len(eb) == 0 {
		return nil, errors.New("invalid e")
	}
	var e int
	for _, b := range eb {
		e = e<<8 | int(b)
	}
	if e < 2 {
		return nil, errors.New("invalid exponent")
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nb),
		E: e,
	}, nil
}

func resourceRoles(in map[string]struct {
	Roles []string `json:"roles"`
}) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for client, access := range in {
		out[client] = access.Roles
	}
	return out
}
