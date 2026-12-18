package keycloak

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testIssuer = "http://localhost:8080/realms/yuyuid"
	testClient = "app-web"
)

type testKey struct {
	kid  string
	priv *rsa.PrivateKey
}

func newTestKey(t *testing.T, kid string) testKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{kid: kid, priv: priv}
}

func (k testKey) jwk(use, alg string) map[string]string {
	return map[string]string{
		"kid": k.kid, "kty": "RSA", "use": use, "alg": alg,
		"n": base64.RawURLEncoding.EncodeToString(k.priv.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.priv.E)).Bytes()),
	}
}

type jwksServer struct {
	*httptest.Server
	mu      sync.Mutex
	keys    []map[string]string
	fetches atomic.Int32
	down    atomic.Bool
}

func newJWKSServer(t *testing.T, keys ...map[string]string) *jwksServer {
	s := &jwksServer{keys: keys}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.fetches.Add(1)
		if s.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": s.keys})
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *jwksServer) setKeys(keys ...map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = keys
}

type memCache struct {
	mu   sync.Mutex
	data map[string][]byte
	err  error
}

func newMemCache() *memCache { return &memCache{data: map[string][]byte{}} }

func (m *memCache) Get(_ context.Context, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, false, m.err
	}
	v, ok := m.data[key]
	return v, ok, nil
}

func (m *memCache) Set(_ context.Context, key string, val []byte, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.data[key] = val
	return nil
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func baseClaims(now time.Time) jwt.MapClaims {
	return jwt.MapClaims{
		"iss":                testIssuer,
		"sub":                "8f3c1c2e-0000-4000-8000-000000000001",
		"azp":                testClient,
		"aud":                testClient,
		"typ":                "Bearer",
		"iat":                now.Unix(),
		"exp":                now.Add(5 * time.Minute).Unix(),
		"name":               "Dev User",
		"preferred_username": "dev",
		"email":              "dev@example.test",
		"realm_access":       map[string]any{"roles": []string{"default-roles-yuyuid"}},
	}
}

func sign(t *testing.T, k testKey, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = k.kid
	s, err := tok.SignedString(k.priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newVerifier(t *testing.T, srv *jwksServer, cache Cache, clk *clock, mut func(*VerifierConfig)) *Verifier {
	t.Helper()
	cfg := VerifierConfig{IssuerURL: testIssuer + "/", JWKSURL: srv.URL, ClientID: testClient}
	if mut != nil {
		mut(&cfg)
	}
	v, err := NewVerifier(cfg, cache, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	v.now = clk.Now
	return v
}

func TestVerifyValidToken(t *testing.T) {
	k := newTestKey(t, "k1")
	enc := newTestKey(t, "enc1")
	srv := newJWKSServer(t, enc.jwk("enc", "RSA-OAEP"), k.jwk("sig", "RS256"))
	clk := &clock{t: time.Now()}
	cache := newMemCache()
	v := newVerifier(t, srv, cache, clk, nil)

	got, err := v.Verify(context.Background(), sign(t, k, baseClaims(clk.Now())))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Sub == "" || got.Username != "dev" || got.Name != "Dev User" || got.Email != "dev@example.test" || len(got.Roles) != 1 {
		t.Fatalf("unexpected claims: %+v", got)
	}
	if _, ok := cache.data[v.CacheKey()]; !ok {
		t.Fatal("JWKS not written to shared cache")
	}
	if k, _ := v.lookup("enc1"); k != nil {
		t.Fatal("encryption key loaded as signing key")
	}
	if _, err := v.Verify(context.Background(), sign(t, k, baseClaims(clk.Now()))); err != nil {
		t.Fatal(err)
	}
	if n := srv.fetches.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1", n)
	}
}

func TestVerifyAudienceArrayAndOptionalCheck(t *testing.T) {
	k := newTestKey(t, "k1")
	srv := newJWKSServer(t, k.jwk("sig", "RS256"))
	clk := &clock{t: time.Now()}
	v := newVerifier(t, srv, nil, clk, func(c *VerifierConfig) { c.Audience = "app-web" })

	c := baseClaims(clk.Now())
	c["aud"] = []string{"account", "app-web"}
	if _, err := v.Verify(context.Background(), sign(t, k, c)); err != nil {
		t.Fatalf("aud array: %v", err)
	}
	c["aud"] = "account"
	if _, err := v.Verify(context.Background(), sign(t, k, c)); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("wrong aud: got %v", err)
	}
}

func TestVerifyAllowedClientIDs(t *testing.T) {
	k := newTestKey(t, "k1")
	srv := newJWKSServer(t, k.jwk("sig", "RS256"))
	clk := &clock{t: time.Now()}
	v := newVerifier(t, srv, nil, clk, func(c *VerifierConfig) {
		c.AllowedClientIDs = []string{" backoffice-web ", "", testClient, "backoffice-web"}
	})
	if got := v.cfg.AllowedClientIDs; len(got) != 1 || got[0] != "backoffice-web" {
		t.Fatalf("AllowedClientIDs not normalised: %q", got)
	}

	for name, azp := range map[string]string{"primary client": testClient, "allowed client": "backoffice-web"} {
		c := baseClaims(clk.Now())
		c["azp"] = azp
		got, err := v.Verify(context.Background(), sign(t, k, c))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.ClientID != azp {
			t.Fatalf("%s: ClientID = %q, want %q", name, got.ClientID, azp)
		}
	}

	c := baseClaims(clk.Now())
	c["azp"] = "other-client"
	if _, err := v.Verify(context.Background(), sign(t, k, c)); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("unknown azp: got %v", err)
	}
}

func TestVerifyRejections(t *testing.T) {
	k := newTestKey(t, "k1")
	other := newTestKey(t, "k1")
	srv := newJWKSServer(t, k.jwk("sig", "RS256"))
	clk := &clock{t: time.Now()}
	v := newVerifier(t, srv, nil, clk, nil)
	now := clk.Now()

	with := func(mut func(jwt.MapClaims)) jwt.MapClaims {
		c := baseClaims(now)
		mut(c)
		return c
	}

	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, baseClaims(now))
	hs.Header["kid"] = "k1"
	hsToken, _ := hs.SignedString([]byte("public-key-as-secret"))

	none := jwt.NewWithClaims(jwt.SigningMethodNone, baseClaims(now))
	none.Header["kid"] = "k1"
	noneToken, _ := none.SignedString(jwt.UnsafeAllowNoneSignatureType)

	noKid := jwt.NewWithClaims(jwt.SigningMethodRS256, baseClaims(now))
	noKidToken, _ := noKid.SignedString(k.priv)

	cases := map[string]struct {
		token string
		want  error
	}{
		"empty":         {"", ErrTokenInvalid},
		"garbage":       {"not.a.jwt", ErrTokenInvalid},
		"expired":       {sign(t, k, with(func(c jwt.MapClaims) { c["exp"] = now.Add(-time.Minute).Unix() })), ErrTokenExpired},
		"no exp":        {sign(t, k, with(func(c jwt.MapClaims) { delete(c, "exp") })), ErrTokenInvalid},
		"wrong issuer":  {sign(t, k, with(func(c jwt.MapClaims) { c["iss"] = "http://keycloak:8080/realms/yuyuid" })), ErrTokenInvalid},
		"wrong azp":     {sign(t, k, with(func(c jwt.MapClaims) { c["azp"] = "other-client" })), ErrTokenInvalid},
		"id token typ":  {sign(t, k, with(func(c jwt.MapClaims) { c["typ"] = "ID" })), ErrTokenInvalid},
		"refresh typ":   {sign(t, k, with(func(c jwt.MapClaims) { c["typ"] = "Refresh" })), ErrTokenInvalid},
		"empty sub":     {sign(t, k, with(func(c jwt.MapClaims) { c["sub"] = " " })), ErrTokenInvalid},
		"not yet valid": {sign(t, k, with(func(c jwt.MapClaims) { c["nbf"] = now.Add(10 * time.Minute).Unix() })), ErrTokenInvalid},
		"bad signature": {sign(t, other, baseClaims(now)), ErrTokenInvalid},
		"alg HS256":     {hsToken, ErrTokenInvalid},
		"alg none":      {noneToken, ErrTokenInvalid},
		"missing kid":   {noKidToken, ErrTokenInvalid},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), tc.token)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}

	if _, err := v.Verify(context.Background(), sign(t, k, with(func(c jwt.MapClaims) { c["exp"] = now.Add(-20 * time.Second).Unix() }))); err != nil {
		t.Fatalf("within leeway: %v", err)
	}
}

func TestKeyRotationRefreshesJWKS(t *testing.T) {
	k1 := newTestKey(t, "k1")
	k2 := newTestKey(t, "k2")
	srv := newJWKSServer(t, k1.jwk("sig", "RS256"))
	clk := &clock{t: time.Now()}
	v := newVerifier(t, srv, newMemCache(), clk, nil)

	if _, err := v.Verify(context.Background(), sign(t, k1, baseClaims(clk.Now()))); err != nil {
		t.Fatal(err)
	}
	srv.setKeys(k1.jwk("sig", "RS256"), k2.jwk("sig", "RS256"))
	clk.Add(11 * time.Second)
	if _, err := v.Verify(context.Background(), sign(t, k2, baseClaims(clk.Now()))); err != nil {
		t.Fatalf("rotated key: %v", err)
	}
	if n := srv.fetches.Load(); n != 2 {
		t.Fatalf("fetches = %d, want 2", n)
	}
}

func TestUnknownKidIsRateLimited(t *testing.T) {
	k := newTestKey(t, "k1")
	rogue := newTestKey(t, "rogue")
	srv := newJWKSServer(t, k.jwk("sig", "RS256"))
	clk := &clock{t: time.Now()}
	v := newVerifier(t, srv, nil, clk, nil)

	if _, err := v.Verify(context.Background(), sign(t, k, baseClaims(clk.Now()))); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := v.Verify(context.Background(), sign(t, rogue, baseClaims(clk.Now()))); !errors.Is(err, ErrTokenInvalid) {
				t.Errorf("rogue kid: got %v", err)
			}
		}()
	}
	wg.Wait()
	if n := srv.fetches.Load(); n > 2 {
		t.Fatalf("fetches = %d, want <= 2", n)
	}
}

func TestJWKSUnavailable(t *testing.T) {
	k := newTestKey(t, "k1")
	srv := newJWKSServer(t, k.jwk("sig", "RS256"))
	srv.down.Store(true)
	clk := &clock{t: time.Now()}
	v := newVerifier(t, srv, nil, clk, nil)

	if _, err := v.Verify(context.Background(), sign(t, k, baseClaims(clk.Now()))); !errors.Is(err, ErrJWKSUnavailable) {
		t.Fatalf("got %v, want ErrJWKSUnavailable", err)
	}
}

func TestKeycloakDownWithCachedKeys(t *testing.T) {
	k := newTestKey(t, "k1")
	srv := newJWKSServer(t, k.jwk("sig", "RS256"))
	clk := &clock{t: time.Now()}
	v := newVerifier(t, srv, nil, clk, func(c *VerifierConfig) { c.CacheTTL = time.Minute })

	if _, err := v.Verify(context.Background(), sign(t, k, baseClaims(clk.Now()))); err != nil {
		t.Fatal(err)
	}
	srv.down.Store(true)
	clk.Add(2 * time.Minute)
	if _, err := v.Verify(context.Background(), sign(t, k, baseClaims(clk.Now()))); err != nil {
		t.Fatalf("stale key while Keycloak down: %v", err)
	}
}

func TestSharedCacheAvoidsNetwork(t *testing.T) {
	k := newTestKey(t, "k1")
	srv := newJWKSServer(t, k.jwk("sig", "RS256"))
	clk := &clock{t: time.Now()}
	cache := newMemCache()

	first := newVerifier(t, srv, cache, clk, nil)
	if _, err := first.Verify(context.Background(), sign(t, k, baseClaims(clk.Now()))); err != nil {
		t.Fatal(err)
	}
	second := newVerifier(t, srv, cache, clk, nil)
	if _, err := second.Verify(context.Background(), sign(t, k, baseClaims(clk.Now()))); err != nil {
		t.Fatal(err)
	}
	if n := srv.fetches.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1", n)
	}
}

func TestRedisErrorDegrades(t *testing.T) {
	k := newTestKey(t, "k1")
	srv := newJWKSServer(t, k.jwk("sig", "RS256"))
	clk := &clock{t: time.Now()}
	cache := newMemCache()
	cache.err = errors.New("redis down")
	v := newVerifier(t, srv, cache, clk, nil)
	if _, err := v.Verify(context.Background(), sign(t, k, baseClaims(clk.Now()))); err != nil {
		t.Fatalf("redis down: %v", err)
	}
}

func TestNewVerifierRequiresConfig(t *testing.T) {
	if _, err := NewVerifier(VerifierConfig{JWKSURL: "x", ClientID: "y"}, nil, nil); err == nil {
		t.Fatal("expected error without issuer")
	}
}
