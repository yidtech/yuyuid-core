package keycloak

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestVerifyReadsResourceAccess(t *testing.T) {
	k := newTestKey(t, "k1")
	srv := newJWKSServer(t, k.jwk("sig", "RS256"))
	clk := &clock{t: time.Now()}
	v := newVerifier(t, srv, newMemCache(), clk, nil)

	claims := baseClaims(clk.Now())
	claims["resource_access"] = map[string]any{
		"invitation-api": map[string]any{"roles": []string{"user", "invitation.read"}},
		"account":        map[string]any{"roles": []string{"manage-account"}},
	}
	got, err := v.Verify(context.Background(), sign(t, k, claims))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !slices.Equal(got.ResourceRoles["invitation-api"], []string{"user", "invitation.read"}) {
		t.Fatalf("invitation-api roles = %v", got.ResourceRoles["invitation-api"])
	}
	if !slices.Equal(got.ResourceRoles["account"], []string{"manage-account"}) {
		t.Fatalf("account roles = %v", got.ResourceRoles["account"])
	}
}

func TestVerifyWithoutResourceAccess(t *testing.T) {
	k := newTestKey(t, "k1")
	srv := newJWKSServer(t, k.jwk("sig", "RS256"))
	clk := &clock{t: time.Now()}
	v := newVerifier(t, srv, newMemCache(), clk, nil)

	for name, mut := range map[string]func(jwt.MapClaims){
		"absent": func(jwt.MapClaims) {},
		"empty":  func(c jwt.MapClaims) { c["resource_access"] = map[string]any{} },
	} {
		t.Run(name, func(t *testing.T) {
			c := baseClaims(clk.Now())
			mut(c)
			got, err := v.Verify(context.Background(), sign(t, k, c))
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if got.ResourceRoles != nil {
				t.Fatalf("ResourceRoles = %v, want nil", got.ResourceRoles)
			}
		})
	}
}
