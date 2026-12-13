package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

func TestClientRoleMappings(t *testing.T) {
	var (
		mu         sync.Mutex
		mapped     = []RoleRef{{ID: "r-user", Name: "user"}}
		clientGets atomic.Int32
		roleGets   atomic.Int32
	)
	roles := map[string]RoleRef{
		"user":                {ID: "r-user", Name: "user"},
		"user:business:owner": {ID: "r-owner", Name: "user:business:owner"},
	}
	const mappingPath = "/admin/realms/yuyuid/users/u1/role-mappings/clients/c-uuid"
	f := &fakeKeycloak{handler: func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/admin/realms/yuyuid/clients" && r.URL.Query().Get("clientId") == "invitation-api":
			clientGets.Add(1)
			_ = json.NewEncoder(w).Encode([]map[string]string{{"id": "c-uuid", "clientId": "invitation-api"}})
		case r.URL.Path == "/admin/realms/yuyuid/clients":
			_ = json.NewEncoder(w).Encode([]map[string]string{})
		case r.URL.Path == "/admin/realms/yuyuid/clients/c-uuid/roles/user" || r.URL.Path == "/admin/realms/yuyuid/clients/c-uuid/roles/user:business:owner":
			roleGets.Add(1)
			name := r.URL.Path[len("/admin/realms/yuyuid/clients/c-uuid/roles/"):]
			_ = json.NewEncoder(w).Encode(roles[name])
		case r.URL.Path == mappingPath+"/composite" && r.Method == http.MethodGet:
			// effective = direct + a role inherited from a group
			mu.Lock()
			defer mu.Unlock()
			_ = json.NewEncoder(w).Encode(append(slices.Clone(mapped), RoleRef{ID: "r-op", Name: "user:business:operator"}))
		case r.URL.Path == "/admin/realms/yuyuid/clients/c-uuid/roles/missing":
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == mappingPath:
			mu.Lock()
			defer mu.Unlock()
			switch r.Method {
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(mapped)
				return
			case http.MethodPost, http.MethodDelete:
				var in []RoleRef
				_ = json.NewDecoder(r.Body).Decode(&in)
				for _, ref := range in {
					if ref.ID == "" {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					mapped = slices.DeleteFunc(mapped, func(m RoleRef) bool { return m.ID == ref.ID })
					if r.Method == http.MethodPost {
						mapped = append(mapped, ref)
					}
				}
				w.WriteHeader(http.StatusNoContent)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}}
	a := newTestAdmin(f.server(t))
	ctx := context.Background()

	id, err := a.ClientUUID(ctx, "invitation-api")
	if err != nil || id != "c-uuid" {
		t.Fatalf("ClientUUID = %q, %v", id, err)
	}
	if _, err := a.ClientUUID(ctx, "invitation-api"); err != nil || clientGets.Load() != 1 {
		t.Fatalf("ClientUUID not cached: calls=%d err=%v", clientGets.Load(), err)
	}
	if _, err := a.ClientUUID(ctx, "nope"); !errors.Is(err, ErrClientNotFound) {
		t.Fatalf("unknown client err = %v", err)
	}

	if err := a.AddUserClientRoles(ctx, "u1", id, "user:business:owner"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := a.RemoveUserClientRoles(ctx, "u1", id, "user"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, err := a.UserClientRoles(ctx, "u1", id)
	if err != nil || !slices.Equal(got, []string{"user:business:owner"}) {
		t.Fatalf("UserClientRoles = %v, %v", got, err)
	}
	if err := a.AddUserClientRoles(ctx, "u1", id, "user:business:owner"); err != nil || roleGets.Load() != 2 {
		t.Fatalf("role lookup not cached: gets=%d err=%v", roleGets.Load(), err)
	}
	if err := a.AddUserClientRoles(ctx, "u1", id, "missing"); !errors.Is(err, ErrRoleNotFound) {
		t.Fatalf("missing role err = %v", err)
	}
	if err := a.AddUserClientRoles(ctx, "u1", id); err != nil {
		t.Fatalf("empty add should be a no-op: %v", err)
	}
	eff, err := a.UserEffectiveClientRoles(ctx, "u1", id)
	if err != nil || !slices.Contains(eff, "user:business:operator") || !slices.Contains(eff, "user:business:owner") {
		t.Fatalf("UserEffectiveClientRoles = %v, %v", eff, err)
	}
	if _, err := a.UserEffectiveClientRoles(ctx, "ghost", id); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("effective roles of unknown user: %v", err)
	}
	if _, err := a.UserClientRoles(ctx, "ghost", id); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("unknown user err = %v", err)
	}
}
