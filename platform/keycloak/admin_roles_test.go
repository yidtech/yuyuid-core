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

func TestClientRoleCRUDCompositesAndCacheInvalidation(t *testing.T) {
	var (
		mu         sync.Mutex
		nextID     = 1
		roles      = map[string]ClientRole{"bo.user.read": {ID: "r-read", Name: "bo.user.read", ClientRole: true}}
		composites = map[string][]RoleRef{}
	)
	const base = "/admin/realms/yuyuid/clients/c-uuid/roles"
	f := &fakeKeycloak{handler: func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == base && r.Method == http.MethodGet:
			out := make([]ClientRole, 0, len(roles))
			for _, rl := range roles {
				out = append(out, rl)
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.URL.Path == base && r.Method == http.MethodPost:
			var in struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			if _, exists := roles[in.Name]; exists {
				w.WriteHeader(http.StatusConflict)
				return
			}
			nextID++
			roles[in.Name] = ClientRole{
				ID:          "r-" + in.Name + "-" + string(rune('0'+nextID)),
				Name:        in.Name,
				Description: in.Description,
				ClientRole:  true,
			}
			w.WriteHeader(http.StatusCreated)
		case r.URL.Path == base+"/support/composites/clients/c-uuid" && r.Method == http.MethodGet:
			if _, ok := roles["support"]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(composites["support"])
		case r.URL.Path == base+"/support/composites" && (r.Method == http.MethodPost || r.Method == http.MethodDelete):
			if _, ok := roles["support"]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var in []RoleRef
			_ = json.NewDecoder(r.Body).Decode(&in)
			for _, ref := range in {
				composites["support"] = slices.DeleteFunc(composites["support"], func(x RoleRef) bool { return x.ID == ref.ID })
				if r.Method == http.MethodPost {
					composites["support"] = append(composites["support"], ref)
				}
			}
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == base+"/support/users" && r.Method == http.MethodGet:
			if r.URL.Query().Get("first") != "0" || r.URL.Query().Get("max") != "50" {
				t.Errorf("unexpected query %s", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode([]AdminUser{{ID: "u1", Email: "a@example.test"}})
		case r.URL.Path == base+"/support/groups" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode([]GroupRef{{ID: "g1", Name: "admins"}})
		case len(r.URL.Path) > len(base)+1:
			name := r.URL.Path[len(base)+1:]
			rl, ok := roles[name]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			switch r.Method {
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(rl)
			case http.MethodPut:
				var in struct {
					Description string `json:"description"`
				}
				_ = json.NewDecoder(r.Body).Decode(&in)
				rl.Description = in.Description
				roles[name] = rl
				w.WriteHeader(http.StatusNoContent)
			case http.MethodDelete:
				delete(roles, name)
				w.WriteHeader(http.StatusNoContent)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}}

	a := newTestAdmin(f.server(t))
	ctx := context.Background()

	created, err := a.CreateClientRole(ctx, "c-uuid", CreateRoleInput{Name: "support", Description: "initial"})
	if err != nil || created.Name != "support" || created.Description != "initial" {
		t.Fatalf("CreateClientRole = %+v, %v", created, err)
	}
	firstID := created.ID
	if _, err := a.CreateClientRole(ctx, "c-uuid", CreateRoleInput{Name: "support"}); !errors.Is(err, ErrRoleExists) {
		t.Fatalf("duplicate create err = %v, want ErrRoleExists", err)
	}
	if err := a.UpdateClientRole(ctx, "c-uuid", "support", UpdateRoleInput{Description: "updated"}); err != nil {
		t.Fatalf("UpdateClientRole: %v", err)
	}
	got, err := a.GetClientRole(ctx, "c-uuid", "support")
	if err != nil || got.Description != "updated" {
		t.Fatalf("GetClientRole = %+v, %v", got, err)
	}
	list, err := a.ListClientRoles(ctx, "c-uuid")
	if err != nil || len(list) != 2 {
		t.Fatalf("ListClientRoles = %+v, %v", list, err)
	}

	if err := a.AddRoleComposites(ctx, "c-uuid", "support", "bo.user.read"); err != nil {
		t.Fatalf("AddRoleComposites: %v", err)
	}
	comp, err := a.GetRoleComposites(ctx, "c-uuid", "support")
	if err != nil || len(comp) != 1 || comp[0].Name != "bo.user.read" {
		t.Fatalf("GetRoleComposites = %+v, %v", comp, err)
	}
	if err := a.RemoveRoleComposites(ctx, "c-uuid", "support", "bo.user.read"); err != nil {
		t.Fatalf("RemoveRoleComposites: %v", err)
	}
	comp, err = a.GetRoleComposites(ctx, "c-uuid", "support")
	if err != nil || len(comp) != 0 {
		t.Fatalf("after remove composites = %+v, %v", comp, err)
	}

	users, err := a.ListClientRoleUsers(ctx, "c-uuid", "support", 0, 50)
	if err != nil || len(users) != 1 || users[0].ID != "u1" {
		t.Fatalf("ListClientRoleUsers = %+v, %v", users, err)
	}
	groups, err := a.ListClientRoleGroups(ctx, "c-uuid", "support", 0, 50)
	if err != nil || len(groups) != 1 || groups[0].Name != "admins" {
		t.Fatalf("ListClientRoleGroups = %+v, %v", groups, err)
	}

	// Deleting a role must evict its cached RoleRef so a recreated role resolves to the new ID.
	if err := a.DeleteClientRole(ctx, "c-uuid", "support"); err != nil {
		t.Fatalf("DeleteClientRole: %v", err)
	}
	if _, err := a.GetClientRole(ctx, "c-uuid", "support"); !errors.Is(err, ErrRoleNotFound) {
		t.Fatalf("want ErrRoleNotFound after delete, got %v", err)
	}
	recreated, err := a.CreateClientRole(ctx, "c-uuid", CreateRoleInput{Name: "support"})
	if err != nil || recreated.ID == firstID {
		t.Fatalf("recreated role should have a fresh ID: old=%s new=%+v err=%v", firstID, recreated, err)
	}
	ref, err := a.clientRole(ctx, "c-uuid", "support")
	if err != nil || ref.ID != recreated.ID {
		t.Fatalf("cached ref should match recreated ID %s, got %+v (%v)", recreated.ID, ref, err)
	}
}
