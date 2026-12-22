package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeKeycloak struct {
	tokenCalls atomic.Int32
	reject401  atomic.Int32
	handler    func(w http.ResponseWriter, r *http.Request)
}

func (f *fakeKeycloak) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/realms/yuyuid/protocol/openid-connect/token" {
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("client_secret") != "s3cret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			f.tokenCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 300})
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/admin/realms/yuyuid/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if f.reject401.Load() > 0 {
			f.reject401.Add(-1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.handler(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestAdmin(srv *httptest.Server) *AdminClient {
	return NewAdminClient(AdminConfig{BaseURL: srv.URL, Realm: "yuyuid", ClientID: "app-admin", ClientSecret: "s3cret"}, srv.Client())
}

func TestAdminTokenIsCachedAndRefreshedOn401(t *testing.T) {
	f := &fakeKeycloak{handler: func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]AdminUser{})
	}}
	a := newTestAdmin(f.server(t))
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := a.FindUserByEmail(ctx, "x@example.test"); !errors.Is(err, ErrUserNotFound) {
			t.Fatalf("want ErrUserNotFound, got %v", err)
		}
	}
	if got := f.tokenCalls.Load(); got != 1 {
		t.Fatalf("token should be cached, got %d token calls", got)
	}
	f.reject401.Store(1)
	if _, err := a.FindUserByEmail(ctx, "x@example.test"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("retry after 401: %v", err)
	}
	if got := f.tokenCalls.Load(); got != 2 {
		t.Fatalf("401 should force one new token, got %d", got)
	}
}

func TestAdminTokenExpiry(t *testing.T) {
	f := &fakeKeycloak{handler: func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode([]AdminUser{}) }}
	a := newTestAdmin(f.server(t))
	now := time.Now()
	a.now = func() time.Time { return now }
	_, _ = a.FindUserByEmail(context.Background(), "a@example.test")
	now = now.Add(271 * time.Second)
	_, _ = a.FindUserByEmail(context.Background(), "a@example.test")
	if got := f.tokenCalls.Load(); got != 2 {
		t.Fatalf("expired token should be refreshed, got %d", got)
	}
}

func TestAdminBadSecretIsUnavailable(t *testing.T) {
	f := &fakeKeycloak{handler: func(w http.ResponseWriter, r *http.Request) {}}
	srv := f.server(t)
	a := NewAdminClient(AdminConfig{BaseURL: srv.URL, Realm: "yuyuid", ClientID: "app-admin", ClientSecret: "wrong"}, srv.Client())
	if _, err := a.FindUserByEmail(context.Background(), "a@example.test"); !errors.Is(err, ErrAdminUnavailable) {
		t.Fatalf("want ErrAdminUnavailable, got %v", err)
	}
}

func TestFindUserByEmailExactMatch(t *testing.T) {
	f := &fakeKeycloak{handler: func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("exact") != "true" || q.Get("email") != "ana@example.test" {
			t.Errorf("unexpected query %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode([]AdminUser{
			{ID: "1", Email: "ANA@example.test", EmailVerified: true, Enabled: true},
		})
	}}
	u, err := newTestAdmin(f.server(t)).FindUserByEmail(context.Background(), "ana@example.test")
	if err != nil || u.ID != "1" || !u.EmailVerified {
		t.Fatalf("got %+v, %v", u, err)
	}
}

func TestCreateUser(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"created", http.StatusCreated, "", nil},
		{"conflict", http.StatusConflict, `{"errorMessage":"User exists with same username"}`, ErrUserExists},
		{"policy", http.StatusBadRequest, `{"error":"invalidPasswordMinLengthMessage","errorMessage":"Invalid password: minimum length 8."}`, ErrPasswordRejected},
		{"other400", http.StatusBadRequest, `{"errorMessage":"error-invalid-email"}`, ErrAdminUnavailable},
		{"5xx", http.StatusInternalServerError, "", ErrAdminUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeKeycloak{handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/admin/realms/yuyuid/users" {
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
				}
				var body map[string]any
				raw, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(raw, &body)
				if body["username"] != "ana@example.test" || body["emailVerified"] != false {
					t.Errorf("bad payload %v", body)
				}
				if tc.status == http.StatusCreated {
					w.Header().Set("Location", "http://kc/admin/realms/yuyuid/users/abc-123")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}}
			id, err := newTestAdmin(f.server(t)).CreateUser(context.Background(), NewUser{Email: "ana@example.test", FirstName: "Ana", Password: "secret-pass"})
			if tc.want == nil {
				if err != nil || id != "abc-123" {
					t.Fatalf("got %q, %v", id, err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}

func TestMarkEmailVerifiedResetLogout(t *testing.T) {
	var calls []string
	f := &fakeKeycloak{handler: func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(raw))
		if strings.HasSuffix(r.URL.Path, "/reset-password") && strings.Contains(string(raw), `"short"`) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalidPasswordMinLengthMessage"}`))
			return
		}
		if strings.Contains(r.URL.Path, "/missing") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}}
	a := newTestAdmin(f.server(t))
	ctx := context.Background()
	if err := a.MarkEmailVerified(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if err := a.ResetPassword(ctx, "u1", "a-good-password"); err != nil {
		t.Fatal(err)
	}
	if err := a.ResetPassword(ctx, "u1", "short"); !errors.Is(err, ErrPasswordRejected) {
		t.Fatalf("want ErrPasswordRejected, got %v", err)
	}
	if err := a.LogoutUser(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if err := a.UpdateName(ctx, "missing", "A", ""); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("want ErrUserNotFound, got %v", err)
	}
	if !strings.Contains(calls[0], `PUT /admin/realms/yuyuid/users/u1 {"emailVerified":true,"requiredActions":[]}`) {
		t.Fatalf("verify call = %s", calls[0])
	}
	if !strings.HasPrefix(calls[3], "POST /admin/realms/yuyuid/users/u1/logout") {
		t.Fatalf("logout call = %s", calls[3])
	}
}

func TestAdminErrorsDoNotLeakSecrets(t *testing.T) {
	f := &fakeKeycloak{handler: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) }}
	_, err := newTestAdmin(f.server(t)).CreateUser(context.Background(), NewUser{Email: "ana@example.test", Password: "very-secret-pw"})
	if err == nil || strings.Contains(err.Error(), "very-secret-pw") || strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "ana@") {
		t.Fatalf("error must be a category only: %v", err)
	}
}

func TestSetUserEnabledAndExecuteActionsEmail(t *testing.T) {
	var calls []string
	f := &fakeKeycloak{handler: func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.RequestURI()+" "+string(raw))
		if strings.Contains(r.URL.Path, "/missing") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if strings.Contains(r.URL.Path, "/boom") {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}}
	a := newTestAdmin(f.server(t))
	ctx := context.Background()

	if err := a.SetUserEnabled(ctx, "u1", false); err != nil {
		t.Fatalf("SetUserEnabled false: %v", err)
	}
	if err := a.SetUserEnabled(ctx, "u1", true); err != nil {
		t.Fatalf("SetUserEnabled true: %v", err)
	}
	if err := a.SetUserEnabled(ctx, "missing", false); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("want ErrUserNotFound, got %v", err)
	}
	if err := a.ExecuteActionsEmail(ctx, "u1", []string{"UPDATE_PASSWORD"}, ExecuteActionOptions{
		ClientID:    "invitation-web",
		RedirectURI: "https://app.example.test",
		Lifespan:    3600,
	}); err != nil {
		t.Fatalf("ExecuteActionsEmail: %v", err)
	}
	if err := a.ExecuteActionsEmail(ctx, "u1", nil); err != nil {
		t.Fatalf("empty actions should be no-op: %v", err)
	}
	if err := a.ExecuteActionsEmail(ctx, "missing", []string{"UPDATE_PASSWORD"}); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("want ErrUserNotFound, got %v", err)
	}
	if err := a.ExecuteActionsEmail(ctx, "boom", []string{"UPDATE_PASSWORD"}); !errors.Is(err, ErrAdminUnavailable) {
		t.Fatalf("want ErrAdminUnavailable, got %v", err)
	}
	if !strings.Contains(calls[0], `PUT /admin/realms/yuyuid/users/u1 {"enabled":false}`) {
		t.Fatalf("disable call = %s", calls[0])
	}
	if !strings.Contains(calls[3], "PUT /admin/realms/yuyuid/users/u1/execute-actions-email?") ||
		!strings.Contains(calls[3], "client_id=invitation-web") ||
		!strings.Contains(calls[3], "lifespan=3600") ||
		!strings.Contains(calls[3], `["UPDATE_PASSWORD"]`) {
		t.Fatalf("execute-actions call = %s", calls[3])
	}
}

func TestGroupOperations(t *testing.T) {
	var joined []string
	f := &fakeKeycloak{handler: func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/realms/yuyuid/groups":
			q := r.URL.Query()
			if q.Get("search") == "missing" {
				_ = json.NewEncoder(w).Encode([]GroupRef{})
				return
			}
			_ = json.NewEncoder(w).Encode([]GroupRef{
				{ID: "g-ops", Name: "business-operators", Path: "/business-operators"},
				{ID: "g-adm", Name: "admins", Path: "/admins"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/admin/realms/yuyuid/users/u1/groups":
			_ = json.NewEncoder(w).Encode([]GroupRef{{ID: "g-ops", Name: "business-operators"}})
		case r.Method == http.MethodGet && r.URL.Path == "/admin/realms/yuyuid/users/ghost/groups":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPut && r.URL.Path == "/admin/realms/yuyuid/users/u1/groups/g-ops":
			joined = append(joined, "add:g-ops")
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == "/admin/realms/yuyuid/users/u1/groups/g-ops":
			joined = append(joined, "del:g-ops")
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/admin/realms/yuyuid/groups/g-ops/role-mappings/clients/c-uuid":
			_ = json.NewEncoder(w).Encode([]RoleRef{{ID: "r-op", Name: "user:business:operator"}})
		case r.Method == http.MethodGet && r.URL.Path == "/admin/realms/yuyuid/groups/missing/role-mappings/clients/c-uuid":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}}
	a := newTestAdmin(f.server(t))
	ctx := context.Background()

	all, err := a.ListGroups(ctx, "")
	if err != nil || len(all) != 2 {
		t.Fatalf("ListGroups = %+v, %v", all, err)
	}
	g, err := a.FindGroupByName(ctx, "business-operators")
	if err != nil || g.ID != "g-ops" {
		t.Fatalf("FindGroupByName = %+v, %v", g, err)
	}
	if _, err := a.FindGroupByName(ctx, "missing"); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("want ErrGroupNotFound, got %v", err)
	}
	ug, err := a.UserGroups(ctx, "u1")
	if err != nil || len(ug) != 1 || ug[0].Name != "business-operators" {
		t.Fatalf("UserGroups = %+v, %v", ug, err)
	}
	if _, err := a.UserGroups(ctx, "ghost"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("want ErrUserNotFound, got %v", err)
	}
	if err := a.AddUserToGroup(ctx, "u1", "g-ops"); err != nil {
		t.Fatalf("AddUserToGroup: %v", err)
	}
	if err := a.RemoveUserFromGroup(ctx, "u1", "g-ops"); err != nil {
		t.Fatalf("RemoveUserFromGroup: %v", err)
	}
	if err := a.AddUserToGroup(ctx, "ghost", "g-ops"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("want ErrUserNotFound, got %v", err)
	}
	if len(joined) != 2 || joined[0] != "add:g-ops" || joined[1] != "del:g-ops" {
		t.Fatalf("joined = %v", joined)
	}
	gr, err := a.GroupClientRoles(ctx, "g-ops", "c-uuid")
	if err != nil || len(gr) != 1 || gr[0].Name != "user:business:operator" {
		t.Fatalf("GroupClientRoles = %+v, %v", gr, err)
	}
	if _, err := a.GroupClientRoles(ctx, "missing", "c-uuid"); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("want ErrGroupNotFound, got %v", err)
	}
}
