package keycloak

// Admin REST API client for the account flows (register, verify e-mail, reset password).
// Authenticates as a confidential service-account client (client_credentials).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

var (
	ErrUserExists       = errors.New("keycloak admin: user exists")
	ErrUserNotFound     = errors.New("keycloak admin: user not found")
	ErrPasswordRejected = errors.New("keycloak admin: password rejected by policy")
	ErrAdminUnavailable = errors.New("keycloak admin: unavailable")
)

type AdminConfig struct {
	BaseURL      string // e.g. http://127.0.0.1:8080 (no realm path)
	Realm        string
	ClientID     string
	ClientSecret string
}

type AdminUser struct {
	ID              string   `json:"id"`
	Username        string   `json:"username"`
	Email           string   `json:"email"`
	FirstName       string   `json:"firstName"`
	LastName        string   `json:"lastName"`
	Enabled         bool     `json:"enabled"`
	EmailVerified   bool     `json:"emailVerified"`
	RequiredActions []string `json:"requiredActions"`
}

type NewUser struct {
	Email     string
	FirstName string
	LastName  string
	Password  string
}

type AdminClient struct {
	cfg  AdminConfig
	http *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time
	sf     singleflight.Group
	now    func() time.Time

	clientIDs sync.Map // clientId -> internal id
	roleRefs  sync.Map // clientUUID/name -> RoleRef
}

func NewAdminClient(cfg AdminConfig, hc *http.Client) *AdminClient {
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	return &AdminClient{cfg: cfg, http: hc, now: time.Now}
}

func (a *AdminClient) adminURL(path string) string {
	return a.cfg.BaseURL + "/admin/realms/" + url.PathEscape(a.cfg.Realm) + path
}

func (a *AdminClient) accessToken(ctx context.Context) (string, error) {
	a.mu.Lock()
	if a.token != "" && a.now().Before(a.expiry) {
		t := a.token
		a.mu.Unlock()
		return t, nil
	}
	a.mu.Unlock()

	v, err, _ := a.sf.Do("token", func() (any, error) {
		form := url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {a.cfg.ClientID},
			"client_secret": {a.cfg.ClientSecret},
		}
		endpoint := a.cfg.BaseURL + "/realms/" + url.PathEscape(a.cfg.Realm) + "/protocol/openid-connect/token"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return "", fmt.Errorf("%w: token request", ErrAdminUnavailable)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := a.http.Do(req)
		if err != nil {
			return "", fmt.Errorf("%w: token network", ErrAdminUnavailable)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			return "", fmt.Errorf("%w: token status_%d", ErrAdminUnavailable, resp.StatusCode)
		}
		var body struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   int    `json:"expires_in"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil || body.AccessToken == "" {
			return "", fmt.Errorf("%w: token decode", ErrAdminUnavailable)
		}
		lifetime := time.Duration(body.ExpiresIn)*time.Second - 30*time.Second
		if lifetime < 5*time.Second {
			lifetime = 5 * time.Second
		}
		a.mu.Lock()
		a.token, a.expiry = body.AccessToken, a.now().Add(lifetime)
		a.mu.Unlock()
		return body.AccessToken, nil
	})
	if err != nil {
		return "", err
	}
	return v.(string), nil
}

func (a *AdminClient) dropToken() {
	a.mu.Lock()
	a.token = ""
	a.mu.Unlock()
}

func (a *AdminClient) do(ctx context.Context, method, path string, payload any) (int, http.Header, []byte, error) {
	var raw []byte
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("%w: encode", ErrAdminUnavailable)
		}
		raw = b
	}
	for attempt := 0; attempt < 2; attempt++ {
		token, err := a.accessToken(ctx)
		if err != nil {
			return 0, nil, nil, err
		}
		var body io.Reader
		if raw != nil {
			body = bytes.NewReader(raw)
		}
		req, err := http.NewRequestWithContext(ctx, method, a.adminURL(path), body)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("%w: request", ErrAdminUnavailable)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if raw != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := a.http.Do(req)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("%w: network", ErrAdminUnavailable)
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			a.dropToken()
			continue
		}
		return resp.StatusCode, resp.Header, data, nil
	}
	return 0, nil, nil, fmt.Errorf("%w: unauthorized", ErrAdminUnavailable)
}

func unexpected(op string, status int) error {
	return fmt.Errorf("%w: %s status_%d", ErrAdminUnavailable, op, status)
}

func (a *AdminClient) FindUserByEmail(ctx context.Context, email string) (*AdminUser, error) {
	q := url.Values{"email": {email}, "exact": {"true"}, "briefRepresentation": {"false"}, "max": {"2"}}
	status, _, data, err := a.do(ctx, http.MethodGet, "/users?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, unexpected("find", status)
	}
	var users []AdminUser
	if err := json.Unmarshal(data, &users); err != nil {
		return nil, fmt.Errorf("%w: find decode", ErrAdminUnavailable)
	}
	for i := range users {
		if strings.EqualFold(users[i].Email, email) {
			return &users[i], nil
		}
	}
	return nil, ErrUserNotFound
}

func (a *AdminClient) GetUser(ctx context.Context, id string) (*AdminUser, error) {
	status, _, data, err := a.do(ctx, http.MethodGet, "/users/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, ErrUserNotFound
	default:
		return nil, unexpected("get", status)
	}
	var u AdminUser
	if err := json.Unmarshal(data, &u); err != nil {
		return nil, fmt.Errorf("%w: get decode", ErrAdminUnavailable)
	}
	return &u, nil
}

func (a *AdminClient) CreateUser(ctx context.Context, in NewUser) (string, error) {
	payload := map[string]any{
		"username":        in.Email,
		"email":           in.Email,
		"firstName":       in.FirstName,
		"lastName":        in.LastName,
		"enabled":         true,
		"emailVerified":   false,
		"requiredActions": []string{"VERIFY_EMAIL"},
		"credentials":     []map[string]any{{"type": "password", "value": in.Password, "temporary": false}},
	}
	status, header, data, err := a.do(ctx, http.MethodPost, "/users", payload)
	if err != nil {
		return "", err
	}
	switch status {
	case http.StatusCreated:
	case http.StatusConflict:
		return "", ErrUserExists
	case http.StatusBadRequest:
		if isPasswordError(data) {
			return "", ErrPasswordRejected
		}
		return "", unexpected("create", status)
	default:
		return "", unexpected("create", status)
	}
	loc := header.Get("Location")
	id := loc[strings.LastIndex(loc, "/")+1:]
	if id == "" {
		return "", fmt.Errorf("%w: create no location", ErrAdminUnavailable)
	}
	return id, nil
}

func (a *AdminClient) MarkEmailVerified(ctx context.Context, id string) error {
	return a.updateUser(ctx, id, map[string]any{"emailVerified": true, "requiredActions": []string{}}, "verify")
}

func (a *AdminClient) UpdateName(ctx context.Context, id, firstName, lastName string) error {
	return a.updateUser(ctx, id, map[string]any{"firstName": firstName, "lastName": lastName}, "name")
}

func (a *AdminClient) updateUser(ctx context.Context, id string, patch map[string]any, op string) error {
	status, _, _, err := a.do(ctx, http.MethodPut, "/users/"+url.PathEscape(id), patch)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent, http.StatusOK:
		return nil
	case http.StatusNotFound:
		return ErrUserNotFound
	default:
		return unexpected(op, status)
	}
}

func (a *AdminClient) ResetPassword(ctx context.Context, id, password string) error {
	payload := map[string]any{"type": "password", "value": password, "temporary": false}
	status, _, _, err := a.do(ctx, http.MethodPut, "/users/"+url.PathEscape(id)+"/reset-password", payload)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent, http.StatusOK:
		return nil
	case http.StatusBadRequest:
		return ErrPasswordRejected
	case http.StatusNotFound:
		return ErrUserNotFound
	default:
		return unexpected("reset", status)
	}
}

func (a *AdminClient) LogoutUser(ctx context.Context, id string) error {
	status, _, _, err := a.do(ctx, http.MethodPost, "/users/"+url.PathEscape(id)+"/logout", nil)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent, http.StatusOK:
		return nil
	case http.StatusNotFound:
		return ErrUserNotFound
	default:
		return unexpected("logout", status)
	}
}

func isPasswordError(body []byte) bool {
	var e struct {
		Error        string `json:"error"`
		ErrorMessage string `json:"errorMessage"`
	}
	_ = json.Unmarshal(body, &e)
	msg := strings.ToLower(e.Error + " " + e.ErrorMessage)
	return strings.Contains(msg, "password")
}

// ErrClientNotFound is returned when a client id does not exist in the realm.
var ErrClientNotFound = errors.New("keycloak admin: client not found")

// ErrRoleNotFound is returned when a client role does not exist.
var ErrRoleNotFound = errors.New("keycloak admin: role not found")

// RoleRef is the minimal role representation the role-mapping endpoints accept.
type RoleRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ClientUUID resolves a clientId (e.g. "invitation-api") to its internal id. Results are cached
// for the lifetime of the client. Requires realm-management view-clients.
func (a *AdminClient) ClientUUID(ctx context.Context, clientID string) (string, error) {
	if v, ok := a.clientIDs.Load(clientID); ok {
		return v.(string), nil
	}
	q := url.Values{"clientId": {clientID}}
	status, _, data, err := a.do(ctx, http.MethodGet, "/clients?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", unexpected("client", status)
	}
	var clients []struct {
		ID       string `json:"id"`
		ClientID string `json:"clientId"`
	}
	if err := json.Unmarshal(data, &clients); err != nil {
		return "", fmt.Errorf("%w: client decode", ErrAdminUnavailable)
	}
	for _, c := range clients {
		if c.ClientID == clientID {
			a.clientIDs.Store(clientID, c.ID)
			return c.ID, nil
		}
	}
	return "", ErrClientNotFound
}

// UserClientRoles lists the client roles mapped directly to the user (not via groups or composites).
// Only direct mappings can be removed with RemoveUserClientRoles.
func (a *AdminClient) UserClientRoles(ctx context.Context, userID, clientUUID string) ([]string, error) {
	return a.userClientRoles(ctx, a.userClientRolesPath(userID, clientUUID), "user roles")
}

// UserEffectiveClientRoles lists every client role the user holds: direct mappings, roles inherited
// from groups and the roles composite roles expand to (what ends up in the access token).
func (a *AdminClient) UserEffectiveClientRoles(ctx context.Context, userID, clientUUID string) ([]string, error) {
	return a.userClientRoles(ctx, a.userClientRolesPath(userID, clientUUID)+"/composite", "user effective roles")
}

func (a *AdminClient) userClientRoles(ctx context.Context, path, what string) ([]string, error) {
	status, _, data, err := a.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, ErrUserNotFound
	default:
		return nil, unexpected(what, status)
	}
	var roles []RoleRef
	if err := json.Unmarshal(data, &roles); err != nil {
		return nil, fmt.Errorf("%w: %s decode", ErrAdminUnavailable, what)
	}
	names := make([]string, 0, len(roles))
	for _, r := range roles {
		names = append(names, r.Name)
	}
	return names, nil
}

// AddUserClientRoles maps the named client roles to the user. Adding a role the user already
// has is a no-op in Keycloak.
func (a *AdminClient) AddUserClientRoles(ctx context.Context, userID, clientUUID string, names ...string) error {
	return a.changeUserClientRoles(ctx, http.MethodPost, userID, clientUUID, names, "add roles")
}

// RemoveUserClientRoles removes the named client role mappings from the user.
func (a *AdminClient) RemoveUserClientRoles(ctx context.Context, userID, clientUUID string, names ...string) error {
	return a.changeUserClientRoles(ctx, http.MethodDelete, userID, clientUUID, names, "remove roles")
}

func (a *AdminClient) changeUserClientRoles(ctx context.Context, method, userID, clientUUID string, names []string, op string) error {
	if len(names) == 0 {
		return nil
	}
	refs := make([]RoleRef, 0, len(names))
	for _, n := range names {
		ref, err := a.clientRole(ctx, clientUUID, n)
		if err != nil {
			return err
		}
		refs = append(refs, ref)
	}
	status, _, _, err := a.do(ctx, method, a.userClientRolesPath(userID, clientUUID), refs)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent, http.StatusOK:
		return nil
	case http.StatusNotFound:
		return ErrUserNotFound
	default:
		return unexpected(op, status)
	}
}

func (a *AdminClient) clientRole(ctx context.Context, clientUUID, name string) (RoleRef, error) {
	key := clientUUID + "/" + name
	if v, ok := a.roleRefs.Load(key); ok {
		return v.(RoleRef), nil
	}
	status, _, data, err := a.do(ctx, http.MethodGet, "/clients/"+url.PathEscape(clientUUID)+"/roles/"+url.PathEscape(name), nil)
	if err != nil {
		return RoleRef{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return RoleRef{}, fmt.Errorf("%w: %s", ErrRoleNotFound, name)
	default:
		return RoleRef{}, unexpected("role", status)
	}
	var ref RoleRef
	if err := json.Unmarshal(data, &ref); err != nil || ref.ID == "" {
		return RoleRef{}, fmt.Errorf("%w: role decode", ErrAdminUnavailable)
	}
	a.roleRefs.Store(key, ref)
	return ref, nil
}

func (a *AdminClient) userClientRolesPath(userID, clientUUID string) string {
	return "/users/" + url.PathEscape(userID) + "/role-mappings/clients/" + url.PathEscape(clientUUID)
}
