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
	ErrGroupNotFound    = errors.New("keycloak admin: group not found")
	ErrRoleExists       = errors.New("keycloak admin: role exists")
	ErrPasswordRejected = errors.New("keycloak admin: password rejected by policy")
	ErrAdminUnavailable = errors.New("keycloak admin: unavailable")
)

type GroupRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
}

// ExecuteActionOptions configures optional query parameters for ExecuteActionsEmail.
type ExecuteActionOptions struct {
	ClientID    string
	RedirectURI string
	Lifespan    int // seconds; 0 uses Keycloak realm default
}

type ClientRole struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Composite   bool   `json:"composite,omitempty"`
	ClientRole  bool   `json:"clientRole,omitempty"`
	ContainerID string `json:"containerId,omitempty"`
}

type CreateRoleInput struct {
	Name        string
	Description string
}

type UpdateRoleInput struct {
	Description string
}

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

// SetUserEnabled enables or disables the user account in Keycloak (e.g. admin suspend/activate).
func (a *AdminClient) SetUserEnabled(ctx context.Context, id string, enabled bool) error {
	return a.updateUser(ctx, id, map[string]any{"enabled": enabled}, "enabled")
}

// ExecuteActionsEmail asks Keycloak to send an action e-mail (e.g. ["UPDATE_PASSWORD"]) to the user.
func (a *AdminClient) ExecuteActionsEmail(ctx context.Context, id string, actions []string, opts ...ExecuteActionOptions) error {
	if len(actions) == 0 {
		return nil
	}
	path := "/users/" + url.PathEscape(id) + "/execute-actions-email"
	if len(opts) > 0 {
		o := opts[0]
		q := url.Values{}
		if o.ClientID != "" {
			q.Set("client_id", o.ClientID)
		}
		if o.RedirectURI != "" {
			q.Set("redirect_uri", o.RedirectURI)
		}
		if o.Lifespan > 0 {
			q.Set("lifespan", fmt.Sprintf("%d", o.Lifespan))
		}
		if encoded := q.Encode(); encoded != "" {
			path += "?" + encoded
		}
	}
	status, _, _, err := a.do(ctx, http.MethodPut, path, actions)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent, http.StatusOK:
		return nil
	case http.StatusNotFound:
		return ErrUserNotFound
	default:
		return unexpected("execute actions", status)
	}
}

// ListGroups lists realm groups, optionally filtered by search substring.
func (a *AdminClient) ListGroups(ctx context.Context, search string) ([]GroupRef, error) {
	q := url.Values{"briefRepresentation": {"true"}}
	if s := strings.TrimSpace(search); s != "" {
		q.Set("search", s)
	}
	status, _, data, err := a.do(ctx, http.MethodGet, "/groups?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, unexpected("groups", status)
	}
	var groups []GroupRef
	if err := json.Unmarshal(data, &groups); err != nil {
		return nil, fmt.Errorf("%w: groups decode", ErrAdminUnavailable)
	}
	return groups, nil
}

// FindGroupByName looks up a top-level realm group with the exact name.
func (a *AdminClient) FindGroupByName(ctx context.Context, name string) (GroupRef, error) {
	q := url.Values{"search": {name}, "exact": {"true"}, "briefRepresentation": {"true"}}
	status, _, data, err := a.do(ctx, http.MethodGet, "/groups?"+q.Encode(), nil)
	if err != nil {
		return GroupRef{}, err
	}
	if status != http.StatusOK {
		return GroupRef{}, unexpected("find group", status)
	}
	var groups []GroupRef
	if err := json.Unmarshal(data, &groups); err != nil {
		return GroupRef{}, fmt.Errorf("%w: find group decode", ErrAdminUnavailable)
	}
	for _, g := range groups {
		if g.Name == name {
			return g, nil
		}
	}
	return GroupRef{}, ErrGroupNotFound
}

// UserGroups lists the groups the user currently belongs to.
func (a *AdminClient) UserGroups(ctx context.Context, userID string) ([]GroupRef, error) {
	status, _, data, err := a.do(ctx, http.MethodGet, "/users/"+url.PathEscape(userID)+"/groups?briefRepresentation=true", nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, ErrUserNotFound
	default:
		return nil, unexpected("user groups", status)
	}
	var groups []GroupRef
	if err := json.Unmarshal(data, &groups); err != nil {
		return nil, fmt.Errorf("%w: user groups decode", ErrAdminUnavailable)
	}
	return groups, nil
}

// AddUserToGroup adds the user to the given Keycloak group.
func (a *AdminClient) AddUserToGroup(ctx context.Context, userID, groupID string) error {
	return a.changeUserGroup(ctx, http.MethodPut, userID, groupID, "add user group")
}

// RemoveUserFromGroup removes the user from the given Keycloak group.
func (a *AdminClient) RemoveUserFromGroup(ctx context.Context, userID, groupID string) error {
	return a.changeUserGroup(ctx, http.MethodDelete, userID, groupID, "remove user group")
}

func (a *AdminClient) changeUserGroup(ctx context.Context, method, userID, groupID, op string) error {
	path := "/users/" + url.PathEscape(userID) + "/groups/" + url.PathEscape(groupID)
	status, _, _, err := a.do(ctx, method, path, nil)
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

// GroupClientRoles lists the client roles mapped to a group for the given client UUID.
func (a *AdminClient) GroupClientRoles(ctx context.Context, groupID, clientUUID string) ([]RoleRef, error) {
	path := "/groups/" + url.PathEscape(groupID) + "/role-mappings/clients/" + url.PathEscape(clientUUID)
	status, _, data, err := a.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, ErrGroupNotFound
	default:
		return nil, unexpected("group roles", status)
	}
	var roles []RoleRef
	if err := json.Unmarshal(data, &roles); err != nil {
		return nil, fmt.Errorf("%w: group roles decode", ErrAdminUnavailable)
	}
	return roles, nil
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

func (a *AdminClient) clientRolePath(clientUUID, name string) string {
	return "/clients/" + url.PathEscape(clientUUID) + "/roles/" + url.PathEscape(name)
}

// InvalidateRoleCache drops cached RoleRef entries for a client role (or all roles of clientUUID when name is empty).
func (a *AdminClient) InvalidateRoleCache(clientUUID, name string) {
	if name != "" {
		a.roleRefs.Delete(clientUUID + "/" + name)
		return
	}
	prefix := clientUUID + "/"
	a.roleRefs.Range(func(k, _ any) bool {
		if ks, ok := k.(string); ok && strings.HasPrefix(ks, prefix) {
			a.roleRefs.Delete(k)
		}
		return true
	})
}

// ListClientRoles lists every role belonging to clientUUID.
func (a *AdminClient) ListClientRoles(ctx context.Context, clientUUID string) ([]ClientRole, error) {
	path := "/clients/" + url.PathEscape(clientUUID) + "/roles?briefRepresentation=false"
	status, _, data, err := a.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, ErrClientNotFound
	default:
		return nil, unexpected("list roles", status)
	}
	var roles []ClientRole
	if err := json.Unmarshal(data, &roles); err != nil {
		return nil, fmt.Errorf("%w: list roles decode", ErrAdminUnavailable)
	}
	return roles, nil
}

// GetClientRole fetches one client role by name and refreshes its cached RoleRef.
func (a *AdminClient) GetClientRole(ctx context.Context, clientUUID, name string) (*ClientRole, error) {
	status, _, data, err := a.do(ctx, http.MethodGet, a.clientRolePath(clientUUID, name), nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		a.InvalidateRoleCache(clientUUID, name)
		return nil, fmt.Errorf("%w: %s", ErrRoleNotFound, name)
	default:
		return nil, unexpected("get role", status)
	}
	var role ClientRole
	if err := json.Unmarshal(data, &role); err != nil || role.ID == "" {
		return nil, fmt.Errorf("%w: get role decode", ErrAdminUnavailable)
	}
	a.roleRefs.Store(clientUUID+"/"+name, RoleRef{ID: role.ID, Name: role.Name})
	return &role, nil
}

// CreateClientRole creates a new role on clientUUID and returns its full representation.
// Requires realm-management manage-clients.
func (a *AdminClient) CreateClientRole(ctx context.Context, clientUUID string, in CreateRoleInput) (*ClientRole, error) {
	payload := map[string]any{
		"name":        in.Name,
		"description": in.Description,
		"clientRole":  true,
	}
	path := "/clients/" + url.PathEscape(clientUUID) + "/roles"
	status, _, _, err := a.do(ctx, http.MethodPost, path, payload)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusCreated, http.StatusNoContent, http.StatusOK:
		return a.GetClientRole(ctx, clientUUID, in.Name)
	case http.StatusConflict:
		return nil, ErrRoleExists
	case http.StatusNotFound:
		return nil, ErrClientNotFound
	default:
		return nil, unexpected("create role", status)
	}
}

// UpdateClientRole updates the description of an existing client role (Keycloak role names are immutable here).
func (a *AdminClient) UpdateClientRole(ctx context.Context, clientUUID, name string, in UpdateRoleInput) error {
	payload := map[string]any{
		"name":        name,
		"description": in.Description,
	}
	status, _, _, err := a.do(ctx, http.MethodPut, a.clientRolePath(clientUUID, name), payload)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent, http.StatusOK:
		return nil
	case http.StatusNotFound:
		a.InvalidateRoleCache(clientUUID, name)
		return fmt.Errorf("%w: %s", ErrRoleNotFound, name)
	default:
		return unexpected("update role", status)
	}
}

// DeleteClientRole deletes a client role and invalidates its cached RoleRef.
func (a *AdminClient) DeleteClientRole(ctx context.Context, clientUUID, name string) error {
	status, _, _, err := a.do(ctx, http.MethodDelete, a.clientRolePath(clientUUID, name), nil)
	if err != nil {
		return err
	}
	a.InvalidateRoleCache(clientUUID, name)
	switch status {
	case http.StatusNoContent, http.StatusOK:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("%w: %s", ErrRoleNotFound, name)
	default:
		return unexpected("delete role", status)
	}
}

// GetRoleComposites lists the child roles of clientUUID that belong to the composite role `name`.
func (a *AdminClient) GetRoleComposites(ctx context.Context, clientUUID, name string) ([]RoleRef, error) {
	path := a.clientRolePath(clientUUID, name) + "/composites/clients/" + url.PathEscape(clientUUID)
	status, _, data, err := a.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, fmt.Errorf("%w: %s", ErrRoleNotFound, name)
	default:
		return nil, unexpected("role composites", status)
	}
	var roles []RoleRef
	if err := json.Unmarshal(data, &roles); err != nil {
		return nil, fmt.Errorf("%w: role composites decode", ErrAdminUnavailable)
	}
	return roles, nil
}

// AddRoleComposites adds child client roles (on the same clientUUID) to composite role `name`.
func (a *AdminClient) AddRoleComposites(ctx context.Context, clientUUID, name string, roleNames ...string) error {
	return a.changeRoleComposites(ctx, http.MethodPost, clientUUID, name, roleNames, "add composites")
}

// RemoveRoleComposites removes child client roles from composite role `name`.
func (a *AdminClient) RemoveRoleComposites(ctx context.Context, clientUUID, name string, roleNames ...string) error {
	return a.changeRoleComposites(ctx, http.MethodDelete, clientUUID, name, roleNames, "remove composites")
}

func (a *AdminClient) changeRoleComposites(ctx context.Context, method, clientUUID, name string, roleNames []string, op string) error {
	if len(roleNames) == 0 {
		return nil
	}
	refs := make([]RoleRef, 0, len(roleNames))
	for _, rn := range roleNames {
		ref, err := a.clientRole(ctx, clientUUID, rn)
		if err != nil {
			return err
		}
		refs = append(refs, ref)
	}
	path := a.clientRolePath(clientUUID, name) + "/composites"
	status, _, _, err := a.do(ctx, method, path, refs)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent, http.StatusOK:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("%w: %s", ErrRoleNotFound, name)
	default:
		return unexpected(op, status)
	}
}

// ListClientRoleUsers lists users directly assigned to the given client role.
func (a *AdminClient) ListClientRoleUsers(ctx context.Context, clientUUID, name string, first, max int) ([]AdminUser, error) {
	path := appendPagination(a.clientRolePath(clientUUID, name)+"/users", first, max)
	status, _, data, err := a.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, fmt.Errorf("%w: %s", ErrRoleNotFound, name)
	default:
		return nil, unexpected("role users", status)
	}
	var users []AdminUser
	if err := json.Unmarshal(data, &users); err != nil {
		return nil, fmt.Errorf("%w: role users decode", ErrAdminUnavailable)
	}
	return users, nil
}

// ListClientRoleGroups lists groups assigned to the given client role.
func (a *AdminClient) ListClientRoleGroups(ctx context.Context, clientUUID, name string, first, max int) ([]GroupRef, error) {
	path := appendPagination(a.clientRolePath(clientUUID, name)+"/groups", first, max)
	status, _, data, err := a.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, fmt.Errorf("%w: %s", ErrRoleNotFound, name)
	default:
		return nil, unexpected("role groups", status)
	}
	var groups []GroupRef
	if err := json.Unmarshal(data, &groups); err != nil {
		return nil, fmt.Errorf("%w: role groups decode", ErrAdminUnavailable)
	}
	return groups, nil
}

func appendPagination(path string, first, max int) string {
	q := url.Values{}
	if first >= 0 {
		q.Set("first", fmt.Sprintf("%d", first))
	}
	if max > 0 {
		q.Set("max", fmt.Sprintf("%d", max))
	}
	if encoded := q.Encode(); encoded != "" {
		return path + "?" + encoded
	}
	return path
}
