package sso

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Describe struct {
	Audience string   `json:"audience"`
	Tenant   string   `json:"tenant"`
	ClientID string   `json:"client_id"`
	Scopes   []string `json:"scopes"`
}

type ListOptions struct {
	Page    int
	PerPage int
	Query   string
}

type Page[T any] struct {
	Start  int `json:"start"`
	Limit  int `json:"limit"`
	Length int `json:"length"`
	Total  int `json:"total"`
	Items  []T `json:"-"`
}

func listResource[T any](ctx context.Context, c *Client, resource, key string, options ListOptions) (Page[T], error) {
	values := url.Values{
		"page":           {strconv.Itoa(max(options.Page, 0))},
		"per_page":       {strconv.Itoa(options.PerPage)},
		"include_totals": {"true"},
	}
	if options.PerPage <= 0 {
		values.Set("per_page", "50")
	}
	if options.Query != "" {
		values.Set("q", options.Query)
	}
	var raw struct {
		Start  int
		Limit  int
		Length int
		Total  int
	}
	var envelope map[string]json.RawMessage
	if err := c.Do(ctx, http.MethodGet, resource+"?"+values.Encode(), nil, &envelope); err != nil {
		return Page[T]{}, err
	}
	decode := func(name string, target any) error {
		if data := envelope[name]; len(data) > 0 {
			return json.Unmarshal(data, target)
		}
		return nil
	}
	if err := decode("start", &raw.Start); err != nil {
		return Page[T]{}, fmt.Errorf("sso: 解码 start: %w", err)
	}
	if err := decode("limit", &raw.Limit); err != nil {
		return Page[T]{}, fmt.Errorf("sso: 解码 limit: %w", err)
	}
	if err := decode("length", &raw.Length); err != nil {
		return Page[T]{}, fmt.Errorf("sso: 解码 length: %w", err)
	}
	if err := decode("total", &raw.Total); err != nil {
		return Page[T]{}, fmt.Errorf("sso: 解码 total: %w", err)
	}
	items := make([]T, 0)
	if err := decode(key, &items); err != nil {
		return Page[T]{}, fmt.Errorf("sso: 解码 %s: %w", key, err)
	}
	return Page[T]{Start: raw.Start, Limit: raw.Limit, Length: raw.Length, Total: raw.Total, Items: items}, nil
}

type Application struct {
	ClientID                string          `json:"client_id"`
	RealmID                 string          `json:"realm_id"`
	Name                    string          `json:"name"`
	Description             string          `json:"description"`
	LogoURI                 string          `json:"logo_uri"`
	AppType                 string          `json:"app_type"`
	TokenEndpointAuthMethod string          `json:"token_endpoint_auth_method"`
	Callbacks               []string        `json:"callbacks"`
	AllowedLogoutURLs       []string        `json:"allowed_logout_urls"`
	WebOrigins              []string        `json:"web_origins"`
	GrantTypes              []string        `json:"grant_types"`
	IsFirstParty            bool            `json:"is_first_party"`
	RequirePKCE             bool            `json:"require_pkce"`
	OrganizationUsage       string          `json:"organization_usage"`
	TokenLifetime           json.RawMessage `json:"token_lifetime"`
	RefreshTokenPolicy      json.RawMessage `json:"refresh_token_policy"`
	ClientMetadata          json.RawMessage `json:"client_metadata"`
	HasClientSecret         bool            `json:"has_client_secret"`
	ClientSecret            string          `json:"client_secret,omitempty"`
	CreatedAt               time.Time       `json:"created_at"`
	UpdatedAt               time.Time       `json:"updated_at"`
}

type CreateApplicationInput struct {
	Name                    string   `json:"name,omitempty"`
	Description             string   `json:"description,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	AppType                 string   `json:"app_type,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	Callbacks               []string `json:"callbacks,omitempty"`
	AllowedLogoutURLs       []string `json:"allowed_logout_urls,omitempty"`
	WebOrigins              []string `json:"web_origins,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	IsFirstParty            *bool    `json:"is_first_party,omitempty"`
	RequirePKCE             *bool    `json:"require_pkce,omitempty"`
	OrganizationUsage       string   `json:"organization_usage,omitempty"`
	TokenLifetime           any      `json:"token_lifetime,omitempty"`
	RefreshTokenPolicy      any      `json:"refresh_token_policy,omitempty"`
	ClientMetadata          any      `json:"client_metadata,omitempty"`
}

// UpdateApplicationInput uses pointers so callers can distinguish "unchanged"
// from an explicit zero value such as clearing all callback URLs.
type UpdateApplicationInput struct {
	Name               *string         `json:"name,omitempty"`
	Description        *string         `json:"description,omitempty"`
	LogoURI            *string         `json:"logo_uri,omitempty"`
	Callbacks          *[]string       `json:"callbacks,omitempty"`
	AllowedLogoutURLs  *[]string       `json:"allowed_logout_urls,omitempty"`
	WebOrigins         *[]string       `json:"web_origins,omitempty"`
	GrantTypes         *[]string       `json:"grant_types,omitempty"`
	IsFirstParty       *bool           `json:"is_first_party,omitempty"`
	RequirePKCE        *bool           `json:"require_pkce,omitempty"`
	OrganizationUsage  *string         `json:"organization_usage,omitempty"`
	TokenLifetime      json.RawMessage `json:"token_lifetime,omitempty"`
	RefreshTokenPolicy json.RawMessage `json:"refresh_token_policy,omitempty"`
	ClientMetadata     json.RawMessage `json:"client_metadata,omitempty"`
}

type ApplicationsService struct{ client *Client }

func (s ApplicationsService) List(ctx context.Context, o ListOptions) (Page[Application], error) {
	return listResource[Application](ctx, s.client, "/clients", "clients", o)
}
func (s ApplicationsService) Get(ctx context.Context, id string) (Application, error) {
	var out Application
	err := s.client.Do(ctx, http.MethodGet, "/clients/"+url.PathEscape(id), nil, &out)
	return out, err
}
func (s ApplicationsService) Create(ctx context.Context, in CreateApplicationInput) (Application, error) {
	var out Application
	err := s.client.Do(ctx, http.MethodPost, "/clients", in, &out)
	return out, err
}
func (s ApplicationsService) Update(ctx context.Context, id string, in UpdateApplicationInput) (Application, error) {
	var out Application
	err := s.client.Do(ctx, http.MethodPatch, "/clients/"+url.PathEscape(id), in, &out)
	return out, err
}
func (s ApplicationsService) Delete(ctx context.Context, id string) error {
	return s.client.Do(ctx, http.MethodDelete, "/clients/"+url.PathEscape(id), nil, nil)
}

type Scope struct {
	Value       string `json:"value"`
	Description string `json:"description"`
}
type API struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	Identifier         string    `json:"identifier"`
	Scopes             []Scope   `json:"scopes"`
	SigningAlg         string    `json:"signing_alg"`
	TokenLifetime      int       `json:"token_lifetime"`
	AllowOfflineAccess bool      `json:"allow_offline_access"`
	EnforcePolicies    bool      `json:"enforce_policies"`
	TokenDialect       string    `json:"token_dialect"`
	IsSystem           bool      `json:"is_system"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}
type CreateAPIInput struct {
	Name               string  `json:"name,omitempty"`
	Identifier         string  `json:"identifier,omitempty"`
	Scopes             []Scope `json:"scopes,omitempty"`
	SigningAlg         string  `json:"signing_alg,omitempty"`
	TokenLifetime      int     `json:"token_lifetime,omitempty"`
	AllowOfflineAccess *bool   `json:"allow_offline_access,omitempty"`
	EnforcePolicies    *bool   `json:"enforce_policies,omitempty"`
	TokenDialect       string  `json:"token_dialect,omitempty"`
}

type UpdateAPIInput struct {
	Name               *string  `json:"name,omitempty"`
	Scopes             *[]Scope `json:"scopes,omitempty"`
	SigningAlg         *string  `json:"signing_alg,omitempty"`
	TokenLifetime      *int     `json:"token_lifetime,omitempty"`
	AllowOfflineAccess *bool    `json:"allow_offline_access,omitempty"`
	EnforcePolicies    *bool    `json:"enforce_policies,omitempty"`
	TokenDialect       *string  `json:"token_dialect,omitempty"`
}
type APIsService struct{ client *Client }

func (s APIsService) List(ctx context.Context, o ListOptions) (Page[API], error) {
	return listResource[API](ctx, s.client, "/resource-servers", "resource_servers", o)
}
func (s APIsService) Get(ctx context.Context, id string) (API, error) {
	var out API
	err := s.client.Do(ctx, http.MethodGet, "/resource-servers/"+url.PathEscape(id), nil, &out)
	return out, err
}
func (s APIsService) Create(ctx context.Context, in CreateAPIInput) (API, error) {
	var out API
	err := s.client.Do(ctx, http.MethodPost, "/resource-servers", in, &out)
	return out, err
}
func (s APIsService) Update(ctx context.Context, id string, in UpdateAPIInput) (API, error) {
	var out API
	err := s.client.Do(ctx, http.MethodPatch, "/resource-servers/"+url.PathEscape(id), in, &out)
	return out, err
}
func (s APIsService) Delete(ctx context.Context, id string) error {
	return s.client.Do(ctx, http.MethodDelete, "/resource-servers/"+url.PathEscape(id), nil, nil)
}

type Connection struct {
	ID                 string          `json:"id"`
	Name               string          `json:"name"`
	DisplayName        string          `json:"display_name"`
	Strategy           string          `json:"strategy"`
	Options            json.RawMessage `json:"options"`
	EnabledClients     []string        `json:"enabled_clients"`
	IsDomainConnection bool            `json:"is_domain_connection"`
	HasClientSecret    bool            `json:"has_client_secret"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}
type ConnectionsService struct{ client *Client }

func (s ConnectionsService) List(ctx context.Context, o ListOptions) (Page[Connection], error) {
	return listResource[Connection](ctx, s.client, "/connections", "connections", o)
}
func (s ConnectionsService) Get(ctx context.Context, id string) (Connection, error) {
	var out Connection
	err := s.client.Do(ctx, http.MethodGet, "/connections/"+url.PathEscape(id), nil, &out)
	return out, err
}

type User struct {
	UserID          string          `json:"user_id"`
	Email           *string         `json:"email,omitempty"`
	EmailVerified   bool            `json:"email_verified"`
	Username        *string         `json:"username,omitempty"`
	PhoneNumber     *string         `json:"phone_number,omitempty"`
	PhoneVerified   bool            `json:"phone_verified"`
	Name            string          `json:"name"`
	Blocked         bool            `json:"blocked"`
	AllowedLoginIPs []string        `json:"allowed_login_ips,omitempty"`
	LastLogin       *time.Time      `json:"last_login,omitempty"`
	LoginsCount     int64           `json:"logins_count"`
	AppMetadata     json.RawMessage `json:"app_metadata"`
	UserMetadata    json.RawMessage `json:"user_metadata"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

// UpdateUserInput uses pointers so callers can distinguish "unchanged" from an
// explicit zero value such as clearing allowed_login_ips with an empty slice.
type UpdateUserInput struct {
	Email           *string         `json:"email,omitempty"`
	EmailVerified   *bool           `json:"email_verified,omitempty"`
	Username        *string         `json:"username,omitempty"`
	PhoneNumber     *string         `json:"phone_number,omitempty"`
	PhoneVerified   *bool           `json:"phone_verified,omitempty"`
	Password        *string         `json:"password,omitempty"`
	Name            *string         `json:"name,omitempty"`
	Nickname        *string         `json:"nickname,omitempty"`
	GivenName       *string         `json:"given_name,omitempty"`
	FamilyName      *string         `json:"family_name,omitempty"`
	Picture         *string         `json:"picture,omitempty"`
	Blocked         *bool           `json:"blocked,omitempty"`
	AllowedLoginIPs *[]string       `json:"allowed_login_ips,omitempty"`
	RevokeSessions  *bool           `json:"revoke_sessions,omitempty"`
	AppMetadata     json.RawMessage `json:"app_metadata,omitempty"`
	UserMetadata    json.RawMessage `json:"user_metadata,omitempty"`
}

type UsersService struct{ client *Client }

func (s UsersService) List(ctx context.Context, o ListOptions) (Page[User], error) {
	return listResource[User](ctx, s.client, "/users", "users", o)
}
func (s UsersService) Get(ctx context.Context, id string) (User, error) {
	var out User
	err := s.client.Do(ctx, http.MethodGet, "/users/"+url.PathEscape(id), nil, &out)
	return out, err
}
func (s UsersService) Update(ctx context.Context, id string, in UpdateUserInput) (User, error) {
	var out User
	err := s.client.Do(ctx, http.MethodPatch, "/users/"+url.PathEscape(id), in, &out)
	return out, err
}

// UpdateLoginIPAllowlist replaces a user's login IP/CIDR allowlist via
// PATCH /users/{id} (requires update:users scope). Passing nil or an empty
// slice sends "allowed_login_ips": [] to remove all IP restrictions. When
// revokeSessions is true, SSO also revokes the user's active sessions,
// refresh tokens, and pending login transactions.
func (s UsersService) UpdateLoginIPAllowlist(ctx context.Context, userID string, cidrs []string, revokeSessions bool) (User, error) {
	if cidrs == nil {
		cidrs = []string{}
	}
	return s.Update(ctx, userID, UpdateUserInput{
		AllowedLoginIPs: &cidrs,
		RevokeSessions:  &revokeSessions,
	})
}

// RevokeSessions revokes all active SSO sessions, refresh tokens, and pending
// login transactions for userID via PATCH /users/{id} {"revoke_sessions": true}
// (requires update:users scope).
func (s UsersService) RevokeSessions(ctx context.Context, userID string) (User, error) {
	uid, err := requirePathSegment("userID", userID)
	if err != nil {
		return User{}, err
	}
	revoke := true
	user, err := s.Update(ctx, uid, UpdateUserInput{RevokeSessions: &revoke})
	if err == nil && strings.TrimSpace(user.UserID) == "" {
		return User{}, errors.New("sso: 撤销会话响应缺少有效的 user_id")
	}
	return user, err
}

func requirePathSegment(name, raw string) (string, error) {
	val := strings.TrimSpace(raw)
	if val == "" || val == "." || val == ".." || strings.ContainsAny(val, "/\\") {
		return "", fmt.Errorf("sso: %s 不能为空且不能包含路径分隔符", name)
	}
	return val, nil
}

// UserDevice represents a known sign-in device observed by Forgeplex SSO.
// Devices are server-observed facts (read & forget only; no client creation).
type UserDevice struct {
	ID          string    `json:"id"`
	Label       string    `json:"label"`
	OS          string    `json:"os,omitempty"`
	Browser     string    `json:"browser,omitempty"`
	FormFactor  string    `json:"form_factor,omitempty"`
	UserAgent   string    `json:"user_agent,omitempty"`
	Networks    []string  `json:"networks"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	LoginCount  int64     `json:"login_count"`
}

// DevicesService manages known sign-in devices for SSO users
// (/api/v2/users/{id}/devices).
type DevicesService struct{ client *Client }

// List returns the known sign-in devices recorded for userID (requires read:user_devices scope).
func (s DevicesService) List(ctx context.Context, userID string) ([]UserDevice, error) {
	uid, err := requirePathSegment("userID", userID)
	if err != nil {
		return nil, err
	}
	var raw json.RawMessage
	if err := s.client.Do(ctx, http.MethodGet, "/users/"+url.PathEscape(uid)+"/devices", nil, &raw); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("sso: 解码 devices: 响应体为空")
	}
	var devices []UserDevice
	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &devices); err != nil {
			return nil, fmt.Errorf("sso: 解码 devices: %w", err)
		}
	case '{':
		var envelope struct {
			Devices []UserDevice `json:"devices"`
		}
		if err := json.Unmarshal(trimmed, &envelope); err != nil {
			return nil, fmt.Errorf("sso: 解码 devices: %w", err)
		}
		if envelope.Devices == nil {
			return nil, errors.New("sso: 响应缺少 devices 字段或值为 null")
		}
		devices = envelope.Devices
	default:
		return nil, errors.New("sso: 解码 devices: 响应必须为 JSON 对象或数组")
	}
	if devices == nil {
		devices = make([]UserDevice, 0)
	}
	for i := range devices {
		if strings.TrimSpace(devices[i].ID) == "" {
			return nil, fmt.Errorf("sso: devices[%d] 缺少有效的 id", i)
		}
		if devices[i].Networks == nil {
			devices[i].Networks = make([]string, 0)
		}
	}
	return devices, nil
}

// Delete forgets a single known sign-in device for userID (requires delete:user_devices scope).
func (s DevicesService) Delete(ctx context.Context, userID, deviceID string) error {
	uid, err := requirePathSegment("userID", userID)
	if err != nil {
		return err
	}
	did, err := requirePathSegment("deviceID", deviceID)
	if err != nil {
		return err
	}
	return s.client.Do(ctx, http.MethodDelete, "/users/"+url.PathEscape(uid)+"/devices/"+url.PathEscape(did), nil, nil)
}

// DeleteAll forgets all known sign-in devices for userID (requires delete:user_devices scope).
func (s DevicesService) DeleteAll(ctx context.Context, userID string) error {
	uid, err := requirePathSegment("userID", userID)
	if err != nil {
		return err
	}
	return s.client.Do(ctx, http.MethodDelete, "/users/"+url.PathEscape(uid)+"/devices", nil, nil)
}

// AuthenticationMethod represents one enrolled second factor (TOTP or WebAuthn)
// returned by Forgeplex SSO. Secret key material is never returned.
type AuthenticationMethod struct {
	ID          string     `json:"id"`
	Type        string     `json:"type"`
	Name        string     `json:"name"`
	AAGUID      string     `json:"aaguid,omitempty"`
	Transports  []string   `json:"transports,omitempty"`
	BackupState *bool      `json:"backup_state,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
}

// RecoveryCodesSummary summarizes a user's recovery codes without exposing plaintext codes.
type RecoveryCodesSummary struct {
	Total       int       `json:"total"`
	Remaining   int       `json:"remaining"`
	GeneratedAt time.Time `json:"generated_at"`
}

// AuthenticationMethodsList bundles a user's enrolled second factors and recovery code counts.
type AuthenticationMethodsList struct {
	AuthenticationMethods []AuthenticationMethod `json:"authentication_methods"`
	RecoveryCodes         *RecoveryCodesSummary  `json:"recovery_codes,omitempty"`
}

// AuthenticationMethodsService manages enrolled MFA factors for SSO users
// (/api/v2/users/{id}/authentication-methods).
type AuthenticationMethodsService struct{ client *Client }

// List returns a user's enrolled authentication methods and recovery code summary
// (requires read:authentication_methods scope).
func (s AuthenticationMethodsService) List(ctx context.Context, userID string) (AuthenticationMethodsList, error) {
	uid, err := requirePathSegment("userID", userID)
	if err != nil {
		return AuthenticationMethodsList{}, err
	}
	var raw json.RawMessage
	if err := s.client.Do(ctx, http.MethodGet, "/users/"+url.PathEscape(uid)+"/authentication-methods", nil, &raw); err != nil {
		return AuthenticationMethodsList{}, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return AuthenticationMethodsList{}, errors.New("sso: 解码 authentication_methods: 响应体为空")
	}
	var out AuthenticationMethodsList
	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &out.AuthenticationMethods); err != nil {
			return AuthenticationMethodsList{}, fmt.Errorf("sso: 解码 authentication_methods: %w", err)
		}
	case '{':
		type envelope struct {
			AuthenticationMethods []AuthenticationMethod `json:"authentication_methods"`
			RecoveryCodes         *RecoveryCodesSummary  `json:"recovery_codes,omitempty"`
		}
		var env envelope
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return AuthenticationMethodsList{}, fmt.Errorf("sso: 解码 authentication_methods: %w", err)
		}
		if env.AuthenticationMethods == nil {
			return AuthenticationMethodsList{}, errors.New("sso: 响应缺少 authentication_methods 字段或值为 null")
		}
		out.AuthenticationMethods = env.AuthenticationMethods
		out.RecoveryCodes = env.RecoveryCodes
	default:
		return AuthenticationMethodsList{}, errors.New("sso: 解码 authentication_methods: 响应必须为 JSON 对象或数组")
	}
	if out.AuthenticationMethods == nil {
		out.AuthenticationMethods = make([]AuthenticationMethod, 0)
	}
	for i, method := range out.AuthenticationMethods {
		if strings.TrimSpace(method.ID) == "" || strings.TrimSpace(method.Type) == "" {
			return AuthenticationMethodsList{}, fmt.Errorf("sso: authentication_methods[%d] 缺少有效的 id 或 type", i)
		}
	}
	return out, nil
}

// Delete revokes a single enrolled authentication method for userID
// (requires delete:authentication_methods scope).
func (s AuthenticationMethodsService) Delete(ctx context.Context, userID, methodID string) error {
	uid, err := requirePathSegment("userID", userID)
	if err != nil {
		return err
	}
	mid, err := requirePathSegment("methodID", methodID)
	if err != nil {
		return err
	}
	return s.client.Do(ctx, http.MethodDelete, "/users/"+url.PathEscape(uid)+"/authentication-methods/"+url.PathEscape(mid), nil, nil)
}

// DeleteAll revokes all enrolled authentication methods and recovery codes for userID
// (requires delete:authentication_methods scope).
func (s AuthenticationMethodsService) DeleteAll(ctx context.Context, userID string) error {
	uid, err := requirePathSegment("userID", userID)
	if err != nil {
		return err
	}
	return s.client.Do(ctx, http.MethodDelete, "/users/"+url.PathEscape(uid)+"/authentication-methods", nil, nil)
}

type Role struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}
type RolesService struct{ client *Client }

func (s RolesService) List(ctx context.Context, o ListOptions) (Page[Role], error) {
	return listResource[Role](ctx, s.client, "/roles", "roles", o)
}
func (s RolesService) Get(ctx context.Context, id string) (Role, error) {
	var out Role
	err := s.client.Do(ctx, http.MethodGet, "/roles/"+url.PathEscape(id), nil, &out)
	return out, err
}

type Realm struct {
	ID           string    `json:"id"`
	IsDefault    bool      `json:"is_default"`
	Slug         string    `json:"slug"`
	DisplayName  string    `json:"display_name"`
	Status       string    `json:"status"`
	Issuer       string    `json:"issuer"`
	DiscoveryURL string    `json:"discovery_url"`
	JWKSURL      string    `json:"jwks_url"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}
type RealmInput struct {
	Slug        string `json:"slug,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Status      string `json:"status,omitempty"`
}
type RealmsService struct{ client *Client }

func (s RealmsService) List(ctx context.Context, o ListOptions) (Page[Realm], error) {
	return listResource[Realm](ctx, s.client, "/realms", "realms", o)
}
func (s RealmsService) Get(ctx context.Context, id string) (Realm, error) {
	var out Realm
	err := s.client.Do(ctx, http.MethodGet, "/realms/"+url.PathEscape(id), nil, &out)
	return out, err
}
func (s RealmsService) Create(ctx context.Context, in RealmInput) (Realm, error) {
	var out Realm
	err := s.client.Do(ctx, http.MethodPost, "/realms", in, &out)
	return out, err
}
func (s RealmsService) Update(ctx context.Context, id string, in RealmInput) (Realm, error) {
	var out Realm
	err := s.client.Do(ctx, http.MethodPatch, "/realms/"+url.PathEscape(id), in, &out)
	return out, err
}
func (s RealmsService) Delete(ctx context.Context, id string) error {
	return s.client.Do(ctx, http.MethodDelete, "/realms/"+url.PathEscape(id), nil, nil)
}
