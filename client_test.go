package sso_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"

	sso "github.com/forgeplex/sso-sdk"
)

func TestClientGetsTokenScopesRealmAndCachesToken(t *testing.T) {
	t.Parallel()
	var tokenCalls atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			tokenCalls.Add(1)
			if err := r.ParseForm(); err != nil {
				t.Errorf("ParseForm: %v", err)
			}
			wantForm := url.Values{
				"grant_type":    {"client_credentials"},
				"client_id":     {"sdk-client"},
				"client_secret": {"sdk-secret"},
				"audience":      {server.URL + "/api/v2/"},
				"scope":         {"read:clients read:users"},
			}
			if r.Form.Encode() != wantForm.Encode() {
				t.Errorf("token form = %s, want %s", r.Form.Encode(), wantForm.Encode())
			}
			writeJSON(t, w, map[string]any{"access_token": "token-1", "token_type": "Bearer", "expires_in": 3600})
		case "/api/v2/clients":
			if got := r.Header.Get("Authorization"); got != "Bearer token-1" {
				t.Errorf("Authorization = %q", got)
			}
			if got := r.URL.Query().Get("realm_id"); got != "realm-123" {
				t.Errorf("realm_id = %q", got)
			}
			if got := r.URL.Query().Get("include_totals"); got != "true" {
				t.Errorf("include_totals = %q", got)
			}
			writeJSON(t, w, map[string]any{"start": 0, "limit": 50, "length": 1, "total": 1, "clients": []map[string]any{{"client_id": "app-1", "name": "订单后台"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := sso.New(sso.Config{IssuerURL: server.URL, ManagementURL: server.URL, RealmID: "realm-123", ClientID: "sdk-client", ClientSecret: "sdk-secret", Scopes: []string{"read:clients", "read:users"}})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		page, listErr := client.Applications.List(context.Background(), sso.ListOptions{})
		if listErr != nil {
			t.Fatal(listErr)
		}
		if page.Total != 1 || len(page.Items) != 1 || page.Items[0].Name != "订单后台" {
			t.Fatalf("page = %+v", page)
		}
	}
	if got := tokenCalls.Load(); got != 1 {
		t.Fatalf("token calls = %d, want 1", got)
	}
}

func TestClientRefreshesOnceAfterUnauthorized(t *testing.T) {
	t.Parallel()
	var tokenCalls atomic.Int32
	var apiCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			n := tokenCalls.Add(1)
			writeJSON(t, w, map[string]any{"access_token": "token-" + string(rune('0'+n)), "expires_in": 3600})
		case "/api/v2/":
			if apiCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				writeJSON(t, w, map[string]any{"error": "invalid_token", "error_description": "expired"})
				return
			}
			if got := r.Header.Get("Authorization"); got != "Bearer token-2" {
				t.Errorf("retry Authorization = %q", got)
			}
			writeJSON(t, w, map[string]any{"tenant": "demo", "client_id": "sdk-client", "audience": "aud", "scopes": []string{"read:clients"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := sso.New(sso.Config{IssuerURL: server.URL, ClientID: "sdk-client", ClientSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Describe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Tenant != "demo" || tokenCalls.Load() != 2 || apiCalls.Load() != 2 {
		t.Fatalf("describe=%+v tokenCalls=%d apiCalls=%d", got, tokenCalls.Load(), apiCalls.Load())
	}
}

func TestAPIErrorKeepsRequestID(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/token" {
			writeJSON(t, w, map[string]any{"access_token": "token", "expires_in": 3600})
			return
		}
		w.WriteHeader(http.StatusForbidden)
		writeJSON(t, w, map[string]any{"error": "insufficient_scope", "error_description": "missing read:users", "request_id": "req-123"})
	}))
	defer server.Close()
	client, err := sso.New(sso.Config{IssuerURL: server.URL, ClientID: "id", ClientSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Users.List(context.Background(), sso.ListOptions{})
	var apiErr *sso.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %T %v", err, err)
	}
	if apiErr.StatusCode != 403 || apiErr.Code != "insufficient_scope" || apiErr.RequestID != "req-123" {
		t.Fatalf("api error = %+v", apiErr)
	}
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	t.Parallel()
	tests := []sso.Config{{}, {IssuerURL: "localhost:8081", ClientID: "id", ClientSecret: "secret"}, {IssuerURL: "https://example.com", ClientSecret: "secret"}, {IssuerURL: "https://example.com", ClientID: "id"}}
	for _, cfg := range tests {
		if _, err := sso.New(cfg); err == nil {
			t.Errorf("New(%+v) succeeded", cfg)
		}
	}
}

func TestClientUsesExplicitManagementAudience(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/realm-b/oauth/token":
			if err := r.ParseForm(); err != nil {
				t.Errorf("ParseForm: %v", err)
			}
			if got := r.Form.Get("audience"); got != "https://tenant.example.com/api/v2/" {
				t.Errorf("audience = %q", got)
			}
			writeJSON(t, w, map[string]any{"access_token": "token", "expires_in": 3600})
		case "/api/v2/":
			writeJSON(t, w, map[string]any{"tenant": "tenant", "client_id": "id", "audience": "https://tenant.example.com/api/v2/", "scopes": []string{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := sso.New(sso.Config{
		IssuerURL: server.URL + "/realm-b", ManagementURL: server.URL,
		Audience: "https://tenant.example.com/api/v2/", ClientID: "id", ClientSecret: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Describe(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestApplicationUpdateCanClearSlices(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/token" {
			writeJSON(t, w, map[string]any{"access_token": "token", "expires_in": 3600})
			return
		}
		if r.Method != http.MethodPatch || r.URL.Path != "/api/v2/clients/app-1" {
			http.NotFound(w, r)
			return
		}
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if got := string(body["callbacks"]); got != "[]" {
			t.Errorf("callbacks = %s, want []", got)
		}
		writeJSON(t, w, map[string]any{"client_id": "app-1", "name": "App", "callbacks": []string{}})
	}))
	defer server.Close()
	client, err := sso.New(sso.Config{IssuerURL: server.URL, ClientID: "id", ClientSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	empty := []string{}
	if _, err = client.Applications.Update(context.Background(), "app-1", sso.UpdateApplicationInput{Callbacks: &empty}); err != nil {
		t.Fatal(err)
	}
}

func TestUsersUpdateLoginIPAllowlistAndDecode(t *testing.T) {
	t.Parallel()
	var gotBodies []map[string]json.RawMessage
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/oauth/token":
			writeJSON(t, w, map[string]any{"access_token": "token", "expires_in": 3600})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/users/user-1":
			writeJSON(t, w, map[string]any{
				"user_id":           "user-1",
				"name":              "Alice",
				"allowed_login_ips": []string{"203.0.113.10/32", "2001:db8::/64"},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v2/users/user-1":
			var body map[string]json.RawMessage
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			gotBodies = append(gotBodies, body)
			var req struct {
				AllowedLoginIPs []string `json:"allowed_login_ips"`
			}
			if raw, ok := body["allowed_login_ips"]; ok {
				if err := json.Unmarshal(raw, &req.AllowedLoginIPs); err != nil {
					t.Fatalf("unmarshal allowed_login_ips: %v", err)
				}
			}
			if len(req.AllowedLoginIPs) == 1 && req.AllowedLoginIPs[0] == "bad-cidr" {
				w.WriteHeader(http.StatusBadRequest)
				writeJSON(t, w, map[string]any{"error": "invalid_request", "error_description": "invalid ip", "request_id": "req-bad-ip"})
				return
			}
			respIPs := req.AllowedLoginIPs
			if respIPs == nil {
				respIPs = []string{}
			}
			writeJSON(t, w, map[string]any{
				"user_id":           "user-1",
				"name":              "Alice",
				"allowed_login_ips": respIPs,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := sso.New(sso.Config{IssuerURL: server.URL, ClientID: "id", ClientSecret: "secret", Scopes: []string{"read:users", "update:users"}})
	if err != nil {
		t.Fatal(err)
	}

	got, err := client.Users.Get(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.AllowedLoginIPs, []string{"203.0.113.10/32", "2001:db8::/64"}) {
		t.Fatalf("Get allowed_login_ips = %v", got.AllowedLoginIPs)
	}

	updated, err := client.Users.UpdateLoginIPAllowlist(context.Background(), "user-1", []string{"203.0.113.10/32"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(updated.AllowedLoginIPs, []string{"203.0.113.10/32"}) {
		t.Fatalf("updated allowed_login_ips = %v", updated.AllowedLoginIPs)
	}
	if gotRaw := string(gotBodies[0]["allowed_login_ips"]); gotRaw != `["203.0.113.10/32"]` {
		t.Errorf("patch #1 allowed_login_ips = %s", gotRaw)
	}
	if gotRevoke := string(gotBodies[0]["revoke_sessions"]); gotRevoke != "true" {
		t.Errorf("patch #1 revoke_sessions = %s, want true", gotRevoke)
	}

	cleared, err := client.Users.UpdateLoginIPAllowlist(context.Background(), "user-1", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(cleared.AllowedLoginIPs) != 0 {
		t.Fatalf("cleared allowed_login_ips = %v", cleared.AllowedLoginIPs)
	}
	if gotRaw := string(gotBodies[1]["allowed_login_ips"]); gotRaw != "[]" {
		t.Errorf("patch #2 allowed_login_ips = %s, want []", gotRaw)
	}
	if gotRevoke := string(gotBodies[1]["revoke_sessions"]); gotRevoke != "false" {
		t.Errorf("patch #2 revoke_sessions = %s, want false", gotRevoke)
	}

	name := "Alice Updated"
	if _, err = client.Users.Update(context.Background(), "user-1", sso.UpdateUserInput{Name: &name}); err != nil {
		t.Fatal(err)
	}
	if _, present := gotBodies[2]["allowed_login_ips"]; present {
		t.Errorf("patch #3 should omit allowed_login_ips, got %s", gotBodies[2]["allowed_login_ips"])
	}
	if _, present := gotBodies[2]["revoke_sessions"]; present {
		t.Errorf("patch #3 should omit revoke_sessions, got %s", gotBodies[2]["revoke_sessions"])
	}

	_, err = client.Users.UpdateLoginIPAllowlist(context.Background(), "user-1", []string{"bad-cidr"}, false)
	var apiErr *sso.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest || apiErr.Code != "invalid_request" {
		t.Fatalf("expected 400 invalid_request, got %v", err)
	}
}

func TestDevicesServiceListDeleteAndDeleteAll(t *testing.T) {
	t.Parallel()
	var deletedOne, deletedAll bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/oauth/token":
			writeJSON(t, w, map[string]any{"access_token": "token", "expires_in": 3600})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/users/user-1/devices":
			writeJSON(t, w, map[string]any{
				"devices": []map[string]any{
					{
						"id":            "dev-1",
						"label":         "macOS 上的 Chrome",
						"os":            "macOS",
						"browser":       "Chrome",
						"form_factor":   "desktop",
						"user_agent":    "Mozilla/5.0 Chrome/131",
						"networks":      []string{"203.0.113.0/24"},
						"first_seen_at": "2026-12-01T10:00:00Z",
						"last_seen_at":  "2026-12-12T15:30:00Z",
						"login_count":   7,
					},
					{
						"id":            "dev-2",
						"label":         "iOS 上的 Safari",
						"first_seen_at": "2026-12-02T10:00:00Z",
						"last_seen_at":  "2026-12-10T09:00:00Z",
						"login_count":   2,
					},
				},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v2/users/user-1/devices/dev-1":
			deletedOne = true
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v2/users/user-1/devices":
			deletedAll = true
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v2/users/user-1/devices/missing":
			w.WriteHeader(http.StatusNotFound)
			writeJSON(t, w, map[string]any{"error": "not_found", "error_description": "设备不存在"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := sso.New(sso.Config{
		IssuerURL: server.URL, ClientID: "id", ClientSecret: "secret",
		Scopes: []string{"read:user_devices", "delete:user_devices"},
	})
	if err != nil {
		t.Fatal(err)
	}

	devices, err := client.Devices.List(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 2 || devices[0].ID != "dev-1" || devices[0].LoginCount != 7 || !slices.Equal(devices[0].Networks, []string{"203.0.113.0/24"}) {
		t.Fatalf("devices = %+v", devices)
	}
	if devices[1].Networks == nil || len(devices[1].Networks) != 0 {
		t.Fatalf("expected non-nil empty Networks, got %#v", devices[1].Networks)
	}

	if err := client.Devices.Delete(context.Background(), "user-1", "dev-1"); err != nil {
		t.Fatal(err)
	}
	if !deletedOne {
		t.Fatal("expected single device delete call")
	}

	if err := client.Devices.DeleteAll(context.Background(), "user-1"); err != nil {
		t.Fatal(err)
	}
	if !deletedAll {
		t.Fatal("expected delete all devices call")
	}

	err = client.Devices.Delete(context.Background(), "user-1", "missing")
	var apiErr *sso.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 error, got %v", err)
	}

	if _, err := client.Devices.List(context.Background(), ""); err == nil {
		t.Fatal("expected validation error for empty userID")
	}
	if err := client.Devices.Delete(context.Background(), "user-1", "../escape"); err == nil {
		t.Fatal("expected validation error for invalid deviceID")
	}
}

func TestAuthenticationMethodsServiceAndRevokeSessions(t *testing.T) {
	t.Parallel()
	var (
		deletedOne     bool
		deletedAll     bool
		revokedSession bool
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/oauth/token":
			writeJSON(t, w, map[string]any{"access_token": "token", "expires_in": 3600})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/users/user-1/authentication-methods":
			writeJSON(t, w, map[string]any{
				"authentication_methods": []map[string]any{
					{
						"id":           "mfa-1",
						"type":         "webauthn",
						"name":         "YubiKey 5",
						"aaguid":       "2fc0579f-8113-47ea-b116-bb5a8db9202a",
						"transports":   []string{"usb", "nfc"},
						"backup_state": false,
						"created_at":   "2026-12-01T10:00:00Z",
						"last_used_at": "2026-12-12T08:00:00Z",
					},
				},
				"recovery_codes": map[string]any{
					"total":        10,
					"remaining":    8,
					"generated_at": "2026-12-01T10:00:00Z",
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/users/user-legacy/authentication-methods":
			writeJSON(t, w, []map[string]any{
				{"id": "totp-1", "type": "totp", "name": "Authenticator", "created_at": "2026-12-01T10:00:00Z"},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v2/users/user-1/authentication-methods/mfa-1":
			deletedOne = true
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v2/users/user-1/authentication-methods":
			deletedAll = true
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v2/users/user-1":
			var body map[string]json.RawMessage
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode patch body: %v", err)
			}
			if string(body["revoke_sessions"]) != "true" {
				t.Errorf("revoke_sessions = %s, want true", body["revoke_sessions"])
			}
			if len(body) != 1 {
				t.Errorf("unexpected extra patch fields: %v", body)
			}
			revokedSession = true
			writeJSON(t, w, map[string]any{"user_id": "user-1", "name": "Alice"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := sso.New(sso.Config{
		IssuerURL: server.URL, ClientID: "id", ClientSecret: "secret",
		Scopes: []string{"read:authentication_methods", "delete:authentication_methods", "update:users"},
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := client.AuthenticationMethods.List(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.AuthenticationMethods) != 1 || got.AuthenticationMethods[0].ID != "mfa-1" || got.AuthenticationMethods[0].Type != "webauthn" || got.AuthenticationMethods[0].BackupState == nil || *got.AuthenticationMethods[0].BackupState {
		t.Fatalf("auth methods = %+v", got.AuthenticationMethods)
	}
	if got.RecoveryCodes == nil || got.RecoveryCodes.Total != 10 || got.RecoveryCodes.Remaining != 8 {
		t.Fatalf("recovery codes = %+v", got.RecoveryCodes)
	}

	legacy, err := client.AuthenticationMethods.List(context.Background(), "user-legacy")
	if err != nil {
		t.Fatal(err)
	}
	if len(legacy.AuthenticationMethods) != 1 || legacy.AuthenticationMethods[0].ID != "totp-1" {
		t.Fatalf("legacy auth methods = %+v", legacy)
	}

	if err := client.AuthenticationMethods.Delete(context.Background(), "user-1", "mfa-1"); err != nil {
		t.Fatal(err)
	}
	if !deletedOne {
		t.Fatal("expected single auth method delete call")
	}

	if err := client.AuthenticationMethods.DeleteAll(context.Background(), "user-1"); err != nil {
		t.Fatal(err)
	}
	if !deletedAll {
		t.Fatal("expected delete all auth methods call")
	}

	user, err := client.Users.RevokeSessions(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if !revokedSession || user.UserID != "user-1" {
		t.Fatalf("revoke sessions user=%+v called=%v", user, revokedSession)
	}

	if _, err := client.AuthenticationMethods.List(context.Background(), " "); err == nil {
		t.Fatal("expected validation error for blank userID")
	}
	if err := client.AuthenticationMethods.Delete(context.Background(), "user-1", ""); err == nil {
		t.Fatal("expected validation error for empty methodID")
	}
	if _, err := client.Users.RevokeSessions(context.Background(), ""); err == nil {
		t.Fatal("expected validation error for empty userID on RevokeSessions")
	}
}

func TestRevokeSessionsInvalidResponse(t *testing.T) {
	t.Parallel()

	for _, body := range []string{``, `null`, `{}`, `{"user_id":null}`, `{"user_id":""}`, `{"user_id":" "}`} {
		t.Run(body, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/oauth/token" {
					writeJSON(t, w, map[string]any{"access_token": "token", "expires_in": 3600})
					return
				}
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()

			client, err := sso.New(sso.Config{
				IssuerURL: server.URL, ClientID: "id", ClientSecret: "secret",
				Scopes: []string{"update:users"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Users.RevokeSessions(context.Background(), "user-1"); err == nil {
				t.Fatalf("body=%q: expected invalid user_id error", body)
			}
		})
	}
}

func TestDevicesAndAuthenticationMethodsListResponseValidation(t *testing.T) {
	t.Parallel()

	deviceCases := []struct {
		name      string
		body      string
		wantCount int
		wantErr   bool
	}{
		{name: "wrapped_empty_array", body: `{"devices":[]}`, wantCount: 0, wantErr: false},
		{name: "bare_empty_array", body: `[]`, wantCount: 0, wantErr: false},
		{
			name:      "bare_populated_array",
			body:      `[{"id":"dev-bare","label":"Linux Chrome","first_seen_at":"2026-12-01T10:00:00Z","last_seen_at":"2026-12-02T10:00:00Z","login_count":1}]`,
			wantCount: 1,
			wantErr:   false,
		},
		{name: "empty_object_missing_field", body: `{}`, wantErr: true},
		{name: "wrong_field_items", body: `{"items":[]}`, wantErr: true},
		{name: "json_null", body: `null`, wantErr: true},
		{name: "devices_null", body: `{"devices":null}`, wantErr: true},
		{name: "string", body: `{"devices":"bad"}`, wantErr: true},
		{name: "number", body: `{"devices":123}`, wantErr: true},
		{name: "malformed", body: `[{`, wantErr: true},
		{name: "trailing_junk", body: `{"devices":[]} trailing`, wantErr: true},
		{name: "second_value", body: `[] []`, wantErr: true},
		{name: "bare_null", body: `[null]`, wantErr: true},
		{name: "wrapped_null", body: `{"devices":[null]}`, wantErr: true},
		{name: "bare_empty_record", body: `[{}]`, wantErr: true},
		{name: "wrapped_empty_record", body: `{"devices":[{}]}`, wantErr: true},
		{name: "null_id", body: `[{"id":null}]`, wantErr: true},
		{name: "blank_id", body: `{"devices":[{"id":" "}]}`, wantErr: true},
		{name: "missing_id", body: `[{"id":"ok"},{"label":"test"}]`, wantErr: true},
		{name: "empty_body", body: ``, wantErr: true},
	}

	for _, tc := range deviceCases {
		t.Run("Devices/"+tc.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/oauth/token" {
					writeJSON(t, w, map[string]any{"access_token": "token", "expires_in": 3600})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			client, err := sso.New(sso.Config{
				IssuerURL: server.URL, ClientID: "id", ClientSecret: "secret",
				Scopes: []string{"read:user_devices"},
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.Devices.List(context.Background(), "user-1")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("body=%q: expected parse error, got devices=%+v", tc.body, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("body=%q: unexpected error: %v", tc.body, err)
			}
			if got == nil || len(got) != tc.wantCount {
				t.Fatalf("body=%q: got=%#v want len=%d", tc.body, got, tc.wantCount)
			}
			for i := range got {
				if got[i].Networks == nil {
					t.Fatalf("body=%q: device[%d].Networks must be non-nil", tc.body, i)
				}
			}
		})
	}

	authCases := []struct {
		name      string
		body      string
		wantCount int
		wantErr   bool
	}{
		{name: "wrapped_empty_array", body: `{"authentication_methods":[]}`, wantCount: 0, wantErr: false},
		{name: "bare_empty_array", body: `[]`, wantCount: 0, wantErr: false},
		{name: "empty_object_missing_field", body: `{}`, wantErr: true},
		{name: "wrong_field_items", body: `{"items":[]}`, wantErr: true},
		{name: "json_null", body: `null`, wantErr: true},
		{name: "methods_null", body: `{"authentication_methods":null}`, wantErr: true},
		{name: "string", body: `{"authentication_methods":"bad"}`, wantErr: true},
		{name: "number", body: `{"authentication_methods":123}`, wantErr: true},
		{name: "malformed", body: `[{`, wantErr: true},
		{name: "trailing_junk", body: `{"authentication_methods":[]} trailing`, wantErr: true},
		{name: "second_value", body: `[] []`, wantErr: true},
		{name: "bare_null", body: `[null]`, wantErr: true},
		{name: "wrapped_null", body: `{"authentication_methods":[null]}`, wantErr: true},
		{name: "bare_empty_record", body: `[{}]`, wantErr: true},
		{name: "wrapped_empty_record", body: `{"authentication_methods":[{}]}`, wantErr: true},
		{name: "null_id", body: `[{"id":null}]`, wantErr: true},
		{name: "missing_id", body: `[{"type":"totp"}]`, wantErr: true},
		{name: "wrapped_missing_id", body: `{"authentication_methods":[{"type":"totp"}]}`, wantErr: true},
		{name: "missing_type", body: `[{"id":"a"}]`, wantErr: true},
		{name: "wrapped_missing_type", body: `{"authentication_methods":[{"id":"a"}]}`, wantErr: true},
		{name: "blank_id", body: `[{"id":" ","type":"totp"}]`, wantErr: true},
		{name: "blank_type", body: `{"authentication_methods":[{"id":"a","type":"totp"},{"id":"b","type":" "}]}`, wantErr: true},
		{name: "empty_body", body: ``, wantErr: true},
	}

	for _, tc := range authCases {
		t.Run("AuthenticationMethods/"+tc.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/oauth/token" {
					writeJSON(t, w, map[string]any{"access_token": "token", "expires_in": 3600})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			client, err := sso.New(sso.Config{
				IssuerURL: server.URL, ClientID: "id", ClientSecret: "secret",
				Scopes: []string{"read:authentication_methods"},
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.AuthenticationMethods.List(context.Background(), "user-1")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("body=%q: expected parse error, got list=%+v", tc.body, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("body=%q: unexpected error: %v", tc.body, err)
			}
			if got.AuthenticationMethods == nil || len(got.AuthenticationMethods) != tc.wantCount {
				t.Fatalf("body=%q: got=%#v want len=%d", tc.body, got.AuthenticationMethods, tc.wantCount)
			}
		})
	}
}

func writeJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Errorf("encode response: %v", err)
	}
}
