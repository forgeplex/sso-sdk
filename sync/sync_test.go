package sync

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	sso "github.com/forgeplex/sso-sdk"
)

func TestSyncRealmIsIdempotentAndScopedByRealm(t *testing.T) {
	var mu sync.Mutex
	apis := make(map[string]sso.API)
	roles := make(map[string]sso.Role)
	rolePerms := make(map[string]map[string]bool)
	seenRealm := ""

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/oauth/token" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "m2m-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
			return
		}
		if r.Header.Get("Authorization") != "Bearer m2m-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if rid := r.Header.Get("X-SSO-Realm-ID"); rid != "" {
			seenRealm = rid
		} else if rid := r.URL.Query().Get("realm_id"); rid != "" {
			seenRealm = rid
		}
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/resource-servers":
			items := make([]sso.API, 0, len(apis))
			for _, a := range apis {
				items = append(items, a)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"total": len(items), "resource_servers": items})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/resource-servers":
			var in sso.CreateAPIInput
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			api := sso.API{
				ID:              "api-1",
				Name:            in.Name,
				Identifier:      in.Identifier,
				Scopes:          in.Scopes,
				SigningAlg:      in.SigningAlg,
				EnforcePolicies: in.EnforcePolicies != nil && *in.EnforcePolicies,
				TokenDialect:    in.TokenDialect,
			}
			apis[api.ID] = api
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api)
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/v2/resource-servers/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/v2/resource-servers/")
			var in sso.UpdateAPIInput
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			api := apis[id]
			if in.Scopes != nil {
				api.Scopes = *in.Scopes
			}
			if in.EnforcePolicies != nil {
				api.EnforcePolicies = *in.EnforcePolicies
			}
			if in.TokenDialect != nil {
				api.TokenDialect = *in.TokenDialect
			}
			apis[id] = api
			_ = json.NewEncoder(w).Encode(api)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/roles":
			items := make([]sso.Role, 0, len(roles))
			for _, role := range roles {
				items = append(items, role)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"total": len(items), "roles": items})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/roles":
			var in struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			id := "role-" + in.Name
			role := sso.Role{ID: id, Name: in.Name, Description: in.Description}
			roles[id] = role
			rolePerms[id] = make(map[string]bool)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(role)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v2/roles/") && strings.HasSuffix(r.URL.Path, "/permissions"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v2/roles/"), "/permissions")
			entries := make([]rolePermissionEntry, 0, len(rolePerms[id]))
			for p := range rolePerms[id] {
				entries = append(entries, rolePermissionEntry{
					ResourceServerIdentifier: "https://api.example.com",
					PermissionName:           p,
				})
			}
			_ = json.NewEncoder(w).Encode(rolePermissionsPage{Total: len(entries), Permissions: entries})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v2/roles/") && strings.HasSuffix(r.URL.Path, "/permissions"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v2/roles/"), "/permissions")
			var body rolePermissionsMutation
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for _, p := range body.Permissions {
				rolePerms[id][p] = true
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v2/roles/") && strings.HasSuffix(r.URL.Path, "/permissions"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v2/roles/"), "/permissions")
			var body rolePermissionsMutation
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for _, p := range body.Permissions {
				delete(rolePerms[id], p)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	perms := []PermissionDef{
		{Code: "ledger:read", Name: "Ledger Read", Description: "Read ledger entries"},
		{Code: "systemconfig:manage", Name: "Manage Global Config"},
	}
	roleDefs := []RoleDef{
		{Code: "platform_admin", Name: "Admin", Permissions: []string{"ledger:read", "systemconfig:manage"}},
		{Code: "merchant_staff", Name: "Staff", Permissions: []string{"ledger:read"}},
	}
	target := RealmTarget{
		Partition:    "demo",
		IssuerURL:    srv.URL,
		Audience:     "https://api.example.com",
		RealmID:      "realm-demo-1",
		ClientID:     "m2m-client",
		ClientSecret: "m2m-secret",
		HTTPClient:   srv.Client(),
	}

	first, err := SyncRealm(t.Context(), target, perms, roleDefs)
	if err != nil {
		t.Fatalf("first sync: %v", err)
	}
	if !first.APICreated || first.APIUpdated || first.RolesCreated != 2 || first.PermissionsAdded != 3 || first.PermissionsRemoved != 0 {
		t.Fatalf("unexpected first report: %+v", first)
	}
	if seenRealm != "realm-demo-1" {
		t.Fatalf("realm header/query not propagated: %q", seenRealm)
	}
	if !apis["api-1"].EnforcePolicies || apis["api-1"].TokenDialect != tokenDialectAccessTokenAuthz {
		t.Fatalf("API RBAC dialect not enabled: %+v", apis["api-1"])
	}

	second, err := SyncRealm(t.Context(), target, perms, roleDefs)
	if err != nil {
		t.Fatalf("second sync: %v", err)
	}
	if second.APICreated || second.APIUpdated || second.RolesCreated != 0 || second.RolesMatched != 2 || second.PermissionsAdded != 0 || second.PermissionsRemoved != 0 {
		t.Fatalf("second sync should be idempotent: %+v", second)
	}

	roleDefs[0].Permissions = []string{"ledger:read"}
	third, err := SyncRealm(t.Context(), target, perms, roleDefs)
	if err != nil {
		t.Fatalf("third sync: %v", err)
	}
	if third.PermissionsRemoved != 1 || third.PermissionsAdded != 0 {
		t.Fatalf("expected 1 permission removed: %+v", third)
	}
	var remaining []string
	for p := range rolePerms["role-platform_admin"] {
		remaining = append(remaining, p)
	}
	if !slices.Equal(remaining, []string{"ledger:read"}) {
		t.Fatalf("unexpected remaining perms: %v", remaining)
	}
}
