// Package sync idempotently synchronizes application permission catalogs,
// system role templates, and organizations to forgeplex/sso Realms via the
// Management API.
package sync

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	sso "github.com/forgeplex/sso-sdk"
)

const (
	tokenDialectAccessTokenAuthz = "access_token_authz"
	defaultSigningAlg            = "RS256"
	pageSize                     = 100
)

// DefaultScopes lists the minimum Management API scopes required to sync
// Resource Server scopes, roles, and role permissions.
var DefaultScopes = []string{
	"read:resource_servers",
	"create:resource_servers",
	"update:resource_servers",
	"read:roles",
	"create:roles",
	"update:roles",
}

// PermissionDef describes a single Resource Server permission scope.
type PermissionDef struct {
	Code        string
	Name        string
	Description string
}

// RoleDef describes a role and its exact set of permissions to enforce in a Realm.
type RoleDef struct {
	Code        string
	Name        string
	Description string
	Permissions []string
}

// RealmTarget identifies the target forgeplex/sso Realm and M2M credentials.
type RealmTarget struct {
	Partition          string
	IssuerURL          string
	Audience           string
	ManagementURL      string
	ManagementAudience string
	RealmID            string
	ClientID           string
	ClientSecret       string
	APIName            string
	SigningAlg         string
	HTTPClient         *http.Client
}

// Report summarizes changes applied by SyncRealm.
type Report struct {
	Partition          string
	RealmID            string
	APIIdentifier      string
	APICreated         bool
	APIUpdated         bool
	RolesCreated       int
	RolesMatched       int
	PermissionsAdded   int
	PermissionsRemoved int
}

// SyncRealm idempotently synchronizes Resource Server scopes and role permission
// bindings for target.
func SyncRealm(ctx context.Context, target RealmTarget, perms []PermissionDef, roles []RoleDef) (Report, error) {
	if strings.TrimSpace(target.Partition) == "" {
		return Report{}, fmt.Errorf("sync: partition is required")
	}
	if strings.TrimSpace(target.Audience) == "" {
		return Report{}, fmt.Errorf("sync: partition %q requires audience", target.Partition)
	}
	client, err := sso.New(sso.Config{
		IssuerURL:     target.IssuerURL,
		ManagementURL: target.ManagementURL,
		Audience:      target.ManagementAudience,
		RealmID:       target.RealmID,
		ClientID:      target.ClientID,
		ClientSecret:  target.ClientSecret,
		Scopes:        DefaultScopes,
		HTTPClient:    target.HTTPClient,
	})
	if err != nil {
		return Report{}, fmt.Errorf("sync: partition %q init sso client: %w", target.Partition, err)
	}

	report := Report{
		Partition:     target.Partition,
		RealmID:       target.RealmID,
		APIIdentifier: target.Audience,
	}

	desiredScopes := buildScopes(perms)
	created, updated, err := syncResourceServer(ctx, client, target, desiredScopes)
	if err != nil {
		return report, fmt.Errorf("sync: partition %q sync resource server: %w", target.Partition, err)
	}
	report.APICreated = created
	report.APIUpdated = updated

	existingRoles, err := listAllRoles(ctx, client)
	if err != nil {
		return report, fmt.Errorf("sync: partition %q list roles: %w", target.Partition, err)
	}
	byName := make(map[string]sso.Role, len(existingRoles))
	for _, r := range existingRoles {
		byName[strings.ToLower(strings.TrimSpace(r.Name))] = r
	}

	for _, role := range roles {
		roleName := cmp.Or(strings.TrimSpace(role.Code), strings.TrimSpace(role.Name))
		if roleName == "" {
			return report, fmt.Errorf("sync: partition %q has empty role name", target.Partition)
		}
		desc := strings.TrimSpace(role.Description)
		if desc == "" {
			desc = role.Name
		}
		existing, ok := byName[strings.ToLower(roleName)]
		if !ok {
			createdRole, err := createRole(ctx, client, roleName, desc)
			if err != nil {
				return report, fmt.Errorf("sync: partition %q create role %q: %w", target.Partition, roleName, err)
			}
			existing = createdRole
			byName[strings.ToLower(roleName)] = existing
			report.RolesCreated++
		} else {
			report.RolesMatched++
		}

		added, removed, err := syncRolePermissions(ctx, client, existing.ID, target.Audience, role.Permissions)
		if err != nil {
			return report, fmt.Errorf("sync: partition %q sync role %q permissions: %w", target.Partition, roleName, err)
		}
		report.PermissionsAdded += added
		report.PermissionsRemoved += removed
	}

	return report, nil
}

func buildScopes(perms []PermissionDef) []sso.Scope {
	seen := make(map[string]sso.Scope, len(perms))
	for _, p := range perms {
		code := strings.TrimSpace(p.Code)
		if code == "" {
			continue
		}
		desc := strings.TrimSpace(p.Description)
		if desc == "" {
			desc = strings.TrimSpace(p.Name)
		}
		seen[code] = sso.Scope{Value: code, Description: desc}
	}
	out := make([]sso.Scope, 0, len(seen))
	for _, s := range seen {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out
}

func syncResourceServer(ctx context.Context, client *sso.Client, target RealmTarget, scopes []sso.Scope) (created, updated bool, err error) {
	apis, err := listAllAPIs(ctx, client)
	if err != nil {
		return false, false, err
	}
	apiName := cmp.Or(strings.TrimSpace(target.APIName), fmt.Sprintf("App API (%s)", target.Partition))
	alg := cmp.Or(strings.TrimSpace(target.SigningAlg), defaultSigningAlg)
	enforce := true
	dialect := tokenDialectAccessTokenAuthz

	for _, existing := range apis {
		if existing.Identifier != target.Audience {
			continue
		}
		if sameScopes(existing.Scopes, scopes) && existing.EnforcePolicies && existing.TokenDialect == dialect {
			return false, false, nil
		}
		if _, err := client.APIs.Update(ctx, existing.ID, sso.UpdateAPIInput{
			Scopes:          &scopes,
			EnforcePolicies: &enforce,
			TokenDialect:    &dialect,
		}); err != nil {
			return false, false, err
		}
		return false, true, nil
	}

	_, err = client.APIs.Create(ctx, sso.CreateAPIInput{
		Name:            apiName,
		Identifier:      target.Audience,
		Scopes:          scopes,
		SigningAlg:      alg,
		EnforcePolicies: &enforce,
		TokenDialect:    dialect,
	})
	if err != nil {
		return false, false, err
	}
	return true, false, nil
}

func sameScopes(a, b []sso.Scope) bool {
	if len(a) != len(b) {
		return false
	}
	ac := append([]sso.Scope(nil), a...)
	bc := append([]sso.Scope(nil), b...)
	sort.Slice(ac, func(i, j int) bool { return ac[i].Value < ac[j].Value })
	sort.Slice(bc, func(i, j int) bool { return bc[i].Value < bc[j].Value })
	return slices.Equal(ac, bc)
}

func listAllAPIs(ctx context.Context, client *sso.Client) ([]sso.API, error) {
	var all []sso.API
	for page := 0; ; page++ {
		res, err := client.APIs.List(ctx, sso.ListOptions{Page: page, PerPage: pageSize})
		if err != nil {
			return nil, err
		}
		all = append(all, res.Items...)
		if len(res.Items) < pageSize || (res.Total > 0 && len(all) >= res.Total) {
			return all, nil
		}
	}
}

func listAllRoles(ctx context.Context, client *sso.Client) ([]sso.Role, error) {
	var all []sso.Role
	for page := 0; ; page++ {
		res, err := client.Roles.List(ctx, sso.ListOptions{Page: page, PerPage: pageSize})
		if err != nil {
			return nil, err
		}
		all = append(all, res.Items...)
		if len(res.Items) < pageSize || (res.Total > 0 && len(all) >= res.Total) {
			return all, nil
		}
	}
}

func createRole(ctx context.Context, client *sso.Client, name, description string) (sso.Role, error) {
	var out sso.Role
	err := client.Do(ctx, http.MethodPost, "/roles", map[string]string{
		"name":        name,
		"description": description,
	}, &out)
	return out, err
}

type rolePermissionEntry struct {
	ResourceServerIdentifier string `json:"resource_server_identifier"`
	PermissionName           string `json:"permission_name"`
}

type rolePermissionsPage struct {
	Total       int                   `json:"total"`
	Permissions []rolePermissionEntry `json:"permissions"`
}

type rolePermissionsMutation struct {
	APIIdentifier string   `json:"api_identifier"`
	Permissions   []string `json:"permissions"`
}

func listRolePermissions(ctx context.Context, client *sso.Client, roleID string) ([]rolePermissionEntry, error) {
	var all []rolePermissionEntry
	for page := 0; ; page++ {
		q := url.Values{
			"page":           {strconv.Itoa(page)},
			"per_page":       {strconv.Itoa(pageSize)},
			"include_totals": {"true"},
		}
		var res rolePermissionsPage
		if err := client.Do(ctx, http.MethodGet, "/roles/"+url.PathEscape(roleID)+"/permissions?"+q.Encode(), nil, &res); err != nil {
			return nil, err
		}
		all = append(all, res.Permissions...)
		if len(res.Permissions) < pageSize || (res.Total > 0 && len(all) >= res.Total) {
			return all, nil
		}
	}
}

func syncRolePermissions(ctx context.Context, client *sso.Client, roleID, apiIdentifier string, desired []string) (added, removed int, err error) {
	existingEntries, err := listRolePermissions(ctx, client, roleID)
	if err != nil {
		return 0, 0, err
	}
	current := make(map[string]struct{})
	for _, e := range existingEntries {
		if e.ResourceServerIdentifier == apiIdentifier {
			current[e.PermissionName] = struct{}{}
		}
	}
	want := make(map[string]struct{}, len(desired))
	for _, code := range desired {
		if c := strings.TrimSpace(code); c != "" {
			want[c] = struct{}{}
		}
	}

	var toAdd, toRemove []string
	for code := range want {
		if _, ok := current[code]; !ok {
			toAdd = append(toAdd, code)
		}
	}
	for code := range current {
		if _, ok := want[code]; !ok {
			toRemove = append(toRemove, code)
		}
	}
	sort.Strings(toAdd)
	sort.Strings(toRemove)

	if len(toAdd) > 0 {
		if err := client.Do(ctx, http.MethodPost, "/roles/"+url.PathEscape(roleID)+"/permissions", rolePermissionsMutation{
			APIIdentifier: apiIdentifier,
			Permissions:   toAdd,
		}, nil); err != nil {
			return 0, 0, err
		}
	}
	if len(toRemove) > 0 {
		if err := client.Do(ctx, http.MethodDelete, "/roles/"+url.PathEscape(roleID)+"/permissions", rolePermissionsMutation{
			APIIdentifier: apiIdentifier,
			Permissions:   toRemove,
		}, nil); err != nil {
			return len(toAdd), 0, err
		}
	}
	return len(toAdd), len(toRemove), nil
}
