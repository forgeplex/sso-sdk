package sync

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	sso "github.com/forgeplex/sso-sdk"
)

// OrgScopes lists the minimum Management API scopes required to idempotently
// provision organizations in forgeplex/sso.
var OrgScopes = []string{
	"create:organizations",
	"read:organizations",
}

// OrgInput describes an organization to ensure in a target SSO Realm.
type OrgInput struct {
	Name        string
	DisplayName string
	Metadata    map[string]any
}

// OrgResult summarizes the outcome of EnsureOrganization.
type OrgResult struct {
	Partition string
	RealmID   string
	ID        string
	Name      string
	Created   bool
	Skipped   bool
	Reason    string
}

// EnsureOrganization idempotently provisions an organization in forgeplex/sso
// using POST /organizations via sso-sdk Client.Do. When management credentials
// are not configured on target, it returns Skipped=true with nil error.
func EnsureOrganization(ctx context.Context, target RealmTarget, in OrgInput) (OrgResult, error) {
	name := normalizeOrgName(in.Name)
	if name == "" {
		return OrgResult{}, fmt.Errorf("sync: organization name is required")
	}

	out := OrgResult{
		Partition: strings.TrimSpace(target.Partition),
		RealmID:   strings.TrimSpace(target.RealmID),
		Name:      name,
	}
	if !hasManagementCredentials(target) {
		out.Skipped = true
		out.Reason = "sso management credentials not configured"
		return out, nil
	}

	client, err := sso.New(sso.Config{
		IssuerURL:     strings.TrimSpace(target.IssuerURL),
		ManagementURL: strings.TrimSpace(target.ManagementURL),
		Audience:      strings.TrimSpace(target.ManagementAudience),
		RealmID:       out.RealmID,
		ClientID:      strings.TrimSpace(target.ClientID),
		ClientSecret:  strings.TrimSpace(target.ClientSecret),
		Scopes:        OrgScopes,
		HTTPClient:    target.HTTPClient,
	})
	if err != nil {
		return out, fmt.Errorf("sync: partition %q init org sso client: %w", out.Partition, err)
	}

	body := map[string]any{
		"name": name,
	}
	if dn := strings.TrimSpace(in.DisplayName); dn != "" {
		body["display_name"] = dn
	}
	if out.RealmID != "" {
		body["realm_id"] = out.RealmID
	}
	if len(in.Metadata) > 0 {
		body["metadata"] = in.Metadata
	}

	var resp organizationResp
	if err := client.Do(ctx, http.MethodPost, "/organizations", body, &resp); err != nil {
		var apiErr *sso.Error
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict {
			existing, getErr := fetchOrgByName(ctx, client, name)
			if getErr == nil && existing.ID != "" {
				out.ID = existing.ID
				out.Name = existing.Name
			}
			return out, nil
		}
		return out, fmt.Errorf("sync: partition %q create organization %q: %w", out.Partition, name, err)
	}

	out.ID = resp.ID
	if resp.Name != "" {
		out.Name = resp.Name
	}
	out.Created = true
	return out, nil
}

type organizationResp struct {
	ID          string `json:"id"`
	RealmID     string `json:"realm_id"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
}

func fetchOrgByName(ctx context.Context, client *sso.Client, name string) (organizationResp, error) {
	var resp organizationResp
	path := "/organizations/name/" + url.PathEscape(name)
	if err := client.Do(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return organizationResp{}, err
	}
	return resp, nil
}

func hasManagementCredentials(target RealmTarget) bool {
	if strings.TrimSpace(target.ClientID) == "" || strings.TrimSpace(target.ClientSecret) == "" {
		return false
	}
	return strings.TrimSpace(target.IssuerURL) != "" || strings.TrimSpace(target.ManagementURL) != ""
}

// normalizeOrgName enforces SSO's `^[a-z0-9][a-z0-9_-]{0,49}$` organization identifier rule.
func normalizeOrgName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), 50))
	prevSep := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevSep = false
		case r == '_' || r == '-':
			if b.Len() > 0 && !prevSep {
				b.WriteRune(r)
				prevSep = true
			}
		default:
			if b.Len() > 0 && !prevSep {
				b.WriteByte('-')
				prevSep = true
			}
		}
		if b.Len() >= 50 {
			break
		}
	}
	return strings.TrimRight(b.String(), "-_")
}
