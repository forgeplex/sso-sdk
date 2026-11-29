package sync

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestEnsureOrganizationSkippedWithoutCredentials(t *testing.T) {
	res, err := EnsureOrganization(context.Background(), RealmTarget{
		Partition: "demo",
		RealmID:   "realm-1",
	}, OrgInput{
		Name:        "M_ACME_01",
		DisplayName: "Acme Corp",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Skipped {
		t.Fatalf("expected Skipped=true when management credentials absent, got %+v", res)
	}
	if res.Name != "m_acme_01" {
		t.Fatalf("expected normalized name m_acme_01, got %q", res.Name)
	}
}

func TestEnsureOrganizationCreateAndConflictIdempotent(t *testing.T) {
	var created atomic.Bool
	var lastPayload map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/oauth/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"m2m-tok","token_type":"Bearer","expires_in":3600}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/organizations":
			if err := json.NewDecoder(r.Body).Decode(&lastPayload); err != nil {
				t.Fatalf("decode org payload: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			if !created.Swap(true) {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":"org-123","realm_id":"realm-1","name":"acme-co","display_name":"Acme Co"}`))
				return
			}
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"conflict","message":"already exists"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/organizations/name/acme-co":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"org-123","realm_id":"realm-1","name":"acme-co","display_name":"Acme Co"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	target := RealmTarget{
		Partition:     "demo",
		IssuerURL:     srv.URL,
		ManagementURL: srv.URL,
		Audience:      "https://api.example.com",
		RealmID:       "realm-1",
		ClientID:      "client-id",
		ClientSecret:  "client-secret",
		HTTPClient:    srv.Client(),
	}

	res, err := EnsureOrganization(context.Background(), target, OrgInput{
		Name:        "Acme Co!",
		DisplayName: "Acme Co",
		Metadata:    map[string]any{"merchant_id": "m-1"},
	})
	if err != nil {
		t.Fatalf("first EnsureOrganization: %v", err)
	}
	if !res.Created || res.Skipped || res.ID != "org-123" || res.Name != "acme-co" {
		t.Fatalf("unexpected first result: %+v", res)
	}
	if lastPayload["realm_id"] != "realm-1" || lastPayload["name"] != "acme-co" {
		t.Fatalf("unexpected payload sent to SSO: %#v", lastPayload)
	}

	res2, err := EnsureOrganization(context.Background(), target, OrgInput{
		Name:        "Acme Co!",
		DisplayName: "Acme Co",
	})
	if err != nil {
		t.Fatalf("second EnsureOrganization: %v", err)
	}
	if res2.Created || res2.ID != "org-123" || res2.Name != "acme-co" {
		t.Fatalf("unexpected conflict result: %+v", res2)
	}

	long := normalizeOrgName("Merchant " + strings.Repeat("a", 60))
	if len(long) > 50 {
		t.Fatalf("expected length <= 50, got %d (%q)", len(long), long)
	}
}
