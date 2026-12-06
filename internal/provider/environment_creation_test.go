package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/seekritdev/terraform-provider-seekrit/internal/client"
	"github.com/seekritdev/terraform-provider-seekrit/internal/crypto"
	"github.com/seekritdev/terraform-provider-seekrit/internal/mlkemgrant"
)

func TestEnvironmentCreationDefaults(t *testing.T) {
	const org = "org_fixture"
	issuer, err := crypto.CreateServiceToken(false)
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := crypto.ParseServiceToken(issuer.Token)
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.RecipientKey(issuer.Token)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := crypto.CreateServiceToken(false)
	if err != nil {
		t.Fatal(err)
	}
	readerKey, err := crypto.RecipientKey(reader.Token)
	if err != nil {
		t.Fatal(err)
	}
	issuerPrincipal := mlkemgrant.Principal{Type: "service_token", ID: issuer.TokenID}
	readerPrincipal := mlkemgrant.Principal{Type: "service_token", ID: reader.TokenID}
	own := client.CreationRecipient{Principal: issuerPrincipal, PublicKey: issuer.Recipient.PublicKey}
	shared := client.CreationRecipient{Principal: readerPrincipal, PublicKey: reader.Recipient.PublicKey}
	policy := crypto.QuorumPolicy{ID: "e099c20e-1c89-4c0f-8ede-887799000000", Threshold: 2, Custodians: []crypto.Custodian{
		{Principal: readerPrincipal, PublicKey: shared.PublicKey, ShareIndex: 2},
		{Principal: issuerPrincipal, PublicKey: own.PublicKey, ShareIndex: 1},
	}}
	for _, tc := range []struct {
		name, kind      string
		legacy, blocked bool
	}{
		{"app", "apps", false, false},
		{"group", "groups", false, false},
		{"legacy recovery", "apps", true, false},
		{"blocked reader", "groups", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posted struct {
				Name            string                    `json:"name"`
				ID              string                    `json:"environmentId"`
				Wrapped         string                    `json:"wrappedDek"`
				RecoveryWrapped string                    `json:"recoveryWrappedDek"`
				Initial         *client.InitialGeneration `json:"initialGeneration"`
			}
			posts := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("content-type", "application/json")
				switch r.URL.Path {
				case "/v1/orgs/org_fixture/environment-creation-plan":
					queryKey := "appId"
					if tc.kind == "groups" {
						queryKey = "groupId"
					}
					if r.URL.Query().Get(queryKey) != "parent" {
						t.Error("missing owner on plan")
					}
					plan := client.EnvironmentCreationPlan{Recipients: []client.CreationRecipient{own, shared}, Recovery: &policy}
					if tc.blocked {
						plan.Blockers = []string{"Update existing reader"}
					}
					json.NewEncoder(w).Encode(plan)
				case "/v1/orgs/org_fixture/recovery/quorum/creation":
					json.NewEncoder(w).Encode(client.RecoveryCreationKeys{LegacyKey: &reader.PublicKeyJWK})
				case "/v1/orgs/org_fixture/" + tc.kind + "/parent/access-recipients":
					json.NewEncoder(w).Encode(map[string]any{"recipients": []client.AppAccessRecipient{}})
				case "/v1/orgs/org_fixture/" + tc.kind + "/parent/envs":
					posts++
					if err := json.NewDecoder(r.Body).Decode(&posted); err != nil {
						t.Error(err)
					}
					json.NewEncoder(w).Encode(map[string]any{"environment": client.Environment{Name: posted.Name}})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			data := providerData{client: client.New(server.URL, issuer.Token, "test", server.Client()), orgID: org, tokenID: issuer.TokenID, recipient: key, tokenPubJWK: issuer.PublicKeyJWK}
			env, err := data.createEnvironment(context.Background(), tc.kind, "parent", "Staging", "staging", tc.legacy)
			if tc.blocked {
				if err == nil || posts != 0 {
					t.Fatal("a blocked plan created an environment")
				}
				return
			}
			if err != nil || posts != 1 || env.Name != "Staging" {
				t.Fatalf("failed to create environment: %v", err)
			}
			if tc.legacy {
				if posted.Initial != nil || posted.ID == "" {
					t.Fatal("invalid legacy environment")
				}
				dek, err := crypto.UnwrapDEK(posted.Wrapped, private)
				if err != nil {
					t.Fatal(err)
				}
				_, recoveryPrivate, err := crypto.ParseServiceToken(reader.Token)
				if err != nil {
					t.Fatal(err)
				}
				recovered, err := crypto.UnwrapDEK(posted.RecoveryWrapped, recoveryPrivate)
				if err != nil || !bytes.Equal(dek, recovered) {
					t.Fatal("legacy recovery could not open the environment key")
				}
				return
			}
			initial := posted.Initial
			if initial == nil || posted.Wrapped != "" || len(initial.Grants) != 2 || initial.Recovery == nil || initial.Recovery.PolicyID != policy.ID {
				t.Fatal("missing grants or recovery cover")
			}
			first, err := mlkemgrant.Open(mlkemgrant.Grant{Wrapped: initial.Grants[0].WrappedDEK, Generation: initial.Generation, Recipient: &issuerPrincipal}, org, initial.EnvironmentID, issuer.TokenID, key)
			if err != nil {
				t.Fatal(err)
			}
			second, err := mlkemgrant.Open(mlkemgrant.Grant{Wrapped: initial.Grants[1].WrappedDEK, Generation: initial.Generation, Recipient: &readerPrincipal}, org, initial.EnvironmentID, reader.TokenID, readerKey)
			if err != nil || !bytes.Equal(first, second) {
				t.Fatal("inherited grant does not open the same DEK")
			}
		})
	}
}
