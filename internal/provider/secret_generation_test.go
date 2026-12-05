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

func TestSecretWriteAcrossGenerationSwitch(t *testing.T) {
	const org = "org_example"
	const env = "env_example"
	const generation = "11111111-2222-4333-8444-555555555555"
	token, err := crypto.CreateServiceToken(false)
	if err != nil {
		t.Fatal(err)
	}
	id, priv, err := crypto.ParseServiceToken(token.Token)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := crypto.RecipientKey(token.Token)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := crypto.ServiceTokenAuth(token.Token)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, newKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	oldGrant, err := crypto.WrapDEK(oldKey, token.PublicKeyJWK)
	if err != nil {
		t.Fatal(err)
	}
	principal := mlkemgrant.Principal{Type: "service_token", ID: id}
	newGrant, err := mlkemgrant.Seal(newKey, org, env, generation, principal, token.Recipient.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	writes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+auth {
			t.Error("wrong wire credential")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "GET" {
			if r.URL.Query().Get("grants") != "ml-kem-1024" {
				t.Error("missing grant capability")
			}
			grant := mlkemgrant.Grant{Wrapped: oldGrant, Generation: "legacy"}
			if writes > 0 {
				grant = mlkemgrant.Grant{Wrapped: newGrant, Generation: generation, Recipient: &principal}
			}
			_ = json.NewEncoder(w).Encode(grant)
			return
		}
		if r.Method != "PUT" {
			t.Errorf("unexpected method %s", r.Method)
			return
		}
		writes++
		wantKey, wantGeneration := oldKey, "legacy"
		if writes == 2 {
			wantKey, wantGeneration = newKey, generation
		}
		if r.Header.Get("X-Seekrit-Key-Generation") != wantGeneration {
			t.Error("write is missing its key generation")
		}
		var body struct{ Ciphertext string }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		value, err := crypto.DecryptSecret(wantKey, body.Ciphertext, crypto.SecretAAD(env, "CANARY"))
		if err != nil || value != "canary" {
			t.Error("ciphertext does not match this generation")
		}
		if writes == 1 {
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = w.Write([]byte(`{"error":{"code":"stale_key_generation","message":"switched"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"secret":{"name":"CANARY","version":2}}`))
	}))
	defer server.Close()
	resource := secretResource{data: &providerData{client: client.New(server.URL, auth, "test", server.Client()), orgID: org, tokenID: id, tokenPriv: priv, recipient: pq}}
	secret, err := resource.write(context.Background(), env, "CANARY", "canary")
	if err != nil || secret.Version != 2 || writes != 2 {
		t.Fatalf("generation retry failed after %d writes: %v", writes, err)
	}
}
