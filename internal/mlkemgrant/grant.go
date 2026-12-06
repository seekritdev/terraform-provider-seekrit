// Package mlkemgrant handles the wd3 environment grant shared by the Go SDK and Terraform.
package mlkemgrant

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"filippo.io/hpke"
)

var encoding = base64.RawURLEncoding.Strict()
var generationID = regexp.MustCompile("^(?i:[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$")

type Principal struct {
	Type string `json:"principalType"`
	ID   string `json:"principalId"`
}

type Grant struct {
	Wrapped    string     `json:"wrappedDek"`
	Generation string     `json:"keyGeneration,omitempty"`
	Recipient  *Principal `json:"recipient,omitempty"`
}

func (g Grant) Legacy() bool { return g.Generation == "" || g.Generation == "legacy" }

func Key(seed string) (hpke.PrivateKey, error) {
	raw, err := encoding.DecodeString(seed)
	if err != nil || len(raw) != 64 {
		return nil, errors.New("invalid ML-KEM-1024 seed")
	}
	defer clear(raw)
	return hpke.MLKEM1024().NewPrivateKey(raw)
}

func context(org, env, generation string, p Principal, public string) ([]byte, error) {
	if org == "" || env == "" || !generationID.MatchString(generation) || p.ID == "" || (p.Type != "user" && p.Type != "service_token") {
		return nil, errors.New("invalid ML-KEM-1024 grant context")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode([]string{"seekrit/environment-grant/wd3", org, env, p.Type, p.ID, generation, public})
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), err
}

func Open(g Grant, org, env, tokenID string, key hpke.PrivateKey) ([]byte, error) {
	if key == nil || g.Recipient == nil || g.Recipient.Type != "service_token" || g.Recipient.ID != tokenID {
		return nil, errors.New("grant does not address this service token")
	}
	parts := strings.Split(g.Wrapped, ".")
	if len(parts) != 3 || parts[0] != "wd3" || len(parts[1]) != 2091 || len(parts[2]) != 64 {
		return nil, errors.New("invalid wd3 envelope")
	}
	enc, err := encoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid ML-KEM-1024 encapsulation")
	}
	ciphertext, err := encoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid ML-KEM-1024 ciphertext")
	}
	info, err := context(org, env, g.Generation, *g.Recipient, "mlkem1024."+encoding.EncodeToString(key.PublicKey().Bytes()))
	if err != nil {
		return nil, err
	}
	return hpke.Open(key, hpke.HKDFSHA512(), hpke.AES256GCM(), info, append(enc, ciphertext...))
}

func Seal(dek []byte, org, env, generation string, p Principal, public string) (string, error) {
	info, err := context(org, env, generation, p, public)
	if err != nil {
		return "", err
	}
	return sealPayload("wd3", dek, public, info)
}

// SealShare uses the ws3 context shared by live recovery and the offline archive reader.
func SealShare(payload []byte, org, env, generation string, p Principal, public, shareSet string, threshold, count, index int) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode([]string{"seekrit/environment-recovery/ws3", org, env, p.Type, p.ID, generation, public, shareSet, strconv.Itoa(threshold), strconv.Itoa(count), strconv.Itoa(index)})
	if err != nil {
		return "", err
	}
	return sealPayload("ws3", payload, public, bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}))
}

func sealPayload(prefix string, payload []byte, public string, info []byte) (string, error) {
	encoded, ok := strings.CutPrefix(public, "mlkem1024.")
	if !ok || len(payload) != 32 {
		return "", errors.New("recipient needs an ML-KEM-1024 key")
	}
	raw, err := encoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	key, err := hpke.MLKEM1024().NewPublicKey(raw)
	if err != nil {
		return "", err
	}
	enc, sender, err := hpke.NewSender(key, hpke.HKDFSHA512(), hpke.AES256GCM(), info)
	if err != nil {
		return "", err
	}
	ciphertext, err := sender.Seal(nil, payload)
	if err != nil {
		return "", err
	}
	return prefix + "." + encoding.EncodeToString(enc) + "." + encoding.EncodeToString(ciphertext), nil
}
