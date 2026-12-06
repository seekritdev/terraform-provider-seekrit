package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/seekritdev/terraform-provider-seekrit/internal/mlkemgrant"
)

type Custodian struct {
	mlkemgrant.Principal
	PublicKey  string `json:"publicKey"`
	ShareIndex int    `json:"shareIndex"`
}
type QuorumPolicy struct {
	ID         string      `json:"id"`
	Threshold  int         `json:"threshold"`
	Custodians []Custodian `json:"custodians"`
}
type recoveryShare struct {
	Custodian
	Commitment   string `json:"commitment"`
	WrappedShare string `json:"wrappedShare"`
}
type generationRecovery struct {
	ShareSetID string          `json:"shareSetId"`
	Threshold  int             `json:"threshold"`
	Shares     []recoveryShare `json:"shares"`
}
type QuorumCover struct {
	PolicyID  string             `json:"policyId"`
	Recovery  generationRecovery `json:"recovery"`
	Challenge string             `json:"challenge"`
	Verifier  string             `json:"verifier"`
}

// Multiply in the same GF(256) as packages/crypto/src/shamir.ts (AES polynomial 0x11b).
func fieldMultiply(a, b byte) byte {
	var product byte
	for range 8 {
		product ^= a & (0 - (b & 1))
		a = (a << 1) ^ (0x1b & (0 - (a >> 7)))
		b >>= 1
	}
	return product
}

// PrepareQuorumCover binds each Shamir share and the recovery challenge to this physical generation.
func PrepareQuorumCover(org, env, generation string, policy QuorumPolicy, dek []byte) (*QuorumCover, error) {
	n, k := len(policy.Custodians), policy.Threshold
	if len(dek) != 32 || k < 1 || k > n || n > 255 || policy.ID == "" {
		return nil, errors.New("invalid quorum policy")
	}
	set, err := uuid.NewRandom()
	if err != nil {
		return nil, err
	}
	recovery := generationRecovery{ShareSetID: set.String(), Threshold: k, Shares: make([]recoveryShare, 0, n)}
	// Each byte gets its own independent polynomial with the data key byte as its constant term.
	coefficients := make([]byte, (k-1)*len(dek))
	defer clear(coefficients)
	if _, err = rand.Read(coefficients); err != nil {
		return nil, err
	}
	indices := make(map[int]bool, n)
	keys := make(map[string]bool, n)
	holders := make(map[mlkemgrant.Principal]bool, n)
	var share [33]byte
	defer clear(share[:])
	for _, c := range policy.Custodians {
		if c.ShareIndex < 1 || c.ShareIndex > n || indices[c.ShareIndex] || keys[c.PublicKey] || holders[c.Principal] || c.ID == "" || (c.Type != "user" && c.Type != "service_token") {
			return nil, errors.New("invalid or duplicate recovery custodian")
		}
		indices[c.ShareIndex] = true
		keys[c.PublicKey] = true
		holders[c.Principal] = true
		x := byte(c.ShareIndex)
		share[0] = x
		for i, secret := range dek {
			var v byte
			for j := k - 2; j >= 0; j-- {
				v = fieldMultiply(v, x) ^ coefficients[i*(k-1)+j]
			}
			share[i+1] = fieldMultiply(v, x) ^ secret
		}
		digest := sha512.Sum512(share[:])
		wrapped, err := mlkemgrant.SealShare(share[1:], org, env, generation, c.Principal, c.PublicKey, recovery.ShareSetID, k, n, c.ShareIndex)
		if err != nil {
			return nil, err
		}
		recovery.Shares = append(recovery.Shares, recoveryShare{Custodian: c, Commitment: hex.EncodeToString(digest[:]), WrappedShare: wrapped})
	}
	proofBytes, err := GenerateDEK()
	if err != nil {
		return nil, err
	}
	defer clear(proofBytes)
	proof := hex.EncodeToString(proofBytes)
	var aad bytes.Buffer
	enc := json.NewEncoder(&aad)
	enc.SetEscapeHTML(false)
	if err = enc.Encode([]string{"seekrit/live-recovery/proof/v1", org, env, generation, policy.ID, recovery.ShareSetID}); err != nil {
		return nil, err
	}
	challenge, err := EncryptSecret(dek, proof, string(bytes.TrimSuffix(aad.Bytes(), []byte{'\n'})))
	if err != nil {
		return nil, err
	}
	verifier := sha256.Sum256([]byte(proof))
	return &QuorumCover{PolicyID: policy.ID, Recovery: recovery, Challenge: challenge, Verifier: "sha256:" + hex.EncodeToString(verifier[:])}, nil
}
