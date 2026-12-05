package crypto

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"filippo.io/hpke"
	"fmt"
	"github.com/seekritdev/terraform-provider-seekrit/internal/mlkemgrant"
	"regexp"
	"strings"
)

// Service tokens are self-contained principals: the token string itself carries
// private key alongside an independent random auth secret. Only ServiceTokenAuth
// is sent to the server, which stores its SHA-256 hash and the public key.
//
// Bundle: skt_<22-char base62 id>_v2.<auth secret>.<pkcs8 private key, base64url>
// The v3 bundle adds a 64-byte ML-KEM-1024 seed and presents the same v2 wire credential.
const (
	tokenPrefix   = "skt"
	tokenIDLength = 22
	idAlphabet    = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// CreatedServiceToken mirrors the TS CreatedServiceToken: the full secret token
// (shown once), plus the id/hash/public-key the server persists.
type CreatedServiceToken struct {
	// Token is the full secret string, sensitive — the server never sees it.
	Token string
	// TokenID is the public skt_… identifier, safe to store and display.
	TokenID string
	// TokenHash is base64url(SHA-256(wire auth credential)) — what the server stores for auth.
	TokenHash string
	// PublicKeyJWK is stored server-side to wrap DEK grants for this token.
	PublicKeyJWK string
	Recipient    *TokenRecipient
}

// TokenRecipient is the public registration signed by the token's P-256 key.
type TokenRecipient struct {
	PublicKey string `json:"publicKey"`
	Signature string `json:"signature"`
}

// randomTokenID reproduces token.ts randomTokenId: rejection-sampled base62 of
// length 22, prefixed with "skt_". (The exact RNG need not match the TS output;
// only the alphabet and shape matter for a fresh random id.)
func randomTokenID() (string, error) {
	out := make([]byte, 0, tokenIDLength)
	for len(out) < tokenIDLength {
		buf := make([]byte, tokenIDLength-len(out))
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, bb := range buf {
			if bb < 248 { // avoid modulo bias (248 = 62*4)
				out = append(out, idAlphabet[int(bb)%62])
			}
			if len(out) == tokenIDLength {
				break
			}
		}
	}
	return tokenPrefix + "_" + string(out), nil
}

// HashToken computes base64url(SHA-256(token)) over the UTF-8 token bytes —
// identical to packages/crypto/src/token.ts hashToken.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return b64.EncodeToString(sum[:])
}

// CreateServiceToken mints a fresh ECDH P-256 keypair and assembles the token
// string, hash, and public JWK — the client-side half of POST /v1/orgs/{org}/tokens.
func CreateServiceToken(legacy bool) (CreatedServiceToken, error) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CreatedServiceToken{}, err
	}
	priv, err := signer.ECDH()
	if err != nil {
		return CreatedServiceToken{}, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return CreatedServiceToken{}, err
	}
	tokenID, err := randomTokenID()
	if err != nil {
		return CreatedServiceToken{}, err
	}
	authBytes := make([]byte, 32)
	if _, err := rand.Read(authBytes); err != nil {
		return CreatedServiceToken{}, err
	}
	auth := tokenID + "_v2." + b64.EncodeToString(authBytes)
	token := auth + "." + b64.EncodeToString(pkcs8)
	pubJWK, err := publicKeyJWK(priv.PublicKey())
	if err != nil {
		return CreatedServiceToken{}, err
	}
	created := CreatedServiceToken{
		Token:        token,
		TokenID:      tokenID,
		TokenHash:    HashToken(auth),
		PublicKeyJWK: pubJWK,
	}
	if legacy {
		return created, nil
	}
	recipient, err := mlkem.GenerateKey1024()
	if err != nil {
		return CreatedServiceToken{}, err
	}
	publicKey := "mlkem1024." + b64.EncodeToString(recipient.EncapsulationKey().Bytes())
	binding, err := json.Marshal([]string{"seekrit/service-token-recipient/v1", "register", tokenID, created.TokenHash, publicKey})
	if err != nil {
		return CreatedServiceToken{}, err
	}
	digest := sha256.Sum256(binding)
	r, s, err := ecdsa.Sign(rand.Reader, signer, digest[:])
	if err != nil {
		return CreatedServiceToken{}, err
	}
	// WebCrypto's ECDSA representation is fixed-width R || S.
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	created.Recipient = &TokenRecipient{PublicKey: publicKey, Signature: b64.EncodeToString(signature)}
	created.Token = strings.Replace(token, "_v2.", "_v3.", 1) + "." + b64.EncodeToString(recipient.Bytes())
	return created, nil
}

var serviceAuthRE = regexp.MustCompile(`^(skt_[0-9A-Za-z]+_v2\.[A-Za-z0-9_-]{43})(?:\.[A-Za-z0-9_-]+)?$`)

var upgradedTokenRE = regexp.MustCompile(`^(skt_[0-9A-Za-z]+)_v3\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{85}[AQgw])$`)

// ServiceTokenAuth returns only the independent authentication credential.
func ServiceTokenAuth(token string) (string, error) {
	if m := upgradedTokenRE.FindStringSubmatch(token); m != nil {
		return m[1] + "_v2." + m[2], nil
	}
	m := serviceAuthRE.FindStringSubmatch(token)
	if m == nil {
		return "", fmt.Errorf("a v2 service token is required for API access; replace legacy tokens in the dashboard")
	}
	return m[1], nil
}

// RecipientKey recovers the independent seed, which stays in the provider process.
func RecipientKey(token string) (hpke.PrivateKey, error) {
	if m := upgradedTokenRE.FindStringSubmatch(token); m != nil {
		return mlkemgrant.Key(m[4])
	}
	return nil, nil
}

// IsServiceToken reports whether a credential is a seekrit service token.
func IsServiceToken(value string) bool {
	return strings.HasPrefix(value, tokenPrefix+"_")
}

// ParseServiceToken splits a token into its id and private key. Only the first
// two underscores are separators — the base64url key segment may itself contain
// underscores — so we split manually rather than on all underscores
// (packages/crypto/src/token.ts parseServiceToken).
func ParseServiceToken(token string) (tokenID string, priv *ecdh.PrivateKey, err error) {
	if !strings.HasPrefix(token, tokenPrefix+"_") {
		return "", nil, fmt.Errorf("not a valid seekrit service token")
	}
	rest := token[len(tokenPrefix)+1:] // after "skt_"
	i := strings.IndexByte(rest, '_')
	if i <= 0 || i == len(rest)-1 {
		return "", nil, fmt.Errorf("not a valid seekrit service token")
	}
	idSuffix, keyB64 := rest[:i], rest[i+1:]
	if !isBase62(idSuffix) {
		return "", nil, fmt.Errorf("not a valid seekrit service token")
	}
	if m := upgradedTokenRE.FindStringSubmatch(token); m != nil {
		keyB64 = m[3]
	} else if strings.HasPrefix(keyB64, "v2.") {
		if _, err := ServiceTokenAuth(token); err != nil {
			return "", nil, err
		}
		parts := strings.Split(keyB64, ".")
		if len(parts) != 3 {
			return "", nil, fmt.Errorf("auth credential has no private key")
		}
		keyB64 = parts[2]
	}
	pkcs8, err := b64.DecodeString(keyB64)
	if err != nil {
		return "", nil, fmt.Errorf("service token private key is corrupted: %w", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return "", nil, fmt.Errorf("service token private key is corrupted: %w", err)
	}
	priv, err = toECDH(parsed)
	if err != nil {
		return "", nil, fmt.Errorf("service token private key is corrupted: %w", err)
	}
	return tokenPrefix + "_" + idSuffix, priv, nil
}

// PublicKeyJWK derives the stored public-key JWK from a token's private key.
func PublicKeyJWK(priv *ecdh.PrivateKey) (string, error) {
	return publicKeyJWK(priv.PublicKey())
}

func isBase62(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			return false
		}
	}
	return true
}
