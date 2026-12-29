package syremote

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	defaultTokenTTL = 30 * 24 * time.Hour
	bcryptCost      = bcrypt.DefaultCost
)

var (
	errInvalidToken = errors.New("invalid or expired session token")
	errDecryptCode  = errors.New("decrypting assist code failed")
)

// tokenClaims is the signed payload embedded in SyRemote bearer tokens.
type tokenClaims struct {
	Sub uint   `json:"sub"`
	UID uint   `json:"uid"`
	Usr string `json:"usr"`
	Adm bool   `json:"adm,omitempty"`
	Ver uint   `json:"ver,omitempty"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
}

type tokenCodec struct {
	signKey []byte
	aesKey  []byte
}

func newTokenCodec(secret []byte) *tokenCodec {
	signMAC := sha256.Sum256(append([]byte("syremote-token-v1:"), secret...))
	aesMAC := sha256.Sum256(append([]byte("syremote-code-v1:"), secret...))

	return &tokenCodec{
		signKey: signMAC[:],
		aesKey:  aesMAC[:],
	}
}

func (c *tokenCodec) issue(acc *Account, now time.Time) (string, time.Time, error) {
	exp := now.Add(defaultTokenTTL)
	claims := tokenClaims{
		Sub: acc.ID,
		UID: acc.HeadscaleUserID,
		Usr: acc.Username,
		Adm: acc.IsAdmin,
		Ver: acc.TokenVersion,
		Iat: now.Unix(),
		Exp: exp.Unix(),
	}

	raw, err := json.Marshal(claims)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("marshaling token claims: %w", err)
	}

	payload := base64.RawURLEncoding.EncodeToString(raw)
	sig := c.sign(payload)

	return payload + "." + base64.RawURLEncoding.EncodeToString(sig), exp, nil
}

func (c *tokenCodec) verify(token string, now time.Time) (tokenClaims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return tokenClaims{}, errInvalidToken
	}

	gotSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return tokenClaims{}, errInvalidToken
	}

	wantSig := c.sign(parts[0])
	if !hmac.Equal(gotSig, wantSig) {
		return tokenClaims{}, errInvalidToken
	}

	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return tokenClaims{}, errInvalidToken
	}

	var claims tokenClaims

	err = json.Unmarshal(raw, &claims)
	if err != nil {
		return tokenClaims{}, errInvalidToken
	}

	if claims.Sub == 0 || claims.UID == 0 || claims.Exp <= now.Unix() {
		return tokenClaims{}, errInvalidToken
	}

	return claims, nil
}

func (c *tokenCodec) sign(payload string) []byte {
	mac := hmac.New(sha256.New, c.signKey)
	_, _ = mac.Write([]byte(payload))

	return mac.Sum(nil)
}

func (c *tokenCodec) encryptCode(plain string) (string, error) {
	block, err := aes.NewCipher(c.aesKey)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())

	_, err = io.ReadFull(rand.Reader, nonce)
	if err != nil {
		return "", err
	}

	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)

	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

func (c *tokenCodec) decryptCode(encoded string) (string, error) {
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return "", errDecryptCode
	}

	block, err := aes.NewCipher(c.aesKey)
	if err != nil {
		return "", errDecryptCode
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", errDecryptCode
	}

	if len(raw) < gcm.NonceSize() {
		return "", errDecryptCode
	}

	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]

	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errDecryptCode
	}

	return string(plain), nil
}

func hashSecret(plain string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(plain), bcryptCost)
	if err != nil {
		return "", err
	}

	return string(b), nil
}

func verifySecret(hash, plain string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) == nil
}

// randomDigits generates a cryptographically random numeric string of length n.
// If nonZeroFirst is true, the first digit is in [1..9] so IDs never start with 0.
func randomDigits(n int, nonZeroFirst bool) (string, error) {
	var sb strings.Builder
	sb.Grow(n)

	ten := big.NewInt(10)
	nine := big.NewInt(9)

	for i := range n {
		if i == 0 && nonZeroFirst {
			v, err := rand.Int(rand.Reader, nine)
			if err != nil {
				return "", err
			}

			// v is bounded by rand.Int(..., 9) -> [0, 8].
			//nolint:gosec
			sb.WriteByte('1' + byte(v.Int64()))

			continue
		}

		v, err := rand.Int(rand.Reader, ten)
		if err != nil {
			return "", err
		}

		// v is bounded by rand.Int(..., 10) -> [0, 9].
		//nolint:gosec
		sb.WriteByte('0' + byte(v.Int64()))
	}

	return sb.String(), nil
}

func randomInviteCode() (string, error) {
	const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

	maxVal := big.NewInt(int64(len(alphabet)))

	chunk := func(n int) (string, error) {
		var sb strings.Builder
		sb.Grow(n)

		for range n {
			v, err := rand.Int(rand.Reader, maxVal)
			if err != nil {
				return "", err
			}

			sb.WriteByte(alphabet[v.Int64()])
		}

		return sb.String(), nil
	}

	p1, err := chunk(4)
	if err != nil {
		return "", err
	}

	p2, err := chunk(4)
	if err != nil {
		return "", err
	}

	return "SYR-" + p1 + "-" + p2, nil
}

// randomTempPassword generates a readable temporary password without ambiguous characters.
func randomTempPassword(length int) (string, error) {
	const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz"

	if length < 10 {
		length = 12
	}

	maxVal := big.NewInt(int64(len(alphabet)))

	var sb strings.Builder
	sb.Grow(length)

	for range length {
		v, err := rand.Int(rand.Reader, maxVal)
		if err != nil {
			return "", err
		}

		sb.WriteByte(alphabet[v.Int64()])
	}

	return sb.String(), nil
}

// ipRateLimiter enforces a simple sliding-window request cap per key.
type ipRateLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	limit   int
	entries map[string][]time.Time
}

func newIPRateLimiter(limit int, window time.Duration) *ipRateLimiter {
	return &ipRateLimiter{
		window:  window,
		limit:   limit,
		entries: make(map[string][]time.Time),
	}
}

func (l *ipRateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := now.Add(-l.window)
	prev := l.entries[key]
	kept := prev[:0]

	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}

	if len(kept) >= l.limit {
		l.entries[key] = kept

		return false
	}

	l.entries[key] = append(kept, now)

	return true
}
