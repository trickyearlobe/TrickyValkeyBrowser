package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

// User is the authenticated principal carried in the session cookie.
type User struct {
	Subject   string    `json:"sub"`
	Name      string    `json:"name,omitempty"`
	Email     string    `json:"email,omitempty"`
	Groups    []string  `json:"groups,omitempty"`
	Expires   time.Time `json:"exp"`
	Anonymous bool      `json:"anon,omitempty"`
}

// Display returns the best human-readable identifier for the user.
func (u User) Display() string {
	switch {
	case u.Anonymous:
		return "anonymous"
	case u.Email != "":
		return u.Email
	case u.Name != "":
		return u.Name
	}
	return u.Subject
}

// Codec seals and opens small JSON payloads with AES-256-GCM. A purpose string is
// bound into each value as associated data so that a cookie minted for one
// purpose cannot be replayed as another.
type Codec struct {
	aead cipher.AEAD
}

// NewCodec derives an AES-256 key from secret, which must be at least 32 bytes.
func NewCodec(secret []byte) (*Codec, error) {
	if len(secret) < 32 {
		return nil, errors.New("session key must be at least 32 bytes")
	}
	key := sha256.Sum256(secret)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Codec{aead: aead}, nil
}

// Seal encrypts v as JSON.
func (c *Codec) Seal(purpose string, v any) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := c.aead.Seal(nonce, nonce, plain, []byte(purpose))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Open decrypts a value produced by Seal with the same purpose into v.
func (c *Codec) Open(purpose, s string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	ns := c.aead.NonceSize()
	if len(raw) < ns {
		return errors.New("short value")
	}
	plain, err := c.aead.Open(nil, raw[:ns], raw[ns:], []byte(purpose))
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, v)
}
