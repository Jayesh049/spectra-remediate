// Fixtures for shared cryptography rules in Go (coverage wave 3).
package crypto_fixtures

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	mrand "math/rand"
)

func EncryptFixed(data []byte) []byte {
	// ruleid: aise.generic.crypto.hardcoded-key
	key := []byte("0123456789abcdef")
	block, _ := aes.NewCipher(key)
	// ruleid: aise.generic.crypto.static-iv
	// ruleid: aise.generic.crypto.hardcoded-key
	mode := cipher.NewCBCEncrypter(block, []byte("fedcba9876543210"))
	out := make([]byte, len(data))
	mode.CryptBlocks(out, data)
	return out
}

func EncryptFresh(data []byte, key []byte) []byte {
	block, _ := aes.NewCipher(key)
	iv := make([]byte, aes.BlockSize)
	_, _ = rand.Read(iv)
	// ok: aise.generic.crypto.static-iv
	mode := cipher.NewCBCEncrypter(block, iv)
	out := make([]byte, len(data))
	mode.CryptBlocks(out, data)
	return out
}

func Legacy(data []byte) []byte {
	// ruleid: aise.generic.crypto.weak-cipher
	block, _ := des.NewCipher(make([]byte, 8))
	out := make([]byte, len(data))
	copy(out, data)
	_ = block
	return out
}

func ETag(body []byte) [16]byte {
	// ruleid: aise.generic.crypto.weak-hash
	return md5.Sum(body)
}

func ResetCode() int {
	// ruleid: aise.generic.crypto.weak-random
	session_token := mrand.Intn(1_000_000)
	return session_token
}

func StrongResetCode() ([]byte, error) {
	// ok: aise.generic.crypto.weak-random
	resetToken := make([]byte, 16)
	_, err := rand.Read(resetToken)
	return resetToken, err
}

func Offset(n int) int {
	// ok: aise.generic.crypto.weak-random
	offset := mrand.Intn(n)
	return offset
}

func Keys() (*rsa.PrivateKey, *rsa.PrivateKey, error) {
	// ruleid: aise.generic.crypto.short-key
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return nil, nil, err
	}
	// ok: aise.generic.crypto.short-key
	strong, err := rsa.GenerateKey(rand.Reader, 3072)
	return weak, strong, err
}