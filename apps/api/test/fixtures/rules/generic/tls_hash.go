// Fixtures for aise.generic.tls.verification-disabled and aise.generic.crypto.weak-password-hash in Go.
package security

import (
	"crypto/md5"
	"crypto/tls"
	"net/http"
)

func Client() *http.Client {
	transport := &http.Transport{
		// ruleid: aise.generic.tls.verification-disabled
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	return &http.Client{Transport: transport}
}

func Hash(password string) [16]byte {
	// ruleid: aise.generic.crypto.weak-password-hash
	return md5.Sum([]byte(password))
}

func Checksum(content []byte) [16]byte {
	// ok: aise.generic.crypto.weak-password-hash
	// ruleid: aise.generic.crypto.weak-hash
	return md5.Sum(content)
}
