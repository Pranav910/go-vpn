package packet

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"

	"golang.org/x/crypto/chacha20poly1305"
)

var key = "K1sx/H5lZoGQbxpwroHhLecnL+znoay1dH2+Bc6OcgU="

func createAEAD() (cipher.AEAD, error) {
	key, err := base64.StdEncoding.DecodeString(key)

	aead, err := chacha20poly1305.NewX([]byte(key))
	if err != nil {
		return nil, err
	}

	return aead, nil
}

func Encrypt(payload []byte) []byte {
	aead, err := createAEAD()	
	if err != nil {
		panic(err)
	}

	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(payload)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}

	sealed := aead.Seal(nonce, nonce, payload, nil)

	return sealed
}

func Decrypt(sealed []byte) []byte {
	aead, err := createAEAD()	
	if err != nil {
		panic(err)
	}

	n, ct := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	opened, err := aead.Open(nil, n, ct, nil)

	return opened
}
