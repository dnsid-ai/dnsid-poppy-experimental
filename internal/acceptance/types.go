package acceptance

import (
	"crypto/sha256"
	"crypto/ecdsa"
	"crypto/rsa"
)

type ecdsaPriv = ecdsa.PrivateKey
type rsaPriv = rsa.PrivateKey

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }
