package certificate

import (
	"crypto/sha256"
	"encoding/hex"
)

func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}
