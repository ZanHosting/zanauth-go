//go:build !go1.27

package zanauth

// Go versions before 1.27 do not include crypto/mldsa. All other algorithms work normally;
// ML-DSA tokens and keys return unsupported_algorithm. See mldsa.go for Go 1.27 and later.

const mldsaNeedsNewerGo = "ML-DSA needs Go 1.27 or later to be built with"

func verifyMLDSA(alg string, key *jsonWebKey, signingInput, signature []byte) (bool, error) {
	return false, newError(ErrUnsupportedAlg, alg+": "+mldsaNeedsNewerGo)
}

func signMLDSA(alg string, signer any, signingInput []byte) ([]byte, error) {
	return nil, newError(ErrUnsupportedAlg, alg+": "+mldsaNeedsNewerGo)
}

func inferMLDSAAlg(key any) (alg string, ok bool, err error) {
	return "", false, nil
}
