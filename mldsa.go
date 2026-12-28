//go:build go1.27

package zanauth

import (
	"crypto/mldsa"
	"crypto/rand"
)

// ML-DSA requires crypto/mldsa, added to the standard library in Go 1.27. Older Go versions
// compile mldsa_unsupported.go instead and return unsupported_algorithm for ML-DSA tokens and keys.

func mldsaParameters(alg string) mldsa.Parameters {
	switch alg {
	case "ML-DSA-44":
		return mldsa.MLDSA44()
	case "ML-DSA-65":
		return mldsa.MLDSA65()
	default:
		return mldsa.MLDSA87()
	}
}

func verifyMLDSA(alg string, key *jsonWebKey, signingInput, signature []byte) (bool, error) {
	pubBytes, err := decodeBase64URLStrict(key.Pub)
	if err != nil {
		return false, newError(ErrInvalidSignature, "invalid ML-DSA public key")
	}
	pub, err := mldsa.NewPublicKey(mldsaParameters(alg), pubBytes)
	if err != nil {
		return false, newError(ErrInvalidSignature, "invalid ML-DSA public key")
	}
	if err := mldsa.Verify(pub, signingInput, signature, nil); err != nil {
		return false, nil
	}
	return true, nil
}

func signMLDSA(alg string, signer any, signingInput []byte) ([]byte, error) {
	k, ok := signer.(*mldsa.PrivateKey)
	if !ok {
		return nil, newError(ErrInvalidKey, alg+" requires *mldsa.PrivateKey")
	}
	sig, err := k.Sign(rand.Reader, signingInput, nil)
	if err != nil {
		return nil, newError(ErrInvalidKey, alg+" signing failed")
	}
	return sig, nil
}

// inferMLDSAAlg returns the JOSE algorithm name for an ML-DSA private key, or ok=false if key is another type.
func inferMLDSAAlg(key any) (alg string, ok bool, err error) {
	k, isKey := key.(*mldsa.PrivateKey)
	if !isKey {
		return "", false, nil
	}
	switch k.PublicKey().Parameters() {
	case mldsa.MLDSA44():
		return "ML-DSA-44", true, nil
	case mldsa.MLDSA65():
		return "ML-DSA-65", true, nil
	case mldsa.MLDSA87():
		return "ML-DSA-87", true, nil
	default:
		return "", true, newError(ErrUnsupportedAlg, "unsupported ML-DSA parameters")
	}
}
