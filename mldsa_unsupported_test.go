//go:build !go1.27

package zanauth

import "testing"

// testAlgs lists every algorithm this Go build can sign and verify; Go before 1.27 lacks ML-DSA.
var testAlgs = []string{"EdDSA", "ES256", "ES384", "RS256"}

func makeMLDSAKeyPair(t *testing.T, alg, kid string) testKeyPair {
	t.Helper()
	t.Fatalf("%s cannot be made before Go 1.27", alg)
	return testKeyPair{}
}

func TestMLDSAAnswersUnsupportedAlgorithm(t *testing.T) {
	jwk := jsonWebKey{Kid: "k-ml", Kty: "AKP", Alg: "ML-DSA-65", Use: "sig", Pub: "AAAA"}
	for _, alg := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		jwk.Alg = alg
		_, err := verifySignature(alg, &jwk, []byte("a.b"), []byte{1})
		if err == nil {
			t.Fatalf("expected %s to fail on this Go", alg)
		}
		assertErrorCode(t, err, ErrUnsupportedAlg)
	}
	if _, err := signJWT("ML-DSA-65", "k", nil, nil, map[string]any{"sub": "x"}); err == nil {
		t.Fatal("expected signing with ML-DSA to fail on this Go")
	} else {
		assertErrorCode(t, err, ErrUnsupportedAlg)
	}
}
