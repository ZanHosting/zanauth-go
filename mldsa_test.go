//go:build go1.27

package zanauth

import (
	"crypto/mldsa"
	"encoding/base64"
	"testing"
)

// testAlgs lists every algorithm this Go build can sign and verify.
var testAlgs = []string{"EdDSA", "ES256", "ES384", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}

func makeMLDSAKeyPair(t *testing.T, alg, kid string) testKeyPair {
	t.Helper()
	var params mldsa.Parameters
	switch alg {
	case "ML-DSA-44":
		params = mldsa.MLDSA44()
	case "ML-DSA-65":
		params = mldsa.MLDSA65()
	case "ML-DSA-87":
		params = mldsa.MLDSA87()
	}
	priv, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	return testKeyPair{
		alg:    alg,
		kid:    kid,
		signer: priv,
		jwk: jsonWebKey{
			Kid: kid,
			Kty: "AKP",
			Alg: alg,
			Use: "sig",
			Pub: base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		},
	}
}

func TestMLDSAKeyWithoutAlgIsRejected(t *testing.T) {
	// AKP key without alg must be rejected (RFC 9964 §2).
	kpML := makeTestKeyPair(t, "ML-DSA-44", "k-ml")
	kpML.jwk.Alg = ""
	if _, err := verifySignature("ML-DSA-44", &kpML.jwk, []byte("a.b"), make([]byte, 2420)); err == nil {
		t.Fatal("expected AKP without alg to fail")
	} else {
		assertErrorCode(t, err, ErrInvalidSignature)
	}
}
