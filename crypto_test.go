package zanauth

import (
	"crypto/elliptic"
	"encoding/base64"
	"math/big"
	"testing"
)

// RFC 7636 Appendix B test vector for PKCE S256.
func TestPKCES256RFC7636Vector(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	want := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	got := pkceS256Challenge(verifier)
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// RFC 8037 Appendix A.4 Ed25519 JWS test vector.
func TestVerifyEdDSARFC8037Vector(t *testing.T) {
	jwk := &jsonWebKey{
		Kid: "rfc8037-key",
		Kty: "OKP",
		Alg: "EdDSA",
		Crv: "Ed25519",
		X:   "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
	}
	jws := "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"

	parsed, err := parseCompactJWT(jws)
	if err != nil {
		// Payload in RFC 8037 is plain text, not JSON, so split manually.
		parsed = nil
	}
	_ = parsed

	signingInput := []byte("eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc")
	sig, err := decodeBase64URLStrict("hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg")
	if err != nil {
		t.Fatal(err)
	}

	ok, err := verifySignature("EdDSA", jwk, signingInput, sig)
	if err != nil || !ok {
		t.Fatalf("expected RFC 8037 EdDSA vector to verify, got ok=%v err=%v", ok, err)
	}

	// Flip one bit in signature -> must reject.
	sig[0] ^= 0x01
	ok, err = verifySignature("EdDSA", jwk, signingInput, sig)
	if err != nil || ok {
		t.Fatalf("expected tampered EdDSA signature to fail, got ok=%v err=%v", ok, err)
	}
}

// RFC 7515 Appendix A.3.1 ES256 JWS test vector.
func TestVerifyES256RFC7515Vector(t *testing.T) {
	jwk := &jsonWebKey{
		Kid: "rfc7515-es256",
		Kty: "EC",
		Crv: "P-256",
		X:   "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
		Y:   "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
	}
	signingInput := []byte("eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ")
	sig, err := decodeBase64URLStrict("DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q")
	if err != nil {
		t.Fatal(err)
	}

	ok, err := verifySignature("ES256", jwk, signingInput, sig)
	if err != nil || !ok {
		t.Fatalf("expected RFC 7515 ES256 vector to verify, got ok=%v err=%v", ok, err)
	}
}

// RFC 7515 Appendix A.2.1 RS256 JWS test vector.
func TestVerifyRS256RFC7515Vector(t *testing.T) {
	jwk := &jsonWebKey{
		Kid: "rfc7515-rs256",
		Kty: "RSA",
		N: "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx" +
			"HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs" +
			"D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH" +
			"SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV" +
			"MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8" +
			"NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
		E: "AQAB",
	}
	signingInput := []byte("eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ")
	sig, err := decodeBase64URLStrict("cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw")
	if err != nil {
		t.Fatal(err)
	}

	ok, err := verifySignature("RS256", jwk, signingInput, sig)
	if err != nil || !ok {
		t.Fatalf("expected RFC 7515 RS256 vector to verify, got ok=%v err=%v", ok, err)
	}
}

func TestVerifyAllAlgorithmsAndBadCases(t *testing.T) {
	for _, alg := range testAlgs {
		t.Run(alg, func(t *testing.T) {
			kp := makeTestKeyPair(t, alg, "k-"+alg)
			tok := mintToken(t, kp, "at+jwt", map[string]any{"sub": "u1"})
			parsed, err := parseCompactJWT(tok)
			if err != nil {
				t.Fatal(err)
			}
			ok, err := verifySignature(alg, &kp.jwk, parsed.signingInput, parsed.signature)
			if err != nil || !ok {
				t.Fatalf("expected %s to verify, got ok=%v err=%v", alg, ok, err)
			}
			// Mutate last byte -> must fail.
			badSig := append([]byte(nil), parsed.signature...)
			badSig[len(badSig)-1] ^= 0xFF
			ok, err = verifySignature(alg, &kp.jwk, parsed.signingInput, badSig)
			if err != nil || ok {
				t.Fatalf("expected mutated %s signature to fail, got ok=%v err=%v", alg, ok, err)
			}
		})
	}

	// none algorithm must be rejected.
	if _, err := verifySignature("none", &jsonWebKey{Kid: "k", Kty: "OKP"}, []byte("a.b"), nil); err == nil {
		t.Fatal("expected none to fail")
	} else {
		assertErrorCode(t, err, ErrAlgorithmNotAllowed)
	}

	// ECDSA point not on curve.
	badEC := &jsonWebKey{
		Kid: "bad-ec",
		Kty: "EC",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		Y:   base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
	}
	if _, err := verifySignature("ES256", badEC, []byte("a.b"), make([]byte, 64)); err == nil {
		t.Fatal("expected off-curve EC key to fail")
	} else {
		assertErrorCode(t, err, ErrInvalidSignature)
	}

	// ECDSA out-of-range s >= N.
	kpEC := makeTestKeyPair(t, "ES256", "k-ec")
	sig := make([]byte, 64)
	big.NewInt(1).FillBytes(sig[:32])
	elliptic.P256().Params().N.FillBytes(sig[32:])
	ok, err := verifySignature("ES256", &kpEC.jwk, []byte("a.b"), sig)
	if err != nil || ok {
		t.Fatalf("expected s==N to be rejected, got ok=%v err=%v", ok, err)
	}
}
