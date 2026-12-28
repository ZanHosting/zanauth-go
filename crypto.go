package zanauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"math/big"
	"strings"
)

// jsonWebKey is a JSON Web Key (RFC 7517 / RFC 9964) used for signature verification.
type jsonWebKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Pub string `json:"pub,omitempty"`
}

// jsonWebKeySet is a JSON Web Key Set (RFC 7517).
type jsonWebKeySet struct {
	Keys []jsonWebKey `json:"keys"`
}

func (k *jsonWebKey) fits(alg string) bool {
	if k == nil || k.Kid == "" || k.Kty == "" {
		return false
	}
	if k.Use != "" && k.Use != "sig" {
		return false
	}
	switch alg {
	case "EdDSA":
		if k.Alg != "" && k.Alg != "EdDSA" {
			return false
		}
		return k.Kty == "OKP" && k.Crv == "Ed25519"
	case "ES256":
		if k.Alg != "" && k.Alg != "ES256" {
			return false
		}
		return k.Kty == "EC" && k.Crv == "P-256"
	case "ES384":
		if k.Alg != "" && k.Alg != "ES384" {
			return false
		}
		return k.Kty == "EC" && k.Crv == "P-384"
	case "RS256":
		if k.Alg != "" && k.Alg != "RS256" {
			return false
		}
		return k.Kty == "RSA"
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		// RFC 9964 §2: AKP keys must explicitly name their algorithm.
		return k.Kty == "AKP" && k.Alg == alg
	default:
		return false
	}
}

func isSupportedAlg(alg string) bool {
	switch alg {
	case "EdDSA", "ES256", "ES384", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return true
	default:
		return false
	}
}

// verifySignature verifies a JWS signature over signingInput with the given algorithm and key.
// It supports EdDSA, ES256, ES384, RS256, ML-DSA-44, ML-DSA-65, and ML-DSA-87.
func verifySignature(alg string, key *jsonWebKey, signingInput, signature []byte) (bool, error) {
	if alg == "" || strings.EqualFold(alg, "none") {
		return false, newError(ErrAlgorithmNotAllowed, "algorithm none is never accepted")
	}
	if !isSupportedAlg(alg) {
		return false, newError(ErrUnsupportedAlg, "unsupported signing algorithm: "+alg)
	}
	if !key.fits(alg) {
		return false, newError(ErrInvalidSignature, "key does not match signing algorithm")
	}

	switch alg {
	case "EdDSA":
		return verifyEdDSA(key, signingInput, signature)
	case "ES256":
		return verifyECDSA(key, elliptic.P256(), sha256.New, 32, signingInput, signature)
	case "ES384":
		return verifyECDSA(key, elliptic.P384(), sha512.New384, 48, signingInput, signature)
	case "RS256":
		return verifyRS256(key, signingInput, signature)
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return verifyMLDSA(alg, key, signingInput, signature)
	default:
		return false, newError(ErrUnsupportedAlg, "unsupported signing algorithm: "+alg)
	}
}

func decodeBase64URLStrict(s string) ([]byte, error) {
	// The decoder passes over line breaks, also in its strict mode, so they are refused here.
	if s == "" || strings.ContainsAny(s, "=\r\n") {
		return nil, newError(ErrInvalidToken, "invalid base64url encoding")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, newError(ErrInvalidToken, "invalid base64url encoding")
	}
	return b, nil
}

func verifyEdDSA(key *jsonWebKey, signingInput, signature []byte) (bool, error) {
	pubBytes, err := decodeBase64URLStrict(key.X)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return false, newError(ErrInvalidSignature, "invalid Ed25519 public key")
	}
	if len(signature) != ed25519.SignatureSize {
		return false, nil
	}
	return ed25519.Verify(ed25519.PublicKey(pubBytes), signingInput, signature), nil
}

func verifyECDSA(key *jsonWebKey, curve elliptic.Curve, hashNew func() hash.Hash, coordLen int, signingInput, signature []byte) (bool, error) {
	xBytes, err := decodeBase64URLStrict(key.X)
	if err != nil || len(xBytes) != coordLen {
		return false, newError(ErrInvalidSignature, "invalid EC public key X coordinate")
	}
	yBytes, err := decodeBase64URLStrict(key.Y)
	if err != nil || len(yBytes) != coordLen {
		return false, newError(ErrInvalidSignature, "invalid EC public key Y coordinate")
	}
	if len(signature) != 2*coordLen {
		return false, nil
	}

	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	if !curve.IsOnCurve(x, y) {
		return false, newError(ErrInvalidSignature, "EC public key point is not on curve")
	}

	r := new(big.Int).SetBytes(signature[:coordLen])
	s := new(big.Int).SetBytes(signature[coordLen:])
	n := curve.Params().N
	if r.Sign() <= 0 || r.Cmp(n) >= 0 || s.Sign() <= 0 || s.Cmp(n) >= 0 {
		return false, nil
	}

	h := hashNew()
	_, _ = h.Write(signingInput)
	digest := h.Sum(nil)

	pub := &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
	return ecdsa.Verify(pub, digest, r, s), nil
}

func verifyRS256(key *jsonWebKey, signingInput, signature []byte) (bool, error) {
	nBytes, err := decodeBase64URLStrict(key.N)
	if err != nil || len(nBytes) == 0 {
		return false, newError(ErrInvalidSignature, "invalid RSA modulus")
	}
	eBytes, err := decodeBase64URLStrict(key.E)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
		return false, newError(ErrInvalidSignature, "invalid RSA exponent")
	}
	n := new(big.Int).SetBytes(nBytes)
	eBig := new(big.Int).SetBytes(eBytes)
	if n.BitLen() < 2048 || eBig.Cmp(big.NewInt(3)) < 0 || !eBig.IsInt64() || eBig.Int64()%2 == 0 {
		return false, newError(ErrInvalidSignature, "invalid RSA public key parameters")
	}
	pub := &rsa.PublicKey{
		N: n,
		E: int(eBig.Int64()),
	}
	if len(signature) != pub.Size() {
		return false, nil
	}
	digest := sha256.Sum256(signingInput)
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], signature); err != nil {
		return false, nil
	}
	return true, nil
}

// signJWT signs a compact JWS using a Go crypto.Signer (or, on Go 1.27 and later, *mldsa.PrivateKey).
// Used for private_key_jwt client assertions (RFC 7523).
func signJWT(alg, kid string, signer any, headerExtra map[string]any, claims map[string]any) (string, error) {
	if alg == "" || strings.EqualFold(alg, "none") {
		return "", newError(ErrAlgorithmNotAllowed, "cannot sign with algorithm none")
	}
	header := map[string]any{
		"alg": alg,
	}
	if kid != "" {
		header["kid"] = kid
	}
	for k, v := range headerExtra {
		header[k] = v
	}

	hb, err := json.Marshal(header)
	if err != nil {
		return "", newError(ErrInvalidToken, "failed to marshal JWT header")
	}
	pb, err := json.Marshal(claims)
	if err != nil {
		return "", newError(ErrInvalidToken, "failed to marshal JWT claims")
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)

	var sig []byte
	switch alg {
	case "EdDSA":
		k, ok := signer.(ed25519.PrivateKey)
		if !ok {
			return "", newError(ErrInvalidKey, "EdDSA requires ed25519.PrivateKey")
		}
		sig = ed25519.Sign(k, []byte(signingInput))
	case "ES256":
		k, ok := signer.(*ecdsa.PrivateKey)
		if !ok || k.Curve != elliptic.P256() {
			return "", newError(ErrInvalidKey, "ES256 requires P-256 *ecdsa.PrivateKey")
		}
		d := sha256.Sum256([]byte(signingInput))
		r, s, err := ecdsa.Sign(rand.Reader, k, d[:])
		if err != nil {
			return "", newError(ErrInvalidKey, "ES256 signing failed")
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case "ES384":
		k, ok := signer.(*ecdsa.PrivateKey)
		if !ok || k.Curve != elliptic.P384() {
			return "", newError(ErrInvalidKey, "ES384 requires P-384 *ecdsa.PrivateKey")
		}
		d := sha512.Sum384([]byte(signingInput))
		r, s, err := ecdsa.Sign(rand.Reader, k, d[:])
		if err != nil {
			return "", newError(ErrInvalidKey, "ES384 signing failed")
		}
		sig = make([]byte, 96)
		r.FillBytes(sig[:48])
		s.FillBytes(sig[48:])
	case "RS256":
		k, ok := signer.(*rsa.PrivateKey)
		if !ok {
			return "", newError(ErrInvalidKey, "RS256 requires *rsa.PrivateKey")
		}
		d := sha256.Sum256([]byte(signingInput))
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
		if err != nil {
			return "", newError(ErrInvalidKey, "RS256 signing failed")
		}
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		sig, err = signMLDSA(alg, signer, []byte(signingInput))
		if err != nil {
			return "", err
		}
	default:
		return "", newError(ErrUnsupportedAlg, "unsupported signing algorithm: "+alg)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// inferAlg returns the JOSE algorithm name for a supported private key.
func inferAlg(key any) (string, error) {
	switch k := key.(type) {
	case ed25519.PrivateKey:
		return "EdDSA", nil
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			return "ES256", nil
		case elliptic.P384():
			return "ES384", nil
		default:
			return "", newError(ErrUnsupportedAlg, "unsupported ECDSA curve")
		}
	case *rsa.PrivateKey:
		return "RS256", nil
	default:
		if alg, ok, err := inferMLDSAAlg(key); ok || err != nil {
			return alg, err
		}
		return "", newError(ErrInvalidKey, "unsupported private key type")
	}
}
