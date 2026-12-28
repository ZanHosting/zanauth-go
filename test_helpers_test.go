package zanauth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testKeyPair struct {
	alg    string
	kid    string
	signer any
	jwk    jsonWebKey
}

func makeTestKeyPair(t *testing.T, alg, kid string) testKeyPair {
	t.Helper()
	switch alg {
	case "EdDSA":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return testKeyPair{
			alg:    alg,
			kid:    kid,
			signer: priv,
			jwk: jsonWebKey{
				Kid: kid,
				Kty: "OKP",
				Alg: "EdDSA",
				Use: "sig",
				Crv: "Ed25519",
				X:   base64.RawURLEncoding.EncodeToString(pub),
			},
		}
	case "ES256":
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		x := make([]byte, 32)
		y := make([]byte, 32)
		priv.PublicKey.X.FillBytes(x)
		priv.PublicKey.Y.FillBytes(y)
		return testKeyPair{
			alg:    alg,
			kid:    kid,
			signer: priv,
			jwk: jsonWebKey{
				Kid: kid,
				Kty: "EC",
				Alg: "ES256",
				Use: "sig",
				Crv: "P-256",
				X:   base64.RawURLEncoding.EncodeToString(x),
				Y:   base64.RawURLEncoding.EncodeToString(y),
			},
		}
	case "ES384":
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		x := make([]byte, 48)
		y := make([]byte, 48)
		priv.PublicKey.X.FillBytes(x)
		priv.PublicKey.Y.FillBytes(y)
		return testKeyPair{
			alg:    alg,
			kid:    kid,
			signer: priv,
			jwk: jsonWebKey{
				Kid: kid,
				Kty: "EC",
				Alg: "ES384",
				Use: "sig",
				Crv: "P-384",
				X:   base64.RawURLEncoding.EncodeToString(x),
				Y:   base64.RawURLEncoding.EncodeToString(y),
			},
		}
	case "RS256":
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		eBytes := big.NewInt(int64(priv.PublicKey.E)).Bytes()
		return testKeyPair{
			alg:    alg,
			kid:    kid,
			signer: priv,
			jwk: jsonWebKey{
				Kid: kid,
				Kty: "RSA",
				Alg: "RS256",
				Use: "sig",
				N:   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(eBytes),
			},
		}
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return makeMLDSAKeyPair(t, alg, kid)
	default:
		t.Fatalf("unknown alg %s", alg)
		return testKeyPair{}
	}
}

func mintToken(t *testing.T, kp testKeyPair, typ string, claims map[string]any) string {
	t.Helper()
	var hdrExtra map[string]any
	if typ != "" {
		hdrExtra = map[string]any{"typ": typ}
	}
	tok, err := signJWT(kp.alg, kp.kid, kp.signer, hdrExtra, claims)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

type fakeIssuer struct {
	server *httptest.Server

	mu         sync.Mutex
	keys       []jsonWebKey
	algs       []string
	authAlgs   []string
	authMethod []string
	tokenFn    http.HandlerFunc
	introFn    http.HandlerFunc

	discoveryCalls atomic.Int32
	jwksCalls      atomic.Int32
}

func newFakeIssuer(t *testing.T, initialKeys ...jsonWebKey) *fakeIssuer {
	t.Helper()
	fi := &fakeIssuer{
		keys:       append([]jsonWebKey(nil), initialKeys...),
		algs:       testAlgs,
		authAlgs:   testAlgs,
		authMethod: []string{"client_secret_basic", "client_secret_post", "private_key_jwt"},
	}

	mux := http.NewServeMux()
	mux.HandleFunc(discoveryPath, func(w http.ResponseWriter, r *http.Request) {
		fi.discoveryCalls.Add(1)
		fi.mu.Lock()
		algs := append([]string(nil), fi.algs...)
		authAlgs := append([]string(nil), fi.authAlgs...)
		authMethods := append([]string(nil), fi.authMethod...)
		fi.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(discoveryDocument{
			Issuer:                                 fi.server.URL,
			AuthorizationEndpoint:                  fi.server.URL + "/oauth/authorize",
			TokenEndpoint:                          fi.server.URL + "/oauth/token",
			IntrospectionEndpoint:                  fi.server.URL + "/oauth/introspect",
			EndSessionEndpoint:                     fi.server.URL + "/oauth/logout",
			UserinfoEndpoint:                       fi.server.URL + "/oauth/userinfo",
			ZAAccountEndpoint:                      fi.server.URL + "/account",
			JWKSURI:                                fi.server.URL + "/.well-known/jwks.json",
			IDTokenSigningAlgValuesSupported:       algs,
			CodeChallengeMethodsSupported:          []string{"S256"},
			TokenEndpointAuthMethodsSupported:      authMethods,
			TokenEndpointAuthSigningAlgValues:      authAlgs,
			AuthorizationResponseIssParamSupported: true,
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		fi.jwksCalls.Add(1)
		fi.mu.Lock()
		keys := append([]jsonWebKey(nil), fi.keys...)
		fi.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jsonWebKeySet{Keys: keys})
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		fi.mu.Lock()
		fn := fi.tokenFn
		fi.mu.Unlock()
		if fn == nil {
			http.Error(w, "no token handler", http.StatusInternalServerError)
			return
		}
		fn(w, r)
	})
	mux.HandleFunc("/oauth/introspect", func(w http.ResponseWriter, r *http.Request) {
		fi.mu.Lock()
		fn := fi.introFn
		fi.mu.Unlock()
		if fn == nil {
			http.Error(w, "no introspect handler", http.StatusInternalServerError)
			return
		}
		fn(w, r)
	})

	fi.server = httptest.NewTLSServer(mux)
	t.Cleanup(fi.server.Close)
	return fi
}

func assertErrorCode(t *testing.T, err error, want ErrorCode) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %q, got nil", want)
	}
	ze, ok := err.(*Error)
	if !ok {
		t.Fatalf("expected *Error, got %T: %v", err, err)
	}
	if ze.Code != want {
		t.Fatalf("expected error code %q, got %q (%s)", want, ze.Code, ze.Message)
	}
	return ze
}

func fixedClock(t time.Time) func() time.Time {
	return func() time.Time { return t }
}

func newTestClient(t *testing.T, fi *fakeIssuer, clientID string, cred Credential, opts ...Option) *Client {
	t.Helper()
	opts = append([]Option{WithHTTPClient(fi.server.Client())}, opts...)
	c, err := NewClient(fi.server.URL, clientID, cred, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
