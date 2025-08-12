package signature_bench

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
)

var (
	hmacSecretKey   []byte
	rsaPrivateKey   *rsa.PrivateKey
	ecdsaPrivateKey *ecdsa.PrivateKey
	baseClaims      jwt.MapClaims
	headerNoneJSON  []byte
	payloadJSON     []byte
	b64NoPad        = base64.RawURLEncoding // URL-safe base64 without padding
)

// sinkString prevents the compiler from optimizing away work in benchmarks.
var sinkString string

// sinkBool prevents DCE for boolean results.
var sinkBool bool

// Pre-signed tokens and pre-parsed components for verify-only benchmarks
var (
	hs256TokenString string
	rs256TokenString string
	es256TokenString string

	hs256SigningString string
	rs256SigningString string
	es256SigningString string

	hs256SignatureBytes []byte
	rs256SignatureBytes []byte
	es256SignatureBytes []byte
)

func init() {
	// Set up shared test data once for all benchmarks
	hmacSecretKey = []byte("supersecretkeythatissufficientlylongforhs256benchmarks")

	var err error
	rsaPrivateKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	ecdsaPrivateKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}

	now := time.Now().UTC()
	baseClaims = jwt.MapClaims{
		"iss":      "signature-bench",
		"sub":      "user-123",
		"aud":      "benchmark-suite",
		"iat":      jwt.NewNumericDate(now),
		"nbf":      jwt.NewNumericDate(now),
		"exp":      jwt.NewNumericDate(now.Add(30 * time.Minute)),
		"name":     "Jane Doe",
		"roles":    []string{"user", "beta"},
		"features": map[string]any{"pro": true, "limits": map[string]any{"qps": 120}},
	}

	// Pre-serialize the header for an unsigned token and the claims payload as JSON.
	// We opt to marshal `jwt.MapClaims` directly; jwt will handle dates when signing, but for the manual path
	// we rely on the JSON-encoded form of jwt.NewNumericDate(...).
	headerNone := map[string]any{"alg": "none", "typ": "JWT"}
	headerNoneJSON, err = json.Marshal(headerNone)
	if err != nil {
		panic(err)
	}

	payloadJSON, err = json.Marshal(baseClaims)
	if err != nil {
		panic(err)
	}

	// Pre-generate signed tokens once, for verification benchmarks
	hsTok := jwt.NewWithClaims(jwt.SigningMethodHS256, baseClaims)
	hs256TokenString, err = hsTok.SignedString(hmacSecretKey)
	if err != nil {
		panic(err)
	}

	rsTok := jwt.NewWithClaims(jwt.SigningMethodRS256, baseClaims)
	rs256TokenString, err = rsTok.SignedString(rsaPrivateKey)
	if err != nil {
		panic(err)
	}

	esTok := jwt.NewWithClaims(jwt.SigningMethodES256, baseClaims)
	es256TokenString, err = esTok.SignedString(ecdsaPrivateKey)
	if err != nil {
		panic(err)
	}

	// Pre-parse signing inputs and signatures to isolate crypto verify cost
	hs256SigningString, hs256SignatureBytes = mustSplitToken(hs256TokenString)
	rs256SigningString, rs256SignatureBytes = mustSplitToken(rs256TokenString)
	es256SigningString, es256SignatureBytes = mustSplitToken(es256TokenString)
}

// buildUnsignedManually builds an unsigned JWT string: base64url(header).base64url(payload)
//
//go:noinline
func buildUnsignedManually() string {
	header := b64NoPad.EncodeToString(headerNoneJSON)
	payload := b64NoPad.EncodeToString(payloadJSON)
	// No signature part
	return header + "." + payload
}

func BenchmarkJWTConstructionAndSigning(b *testing.B) {
	b.ReportAllocs()

	b.Run("Unsigned_ManualHeaderPayload", func(b *testing.B) {
		// Ensure setup doesn't count
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			sinkString = buildUnsignedManually()
		}
	})

	b.Run("HS256_NewTokenEachTime", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			token := jwt.NewWithClaims(jwt.SigningMethodHS256, baseClaims)
			s, err := token.SignedString(hmacSecretKey)
			if err != nil {
				b.Fatalf("HS256 signing failed: %v", err)
			}
			sinkString = s
		}
	})

	b.Run("HS256_ReusedToken", func(b *testing.B) {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, baseClaims)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			s, err := token.SignedString(hmacSecretKey)
			if err != nil {
				b.Fatalf("HS256 signing failed: %v", err)
			}
			sinkString = s
		}
	})

	b.Run("RS256_NewTokenEachTime", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, baseClaims)
			s, err := token.SignedString(rsaPrivateKey)
			if err != nil {
				b.Fatalf("RS256 signing failed: %v", err)
			}
			sinkString = s
		}
	})

	b.Run("RS256_ReusedToken", func(b *testing.B) {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, baseClaims)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			s, err := token.SignedString(rsaPrivateKey)
			if err != nil {
				b.Fatalf("RS256 signing failed: %v", err)
			}
			sinkString = s
		}
	})

	b.Run("ES256_NewTokenEachTime", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			token := jwt.NewWithClaims(jwt.SigningMethodES256, baseClaims)
			s, err := token.SignedString(ecdsaPrivateKey)
			if err != nil {
				b.Fatalf("ES256 signing failed: %v", err)
			}
			sinkString = s
		}
	})

	b.Run("ES256_ReusedToken", func(b *testing.B) {
		token := jwt.NewWithClaims(jwt.SigningMethodES256, baseClaims)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			s, err := token.SignedString(ecdsaPrivateKey)
			if err != nil {
				b.Fatalf("ES256 signing failed: %v", err)
			}
			sinkString = s
		}
	})
}

func BenchmarkJWTParseAndVerify(b *testing.B) {
	b.ReportAllocs()

	b.Run("ParseVerify_HS256", func(b *testing.B) {
		parser := jwt.NewParser(jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithoutClaimsValidation())
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			token, err := parser.ParseWithClaims(hs256TokenString, jwt.MapClaims{}, func(t *jwt.Token) (any, error) {
				return hmacSecretKey, nil
			})
			if err != nil {
				b.Fatalf("HS256 parse/verify failed: %v", err)
			}
			sinkBool = token.Valid
		}
	})

	b.Run("ParseVerify_RS256", func(b *testing.B) {
		parser := jwt.NewParser(jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}), jwt.WithoutClaimsValidation())
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			token, err := parser.ParseWithClaims(rs256TokenString, jwt.MapClaims{}, func(t *jwt.Token) (any, error) {
				return &rsaPrivateKey.PublicKey, nil
			})
			if err != nil {
				b.Fatalf("RS256 parse/verify failed: %v", err)
			}
			sinkBool = token.Valid
		}
	})

	b.Run("ParseVerify_ES256", func(b *testing.B) {
		parser := jwt.NewParser(jwt.WithValidMethods([]string{jwt.SigningMethodES256.Alg()}), jwt.WithoutClaimsValidation())
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			token, err := parser.ParseWithClaims(es256TokenString, jwt.MapClaims{}, func(t *jwt.Token) (any, error) {
				return &ecdsaPrivateKey.PublicKey, nil
			})
			if err != nil {
				b.Fatalf("ES256 parse/verify failed: %v", err)
			}
			sinkBool = token.Valid
		}
	})
}

func BenchmarkJWTVerifyOnly(b *testing.B) {
	b.ReportAllocs()

	b.Run("VerifyOnly_HS256", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			err := jwt.SigningMethodHS256.Verify(hs256SigningString, hs256SignatureBytes, hmacSecretKey)
			if err != nil {
				b.Fatalf("HS256 verify failed: %v", err)
			}
			// ensure side-effect
			sinkBool = (err == nil)
		}
	})

	b.Run("VerifyOnly_RS256", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			err := jwt.SigningMethodRS256.Verify(rs256SigningString, rs256SignatureBytes, &rsaPrivateKey.PublicKey)
			if err != nil {
				b.Fatalf("RS256 verify failed: %v", err)
			}
			sinkBool = (err == nil)
		}
	})

	b.Run("VerifyOnly_ES256", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			err := jwt.SigningMethodES256.Verify(es256SigningString, es256SignatureBytes, &ecdsaPrivateKey.PublicKey)
			if err != nil {
				b.Fatalf("ES256 verify failed: %v", err)
			}
			sinkBool = (err == nil)
		}
	})
}

// mustSplitToken splits a compact JWT into signing string and signature bytes
func mustSplitToken(tok string) (string, []byte) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		panic("invalid token format")
	}
	signing := parts[0] + "." + parts[1]
	sig, err := b64NoPad.DecodeString(parts[2])
	if err != nil {
		panic(err)
	}
	return signing, sig
}
