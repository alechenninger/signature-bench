package signature_bench

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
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
