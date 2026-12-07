package oidc

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const mldsaTestClientID = "mldsa-client"

// mldsaTestIssuer is a minimal OIDC issuer that advertises a single ML-DSA
// signing algorithm and publishes one AKP (RFC 9964) key in its JWKS.
type mldsaTestIssuer struct {
	server *httptest.Server
	alg    jose.SignatureAlgorithm
	key    *mldsa.PrivateKey
}

func newMLDSATestIssuer(params mldsa.Parameters, alg jose.SignatureAlgorithm) *mldsaTestIssuer {
	key, err := mldsa.GenerateKey(params)
	Expect(err).ToNot(HaveOccurred())

	i := &mldsaTestIssuer{alg: alg, key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(rw http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(rw).Encode(providerJSON{
			Issuer:               i.server.URL,
			AuthURL:              i.server.URL + "/authorize",
			TokenURL:             i.server.URL + "/token",
			JWKsURL:              i.server.URL + "/jwks",
			UserInfoURL:          i.server.URL + "/userinfo",
			SupportedSigningAlgs: []string{string(alg)},
		})
	})
	mux.HandleFunc("/jwks", func(rw http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(rw).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key:       key.PublicKey(),
			KeyID:     "mldsa-key",
			Algorithm: string(alg),
			Use:       "sig",
		}}})
	})
	i.server = httptest.NewServer(mux)
	return i
}

// signIDToken signs a valid ID token for this issuer with the given key.
func (i *mldsaTestIssuer) signIDToken(key *mldsa.PrivateKey) string {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: i.alg, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "mldsa-key"),
	)
	Expect(err).ToNot(HaveOccurred())

	now := time.Now()
	raw, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer:   i.server.URL,
		Subject:  "user",
		Audience: jwt.Audience{mldsaTestClientID},
		IssuedAt: jwt.NewNumericDate(now),
		Expiry:   jwt.NewNumericDate(now.Add(time.Hour)),
	}).Serialize()
	Expect(err).ToNot(HaveOccurred())
	return raw
}

func (i *mldsaTestIssuer) options() ProviderVerifierOptions {
	return ProviderVerifierOptions{
		AudienceClaims: []string{"aud"},
		ClientID:       mldsaTestClientID,
		IssuerURL:      i.server.URL,
	}
}

var _ = Describe("ProviderVerifier with ML-DSA signed ID tokens", func() {
	DescribeTable("a provider that advertises only one ML-DSA algorithm",
		func(params func() mldsa.Parameters, alg jose.SignatureAlgorithm) {
			issuer := newMLDSATestIssuer(params(), alg)
			defer issuer.server.Close()

			pv, err := NewProviderVerifier(context.Background(), issuer.options())
			Expect(err).ToNot(HaveOccurred())
			Expect(pv.Provider().SupportedSigningAlgs()).To(Equal([]string{string(alg)}))

			idToken, err := pv.Verifier().Verify(context.Background(), issuer.signIDToken(issuer.key))
			Expect(err).ToNot(HaveOccurred())
			Expect(idToken.Subject).To(Equal("user"))
			Expect(idToken.Issuer).To(Equal(issuer.server.URL))
		},
		Entry("verifies an ML-DSA-44 token", mldsa.MLDSA44, jose.MLDSA44),
		Entry("verifies an ML-DSA-65 token", mldsa.MLDSA65, jose.MLDSA65),
		Entry("verifies an ML-DSA-87 token", mldsa.MLDSA87, jose.MLDSA87),
	)

	It("accepts ML-DSA-87 when it is the configured algorithm", func() {
		issuer := newMLDSATestIssuer(mldsa.MLDSA87(), jose.MLDSA87)
		defer issuer.server.Close()

		opts := issuer.options()
		opts.SupportedSigningAlgs = []string{"ML-DSA-87"}
		pv, err := NewProviderVerifier(context.Background(), opts)
		Expect(err).ToNot(HaveOccurred())

		_, err = pv.Verifier().Verify(context.Background(), issuer.signIDToken(issuer.key))
		Expect(err).ToNot(HaveOccurred())
	})

	It("rejects an ML-DSA-87 token signed with a key the issuer did not publish", func() {
		issuer := newMLDSATestIssuer(mldsa.MLDSA87(), jose.MLDSA87)
		defer issuer.server.Close()

		pv, err := NewProviderVerifier(context.Background(), issuer.options())
		Expect(err).ToNot(HaveOccurred())

		// The issuer's own key verifies, so the rejection below is about the key.
		_, err = pv.Verifier().Verify(context.Background(), issuer.signIDToken(issuer.key))
		Expect(err).ToNot(HaveOccurred())

		otherKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
		Expect(err).ToNot(HaveOccurred())

		_, err = pv.Verifier().Verify(context.Background(), issuer.signIDToken(otherKey))
		Expect(err).To(MatchError(ContainSubstring("failed to verify signature")))
	})

	It("refuses an ML-DSA-87 token when the configured algorithms exclude it", func() {
		issuer := newMLDSATestIssuer(mldsa.MLDSA87(), jose.MLDSA87)
		defer issuer.server.Close()

		// With skip discovery there is no intersection step, so the configured
		// list alone decides which algorithms the verifier accepts.
		opts := issuer.options()
		opts.SkipDiscovery = true
		opts.JWKsURL = issuer.server.URL + "/jwks"
		opts.SupportedSigningAlgs = []string{"RS256", "ES256"}
		pv, err := NewProviderVerifier(context.Background(), opts)
		Expect(err).ToNot(HaveOccurred())

		// The same token verifies once ML-DSA-87 is allowed, so the refusal
		// below is caused by the algorithm list alone.
		opts.SupportedSigningAlgs = []string{"ML-DSA-87"}
		allowed, err := NewProviderVerifier(context.Background(), opts)
		Expect(err).ToNot(HaveOccurred())
		_, err = allowed.Verifier().Verify(context.Background(), issuer.signIDToken(issuer.key))
		Expect(err).ToNot(HaveOccurred())

		_, err = pv.Verifier().Verify(context.Background(), issuer.signIDToken(issuer.key))
		Expect(err).To(MatchError(ContainSubstring(`unexpected signature algorithm "ML-DSA-87"`)))
	})

	It("refuses to build a verifier when discovery advertises only ML-DSA-87 and the configuration excludes it", func() {
		issuer := newMLDSATestIssuer(mldsa.MLDSA87(), jose.MLDSA87)
		defer issuer.server.Close()

		opts := issuer.options()
		opts.SupportedSigningAlgs = []string{"RS256"}
		_, err := NewProviderVerifier(context.Background(), opts)
		Expect(err).To(MatchError(ContainSubstring("no supported signing algorithms in common")))
	})

	It("verifies an ML-DSA-87 token against a static PEM public key file", func() {
		issuer := newMLDSATestIssuer(mldsa.MLDSA87(), jose.MLDSA87)
		defer issuer.server.Close()

		der, err := x509.MarshalPKIXPublicKey(issuer.key.PublicKey())
		Expect(err).ToNot(HaveOccurred())
		keyFile := filepath.Join(GinkgoT().TempDir(), "mldsa87.pem")
		Expect(os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600)).To(Succeed())

		opts := issuer.options()
		opts.SkipDiscovery = true
		opts.PublicKeyFiles = []string{keyFile}
		opts.SupportedSigningAlgs = []string{"ML-DSA-87"}
		pv, err := NewProviderVerifier(context.Background(), opts)
		Expect(err).ToNot(HaveOccurred())

		_, err = pv.Verifier().Verify(context.Background(), issuer.signIDToken(issuer.key))
		Expect(err).ToNot(HaveOccurred())
	})
})
