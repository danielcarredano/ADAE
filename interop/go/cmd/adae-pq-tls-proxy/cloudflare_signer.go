package main

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"filippo.io/mldsa"
)

const (
	fileSeedObserverSignerType          = "file_seed"
	cloudflareWorkerObserverSignerType  = "cloudflare_worker"
	cloudflareObserverSignTimeout       = 5 * time.Second
	cloudflareObserverStartupTimeout    = 10 * time.Second
	cloudflareObserverMaxRawMessageSize = 4096
	cloudflareObserverMaxResponseSize   = 8192
)

type cloudflarePublicKeyResponse struct {
	KeyID     string `json:"kid"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
}

type cloudflareSignatureResponse struct {
	KeyID     string `json:"kid"`
	Algorithm string `json:"algorithm"`
	Signature string `json:"signature"`
}

type cloudflareWorkerObserverSigner struct {
	ctx                context.Context
	client             *http.Client
	baseURL            *url.URL
	token              string
	accessClientID     string
	accessClientSecret string
	keyID              string
	algorithm          string
	publicKey          *mldsa.PublicKey
}

func validateCloudflareWorkerURL(value string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return errors.New("observer_cloudflare_worker_url must be an HTTPS Worker origin without credentials, path, query or fragment")
	}
	if strings.TrimSpace(parsed.Hostname()) == "" {
		return errors.New("observer_cloudflare_worker_url must contain a valid host")
	}
	return nil
}

func newDefaultCloudflareWorkerObserverSigner(ctx context.Context, config proxyConfig) (*cloudflareWorkerObserverSigner, error) {
	if ctx == nil {
		return nil, errors.New("Cloudflare Worker observer signer requires a startup context")
	}
	startupCtx, cancel := context.WithTimeout(ctx, cloudflareObserverStartupTimeout)
	defer cancel()

	tokenBytes, err := readConfiguredInput(config.ObserverCloudflareTokenFile, config.ObserverCloudflareTokenFD, 4096, true)
	if err != nil {
		return nil, fmt.Errorf("read protected Cloudflare observer proxy token: %w", err)
	}
	if len(tokenBytes) < 32 || !isASCII(tokenBytes) || strings.ContainsAny(string(tokenBytes), " \r\n\t") {
		zeroBytes(tokenBytes)
		return nil, errors.New("Cloudflare observer proxy token must be at least 32 printable ASCII bytes without whitespace")
	}
	token := string(tokenBytes)
	zeroBytes(tokenBytes)

	accessClientIDBytes, err := readConfiguredInput(config.ObserverCloudflareAccessClientIDFile, config.ObserverCloudflareAccessClientIDFD, 4096, true)
	if err != nil {
		return nil, fmt.Errorf("read protected Cloudflare Access client ID: %w", err)
	}
	if !validCloudflareAccessHeaderValue(string(accessClientIDBytes), 1) {
		zeroBytes(accessClientIDBytes)
		return nil, errors.New("Cloudflare Access client ID must be non-empty printable ASCII without whitespace")
	}
	accessClientID := string(accessClientIDBytes)
	zeroBytes(accessClientIDBytes)

	accessClientSecretBytes, err := readConfiguredInput(config.ObserverCloudflareAccessClientSecretFile, config.ObserverCloudflareAccessClientSecretFD, 4096, true)
	if err != nil {
		return nil, fmt.Errorf("read protected Cloudflare Access client secret: %w", err)
	}
	if !validCloudflareAccessHeaderValue(string(accessClientSecretBytes), 32) {
		zeroBytes(accessClientSecretBytes)
		return nil, errors.New("Cloudflare Access client secret must be at least 32 printable ASCII bytes without whitespace")
	}
	accessClientSecret := string(accessClientSecretBytes)
	zeroBytes(accessClientSecretBytes)

	publicKeyText, err := readConfiguredInput(config.ObserverPublicKeyFile, config.ObserverPublicKeyFD, 16*1024, false)
	if err != nil {
		return nil, fmt.Errorf("read pinned Cloudflare observer public key: %w", err)
	}
	encodedPublicKey := strings.TrimSpace(string(publicKeyText))
	zeroBytes(publicKeyText)
	publicKeyBytes, err := base64.RawURLEncoding.DecodeString(encodedPublicKey)
	if err != nil {
		return nil, errors.New("pinned observer public key must be unpadded base64url-encoded raw ML-DSA public-key bytes")
	}
	parameters, ok := observerMLDSAParameters(config.ObserverKeyAlgorithm)
	if !ok {
		zeroBytes(publicKeyBytes)
		return nil, errors.New("Cloudflare observer signer requires ML-DSA-44, ML-DSA-65 or ML-DSA-87")
	}
	publicKey, err := mldsa.NewPublicKey(parameters, publicKeyBytes)
	zeroBytes(publicKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("parse pinned ML-DSA observer public key: %w", err)
	}

	client := &http.Client{
		Timeout: cloudflareObserverStartupTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	signer, err := newCloudflareWorkerObserverSigner(
		startupCtx, client, config.ObserverCloudflareWorkerURL, token,
		accessClientID, accessClientSecret,
		config.ObserverKeyID, config.ObserverKeyAlgorithm, publicKey,
	)
	if err != nil {
		return nil, err
	}
	// The proxy lifetime context, not the bounded startup context, owns later signs.
	signer.ctx = ctx
	return signer, nil
}

func validCloudflareAccessHeaderValue(value string, minimumLength int) bool {
	if len(value) < minimumLength || !isASCII([]byte(value)) {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}

func observerMLDSAParameters(algorithm string) (mldsa.Parameters, bool) {
	switch algorithm {
	case "ML-DSA-44":
		return mldsa.MLDSA44(), true
	case "ML-DSA-65":
		return mldsa.MLDSA65(), true
	case "ML-DSA-87":
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}

func newCloudflareWorkerObserverSigner(
	ctx context.Context,
	client *http.Client,
	endpoint, token, accessClientID, accessClientSecret, keyID, algorithm string,
	publicKey *mldsa.PublicKey,
) (*cloudflareWorkerObserverSigner, error) {
	if ctx == nil || client == nil || publicKey == nil {
		return nil, errors.New("Cloudflare Worker observer signer requires context, HTTP client and pinned public key")
	}
	if len(token) < 32 || strings.ContainsAny(token, " \r\n\t") || !validObserverKID(keyID) {
		return nil, errors.New("Cloudflare Worker observer signer requires a high-entropy token and valid observer key ID")
	}
	if !validCloudflareAccessHeaderValue(accessClientID, 1) ||
		!validCloudflareAccessHeaderValue(accessClientSecret, 32) {
		return nil, errors.New("Cloudflare Worker observer signer requires a valid Access service-token client ID and high-entropy client secret")
	}
	parameters, ok := observerMLDSAParameters(algorithm)
	if !ok || publicKey.Parameters() != parameters {
		return nil, errors.New("pinned observer public key does not match the configured ML-DSA algorithm")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") {
		return nil, errors.New("Cloudflare Worker endpoint must be an origin URL")
	}
	// Plain HTTP is allowed only for loopback httptest servers.
	if parsed.Scheme != "https" {
		host := parsed.Hostname()
		ip := net.ParseIP(host)
		if parsed.Scheme != "http" || (host != "localhost" && (ip == nil || !ip.IsLoopback())) {
			return nil, errors.New("Cloudflare Worker endpoint must use HTTPS")
		}
	}
	signer := &cloudflareWorkerObserverSigner{
		ctx: ctx, client: client, baseURL: parsed, token: token,
		accessClientID: accessClientID, accessClientSecret: accessClientSecret,
		keyID: keyID, algorithm: algorithm, publicKey: publicKey,
	}
	if err := signer.verifyPinnedPublicKey(ctx); err != nil {
		return nil, fmt.Errorf("verify Cloudflare Worker observer public key: %w", err)
	}
	return signer, nil
}

func (signer *cloudflareWorkerObserverSigner) endpoint(path string) string {
	copyURL := *signer.baseURL
	copyURL.Path = "/" + strings.TrimLeft(path, "/")
	return copyURL.String()
}

func (signer *cloudflareWorkerObserverSigner) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, method, signer.endpoint(path), body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+signer.token)
	request.Header.Set("CF-Access-Client-Id", signer.accessClientID)
	request.Header.Set("CF-Access-Client-Secret", signer.accessClientSecret)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	request.Header.Set("X-ADAE-Observer-KID", signer.keyID)
	request.Header.Set("X-ADAE-Algorithm", signer.algorithm)
	return request, nil
}

func (signer *cloudflareWorkerObserverSigner) verifyPinnedPublicKey(ctx context.Context) error {
	request, err := signer.newRequest(ctx, http.MethodGet, "/v1/public-key", nil)
	if err != nil {
		return fmt.Errorf("create public-key request: %w", err)
	}
	response, err := signer.client.Do(request)
	if err != nil {
		return fmt.Errorf("request public key: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("public-key endpoint returned HTTP %d", response.StatusCode)
	}
	var result cloudflarePublicKeyResponse
	if err := decodeBoundedJSON(response.Body, &result); err != nil {
		return fmt.Errorf("decode public-key response: %w", err)
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(result.PublicKey)
	if err != nil {
		return errors.New("Cloudflare Worker returned an invalid public-key encoding")
	}
	defer zeroBytes(publicKey)
	if result.KeyID != signer.keyID || result.Algorithm != signer.algorithm ||
		!bytes.Equal(publicKey, signer.publicKey.Bytes()) {
		return errors.New("Cloudflare Worker key ID, algorithm or public key differs from the independently pinned observer key")
	}
	return nil
}

func (signer *cloudflareWorkerObserverSigner) Public() crypto.PublicKey {
	if signer == nil {
		return nil
	}
	return signer.publicKey
}

// Sign sends the exact RFC 9964 compact-JWS signing input to the dedicated
// Cloudflare Worker. The Worker uses the empty ML-DSA context required by RFC 9964.
func (signer *cloudflareWorkerObserverSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if signer == nil || signer.client == nil || signer.publicKey == nil || signer.ctx == nil {
		return nil, errors.New("Cloudflare Worker observer signer is not initialized")
	}
	options, ok := opts.(*mldsa.Options)
	if !ok || options == nil || options.Context != "" || options.HashFunc() != 0 {
		return nil, errors.New("Cloudflare Worker observer signer supports only pure ML-DSA with an empty context")
	}
	if len(message) == 0 || len(message) > cloudflareObserverMaxRawMessageSize {
		return nil, fmt.Errorf("Cloudflare observer raw ML-DSA message must be between 1 and %d bytes", cloudflareObserverMaxRawMessageSize)
	}
	ctx, cancel := context.WithTimeout(signer.ctx, cloudflareObserverSignTimeout)
	defer cancel()
	request, err := signer.newRequest(ctx, http.MethodPost, "/v1/sign", bytes.NewReader(message))
	if err != nil {
		return nil, fmt.Errorf("create Cloudflare signing request: %w", err)
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	request.ContentLength = int64(len(message))
	response, err := signer.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("Cloudflare Worker observer signing request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Cloudflare Worker signing endpoint returned HTTP %d", response.StatusCode)
	}
	var result cloudflareSignatureResponse
	if err := decodeBoundedJSON(response.Body, &result); err != nil {
		return nil, fmt.Errorf("decode Cloudflare observer signature response: %w", err)
	}
	if result.KeyID != signer.keyID || result.Algorithm != signer.algorithm || result.Signature == "" {
		return nil, errors.New("Cloudflare Worker returned mismatched or incomplete observer signature metadata")
	}
	signature, err := base64.RawURLEncoding.DecodeString(result.Signature)
	if err != nil {
		return nil, errors.New("Cloudflare Worker returned an invalid observer signature encoding")
	}
	if len(signature) == 0 || len(signature) > 8192 {
		return nil, errors.New("Cloudflare Worker returned an observer signature with an invalid size")
	}
	if err := mldsa.Verify(signer.publicKey, message, signature, &mldsa.Options{}); err != nil {
		zeroBytes(signature)
		return nil, errors.New("Cloudflare Worker observer signature failed local ML-DSA verification")
	}
	return append([]byte(nil), signature...), nil
}

func decodeBoundedJSON(reader io.Reader, destination any) error {
	body, err := io.ReadAll(io.LimitReader(reader, cloudflareObserverMaxResponseSize+1))
	if err != nil {
		return err
	}
	if len(body) == 0 || len(body) > cloudflareObserverMaxResponseSize {
		return errors.New("response has an invalid size")
	}
	return json.Unmarshal(body, destination)
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

var _ crypto.Signer = (*cloudflareWorkerObserverSigner)(nil)
var _ crypto.Signer = (*mldsa.PrivateKey)(nil)
