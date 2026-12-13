package main

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"filippo.io/mldsa"
	mldsax509 "filippo.io/mldsa/x509"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

const (
	awsKMSObserverSignerType     = "aws_kms"
	fileSeedObserverSignerType   = "file_seed"
	awsKMSObserverSignTimeout    = 5 * time.Second
	awsKMSObserverStartupTimeout = 10 * time.Second
	awsKMSMaxRawMessageBytes     = 4096
)

type kmsObserverAPI interface {
	GetPublicKey(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Sign(context.Context, *kms.SignInput, ...func(*kms.Options)) (*kms.SignOutput, error)
}

type awsKMSObserverSigner struct {
	ctx              context.Context
	client           kmsObserverAPI
	keyARN           string
	publicKey        *mldsa.PublicKey
	signingAlgorithm types.SigningAlgorithmSpec
}

// newAWSKMSObserverSigner loads only the public key from KMS. The ML-DSA
// private key remains non-exportable in KMS and is used only by Sign calls.
func newAWSKMSObserverSigner(ctx context.Context, client kmsObserverAPI, keyARN, algorithm string) (*awsKMSObserverSigner, error) {
	if ctx == nil || client == nil {
		return nil, errors.New("AWS KMS observer signer requires a context and KMS client")
	}
	region, err := validateObserverKMSKeyARN(keyARN)
	if err != nil {
		return nil, err
	}
	keySpec, err := kmsKeySpecForObserverAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}
	startupCtx, cancel := context.WithTimeout(ctx, awsKMSObserverStartupTimeout)
	defer cancel()
	output, err := client.GetPublicKey(startupCtx, &kms.GetPublicKeyInput{KeyId: &keyARN})
	if err != nil {
		return nil, fmt.Errorf("fetch AWS KMS observer public key: %w", err)
	}
	if output == nil || output.KeyId == nil || *output.KeyId != keyARN {
		return nil, errors.New("AWS KMS returned a key ARN different from the pinned observer key ARN")
	}
	if output.KeySpec != keySpec || output.KeyUsage != types.KeyUsageTypeSignVerify {
		return nil, errors.New("AWS KMS observer key must have the configured ML-DSA key spec and SIGN_VERIFY usage")
	}
	const signingAlgorithm = types.SigningAlgorithmSpecMlDsaShake256
	if !containsKMSAlgorithm(output.SigningAlgorithms, signingAlgorithm) {
		return nil, errors.New("AWS KMS observer key does not advertise ML_DSA_SHAKE_256 signing")
	}
	if len(output.PublicKey) == 0 {
		return nil, errors.New("AWS KMS returned an empty observer public key")
	}
	parsed, err := mldsax509.ParsePKIXPublicKey(output.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("parse AWS KMS ML-DSA observer public key: %w", err)
	}
	publicKey, ok := parsed.(*mldsa.PublicKey)
	if !ok || publicKey == nil || publicKey.Parameters() != parametersForKMSKeySpec(keySpec) {
		return nil, errors.New("AWS KMS SubjectPublicKeyInfo does not match the requested ML-DSA key spec")
	}
	// The SDK region is derived from the pinned key ARN. Retain the check in
	// this constructor so an ARN without a concrete region cannot be accepted.
	if region == "" {
		return nil, errors.New("AWS KMS observer key ARN has no region")
	}
	return &awsKMSObserverSigner{
		ctx: ctx, client: client, keyARN: keyARN,
		publicKey: publicKey, signingAlgorithm: signingAlgorithm,
	}, nil
}

// newDefaultAWSKMSObserverSigner uses the AWS SDK default credential chain:
// workload IAM role/web identity, shared config, or another configured source.
// Static access keys are not accepted through ADAE's proxy configuration.
func newDefaultAWSKMSObserverSigner(ctx context.Context, keyARN, algorithm string) (*awsKMSObserverSigner, error) {
	if ctx == nil {
		return nil, errors.New("AWS KMS observer signer requires a startup context")
	}
	region, err := validateObserverKMSKeyARN(keyARN)
	if err != nil {
		return nil, err
	}
	startupCtx, cancel := context.WithTimeout(ctx, awsKMSObserverStartupTimeout)
	defer cancel()
	config, err := awsconfig.LoadDefaultConfig(startupCtx, awsconfig.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("load AWS SDK credentials and region for observer KMS signer: %w", err)
	}
	// The signer retains the service lifetime context, not the bounded bootstrap
	// context which is cancelled after GetPublicKey completes.
	return newAWSKMSObserverSigner(ctx, kms.NewFromConfig(config), keyARN, algorithm)
}

func (signer *awsKMSObserverSigner) Public() crypto.PublicKey {
	if signer == nil {
		return nil
	}
	return signer.publicKey
}

// Sign implements crypto.Signer. AWS KMS receives the exact RFC 9964 JWS
// signing input as a RAW message; it performs the FIPS 204 ML-DSA operation.
// Returned bytes are verified locally before they are exposed to the caller.
func (signer *awsKMSObserverSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if signer == nil || signer.client == nil || signer.publicKey == nil || signer.ctx == nil {
		return nil, errors.New("AWS KMS observer signer is not initialized")
	}
	options, ok := opts.(*mldsa.Options)
	if !ok || options == nil || options.Context != "" || options.HashFunc() != 0 {
		return nil, errors.New("AWS KMS observer signer supports only pure ML-DSA with an empty context")
	}
	if len(message) == 0 || len(message) > awsKMSMaxRawMessageBytes {
		return nil, fmt.Errorf("AWS KMS raw ML-DSA message must be between 1 and %d bytes", awsKMSMaxRawMessageBytes)
	}
	ctx, cancel := context.WithTimeout(signer.ctx, awsKMSObserverSignTimeout)
	defer cancel()
	output, err := signer.client.Sign(ctx, &kms.SignInput{
		KeyId:            &signer.keyARN,
		Message:          append([]byte(nil), message...),
		MessageType:      types.MessageTypeRaw,
		SigningAlgorithm: signer.signingAlgorithm,
	})
	if err != nil {
		return nil, fmt.Errorf("AWS KMS ML-DSA observer signing failed: %w", err)
	}
	if output == nil || output.KeyId == nil || *output.KeyId != signer.keyARN || output.SigningAlgorithm != signer.signingAlgorithm || len(output.Signature) == 0 {
		return nil, errors.New("AWS KMS returned an incomplete or mismatched observer signature response")
	}
	if err := mldsa.Verify(signer.publicKey, message, output.Signature, &mldsa.Options{}); err != nil {
		return nil, errors.New("AWS KMS observer signature failed local ML-DSA verification")
	}
	return append([]byte(nil), output.Signature...), nil
}

func validateObserverKMSKeyARN(keyARN string) (string, error) {
	parts := strings.Split(keyARN, ":")
	if len(parts) != 6 || parts[0] != "arn" || strings.TrimSpace(parts[1]) == "" || parts[2] != "kms" ||
		strings.TrimSpace(parts[3]) == "" || len(parts[4]) != 12 || !allASCIIDigits(parts[4]) || !strings.HasPrefix(parts[5], "key/") || strings.TrimPrefix(parts[5], "key/") == "" {
		return "", errors.New("observer_kms_key_arn must be a full AWS KMS key ARN (aliases and bare key IDs are not accepted)")
	}
	return parts[3], nil
}

func kmsKeySpecForObserverAlgorithm(algorithm string) (types.KeySpec, error) {
	switch algorithm {
	case "ML-DSA-44":
		return types.KeySpecMlDsa44, nil
	case "ML-DSA-65":
		return types.KeySpecMlDsa65, nil
	case "ML-DSA-87":
		return types.KeySpecMlDsa87, nil
	default:
		return "", errors.New("AWS KMS observer signer requires ML-DSA-44, ML-DSA-65 or ML-DSA-87")
	}
}

func parametersForKMSKeySpec(spec types.KeySpec) mldsa.Parameters {
	switch spec {
	case types.KeySpecMlDsa44:
		return mldsa.MLDSA44()
	case types.KeySpecMlDsa65:
		return mldsa.MLDSA65()
	case types.KeySpecMlDsa87:
		return mldsa.MLDSA87()
	default:
		return mldsa.Parameters{}
	}
}

func containsKMSAlgorithm(algorithms []types.SigningAlgorithmSpec, want types.SigningAlgorithmSpec) bool {
	for _, algorithm := range algorithms {
		if algorithm == want {
			return true
		}
	}
	return false
}

func allASCIIDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

// Keep a compile-time assertion that the remote provider satisfies the same
// standard signing contract used by the transport attestation code.
var _ crypto.Signer = (*awsKMSObserverSigner)(nil)
var _ crypto.Signer = (*mldsa.PrivateKey)(nil)
