package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"filippo.io/mldsa"
	mldsax509 "filippo.io/mldsa/x509"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

const testObserverKMSARN = "arn:aws:kms:us-west-2:123456789012:key/12345678-1234-1234-1234-123456789012"

func stringPointer(value string) *string { return &value }

type fakeKMSObserverClient struct {
	getPublicKeyOutput *kms.GetPublicKeyOutput
	getPublicKeyErr    error
	signOutput         *kms.SignOutput
	signErr            error
	lastSignInput      *kms.SignInput
}

func (fake *fakeKMSObserverClient) GetPublicKey(_ context.Context, _ *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	return fake.getPublicKeyOutput, fake.getPublicKeyErr
}

func (fake *fakeKMSObserverClient) Sign(_ context.Context, input *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	copyInput := *input
	copyInput.Message = append([]byte(nil), input.Message...)
	fake.lastSignInput = &copyInput
	return fake.signOutput, fake.signErr
}

func fakeKMSKey(t *testing.T, algorithm string) (*mldsa.PrivateKey, *fakeKMSObserverClient) {
	t.Helper()
	var parameters mldsa.Parameters
	switch algorithm {
	case "ML-DSA-44":
		parameters = mldsa.MLDSA44()
	case "ML-DSA-65":
		parameters = mldsa.MLDSA65()
	case "ML-DSA-87":
		parameters = mldsa.MLDSA87()
	default:
		t.Fatalf("unsupported test algorithm %q", algorithm)
	}
	privateKey, err := mldsa.GenerateKey(parameters)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := mldsax509.MarshalPKIXPublicKey(privateKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	keySpec, err := kmsKeySpecForObserverAlgorithm(algorithm)
	if err != nil {
		t.Fatal(err)
	}
	keyARN := testObserverKMSARN
	return privateKey, &fakeKMSObserverClient{
		getPublicKeyOutput: &kms.GetPublicKeyOutput{
			KeyId:             &keyARN,
			KeySpec:           keySpec,
			KeyUsage:          types.KeyUsageTypeSignVerify,
			PublicKey:         publicDER,
			SigningAlgorithms: []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecMlDsaShake256},
		},
	}
}

func TestAWSKMSObserverSignerUsesRawMLDSASigningAndVerifiesResult(t *testing.T) {
	privateKey, fake := fakeKMSKey(t, "ML-DSA-65")
	keyARN := testObserverKMSARN
	fake.signOutput = &kms.SignOutput{KeyId: &keyARN, SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256}

	signer, err := newAWSKMSObserverSigner(context.Background(), fake, testObserverKMSARN, "ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("compact-jws-protected.payload")
	wantSignature, err := privateKey.Sign(rand.Reader, message, &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	fake.signOutput.Signature = wantSignature
	signature, err := signer.Sign(rand.Reader, message, &mldsa.Options{})
	if err != nil {
		t.Fatalf("KMS signer rejected a valid ML-DSA response: %v", err)
	}
	if err := mldsa.Verify(privateKey.PublicKey(), message, signature, &mldsa.Options{}); err != nil {
		t.Fatalf("KMS signature did not verify: %v", err)
	}
	if fake.lastSignInput == nil || fake.lastSignInput.KeyId == nil || *fake.lastSignInput.KeyId != testObserverKMSARN ||
		fake.lastSignInput.MessageType != types.MessageTypeRaw ||
		fake.lastSignInput.SigningAlgorithm != types.SigningAlgorithmSpecMlDsaShake256 ||
		!bytes.Equal(fake.lastSignInput.Message, message) {
		t.Fatalf("KMS was not called with the pinned key and pure ML-DSA RAW message: %#v", fake.lastSignInput)
	}
}

func TestAWSKMSObserverSignerRejectsWrongKeyMetadata(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*kms.GetPublicKeyOutput)
	}{
		{"key ARN mismatch", func(output *kms.GetPublicKeyOutput) { other := testObserverKMSARN + "-other"; output.KeyId = &other }},
		{"wrong key spec", func(output *kms.GetPublicKeyOutput) { output.KeySpec = types.KeySpecMlDsa44 }},
		{"wrong key usage", func(output *kms.GetPublicKeyOutput) { output.KeyUsage = types.KeyUsageTypeEncryptDecrypt }},
		{"missing signing algorithm", func(output *kms.GetPublicKeyOutput) { output.SigningAlgorithms = nil }},
		{"malformed public key", func(output *kms.GetPublicKeyOutput) { output.PublicKey = []byte("not DER") }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, fake := fakeKMSKey(t, "ML-DSA-65")
			test.mutate(fake.getPublicKeyOutput)
			if _, err := newAWSKMSObserverSigner(context.Background(), fake, testObserverKMSARN, "ML-DSA-65"); err == nil {
				t.Fatal("KMS observer key metadata mismatch was accepted")
			}
		})
	}
}

func TestAWSKMSObserverSignerRejectsUnexpectedSignResponses(t *testing.T) {
	_, fake := fakeKMSKey(t, "ML-DSA-65")
	keyARN := testObserverKMSARN
	signer, err := newAWSKMSObserverSigner(context.Background(), fake, testObserverKMSARN, "ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("compact-jws-input")
	cases := []struct {
		name   string
		output *kms.SignOutput
		err    error
	}{
		{"service error", nil, errors.New("kms unavailable")},
		{"wrong key ARN", &kms.SignOutput{KeyId: stringPointer(testObserverKMSARN + "-other"), SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256, Signature: make([]byte, mldsa.MLDSA65().SignatureSize())}, nil},
		{"wrong algorithm", &kms.SignOutput{KeyId: &keyARN, SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256, Signature: make([]byte, mldsa.MLDSA65().SignatureSize())}, nil},
		{"empty signature", &kms.SignOutput{KeyId: &keyARN, SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256}, nil},
		{"invalid signature bytes", &kms.SignOutput{KeyId: &keyARN, SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256, Signature: make([]byte, mldsa.MLDSA65().SignatureSize())}, nil},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			fake.signOutput, fake.signErr = test.output, test.err
			if _, err := signer.Sign(rand.Reader, message, &mldsa.Options{}); err == nil {
				t.Fatal("unexpected or invalid KMS signing response was accepted")
			}
		})
	}
}

func TestAWSKMSObserverSignerRejectsUnsupportedSigningOptionsAndOversizeInput(t *testing.T) {
	_, fake := fakeKMSKey(t, "ML-DSA-65")
	keyARN := testObserverKMSARN
	fake.signOutput = &kms.SignOutput{KeyId: &keyARN, SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256, Signature: []byte("bad")}
	signer, err := newAWSKMSObserverSigner(context.Background(), fake, testObserverKMSARN, "ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.Sign(rand.Reader, []byte("message"), &mldsa.Options{Context: "non-empty"}); err == nil {
		t.Fatal("non-empty ML-DSA context was accepted")
	}
	if _, err := signer.Sign(rand.Reader, bytes.Repeat([]byte{0x41}, awsKMSMaxRawMessageBytes+1), &mldsa.Options{}); err == nil {
		t.Fatal("KMS message exceeding the documented raw-message limit was accepted")
	}
	if fake.lastSignInput != nil {
		t.Fatal("invalid signing options or oversize input reached the KMS client")
	}
}

func TestValidateObserverKMSKeyARNRequiresPinnedKeyARNNotAlias(t *testing.T) {
	if region, err := validateObserverKMSKeyARN(testObserverKMSARN); err != nil || region != "us-west-2" {
		t.Fatalf("valid full key ARN rejected: region=%q err=%v", region, err)
	}
	for _, invalid := range []string{
		"alias/adae-observer",
		"arn:aws:kms:us-west-2:123456789012:alias/adae-observer",
		"arn:aws:kms:us-west-2:12345678901:key/key-id",
		"kms:us-west-2:123456789012:key/key-id",
	} {
		if _, err := validateObserverKMSKeyARN(invalid); err == nil {
			t.Errorf("unpinned or malformed KMS identifier %q was accepted", invalid)
		}
	}
}
