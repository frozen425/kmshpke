package gcpkms

import (
	"bytes"
	"context"
	"crypto/hpke"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/go-openapi/testify/v2/require"
)

const (
	defaultAWSKMSKeyID768 = "44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"
	awskmsPublicKey768    = "../example/certs/pub-ml-kem-768-public-awskms.pem"
)

func loadLiveAWSKMSClient(t *testing.T) (*kms.Client, string) {
	t.Helper()

	accessKeyID := strings.TrimSpace(os.Getenv("CICD_AWS_ACCESS_KEY"))
	secretAccessKey := strings.TrimSpace(os.Getenv("CICD_AWS_ACCESS_SECRET"))
	region := strings.TrimSpace(os.Getenv("CICD_AWS_REGION"))
	if accessKeyID == "" || secretAccessKey == "" || region == "" {
		if os.Getenv("REQUIRE_LIVE_KMS") == "1" {
			t.Fatalf("REQUIRE_LIVE_KMS=1, but CICD_AWS_ACCESS_KEY, CICD_AWS_ACCESS_SECRET, or CICD_AWS_REGION is unset")
		}
		t.Skip("skipping live AWS KMS integration test: CICD_AWS_ACCESS_KEY, CICD_AWS_ACCESS_SECRET, or CICD_AWS_REGION not set")
	}

	keyURI := strings.TrimSpace(os.Getenv("CICD_AWS_KMS_KEY_URI_768"))
	if keyURI == "" {
		keyURI = defaultAWSKMSKeyID768
	}

	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(
		ctx,
		config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(accessKeyID, secretAccessKey, "")),
	)
	require.NoError(t, err)

	return kms.NewFromConfig(cfg), keyURI
}

func TestAWSKMS768(t *testing.T) {
	kmsClient, keyURI := loadLiveAWSKMSClient(t)

	pubPEMBytes, err := os.ReadFile(awskmsPublicKey768)
	require.NoError(t, err)

	encapKey, err := NewEncapsulatorMLKEM768(pubPEMBytes, keyURI, kmsClient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)
	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM768(keyURI, kmsClient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredPlaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredPlaintext, plaintext))
}

func TestGCPKMS768SenderRecipient(t *testing.T) {
	kmsClient, keyURI := loadLiveAWSKMSClient(t)

	pubPEMBytes, err := os.ReadFile(awskmsPublicKey768)
	require.NoError(t, err)

	encapKey, err := NewEncapsulatorMLKEM768(pubPEMBytes, keyURI, kmsClient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")
	aad := []byte("message-aad")
	plaintext := []byte("secret payload")

	enc, sender, err := hpke.NewSender(hpkePub, kdf, aead, info)
	require.NoError(t, err)

	sciphertext, err := sender.Seal(aad, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM768(keyURI, kmsClient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recipient, err := hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)
	require.NoError(t, err)

	recoveredPlaintext, err := recipient.Open(aad, sciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredPlaintext, plaintext))
}

func TestAWSKMS768RemotePublic(t *testing.T) {
	kmsClient, keyURI := loadLiveAWSKMSClient(t)

	encapKey, err := NewEncapsulatorMLKEM768(nil, keyURI, kmsClient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM768(keyURI, kmsClient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredPlaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredPlaintext, plaintext))
}
