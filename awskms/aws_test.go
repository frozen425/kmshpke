package gcpkms

import (
	"bytes"
	"context"
	"crypto/hpke"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/go-openapi/testify/v2/require"
)

const (
	awsconfigkmsKeyURI768 = "arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"
	awskmsPublicKey768    = "../example/certs/pub-ml-kem-768-public-awskms.pem"
)

func TestAWSKMS768(t *testing.T) {

	pubPEMBytes, err := os.ReadFile(awskmsPublicKey768)
	require.NoError(t, err)

	access_key_id := os.Getenv("CICD_AWS_ACCESS_KEY")
	access_secret_id := os.Getenv("CICD_AWS_ACCESS_SECRET")
	aws_region := os.Getenv("CICD_AWS_REGION")

	os.Setenv("AWS_ACCESS_KEY_ID", access_key_id)
	os.Setenv("AWS_SECRET_ACCESS_KEY", access_secret_id)
	os.Setenv("AWS_REGION", aws_region)

	cfg, err := config.LoadDefaultConfig(context.TODO())
	require.NoError(t, err)

	kmsClient := kms.NewFromConfig(cfg)

	encapKey, err := NewEncapsulatorMLKEM768(pubPEMBytes, awsconfigkmsKeyURI768, kmsClient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)
	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM768(awsconfigkmsKeyURI768, kmsClient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}

func TestGCPKMS768SenderRecipient(t *testing.T) {

	pubPEMBytes, err := os.ReadFile(awskmsPublicKey768)
	require.NoError(t, err)

	access_key_id := os.Getenv("CICD_AWS_ACCESS_KEY")
	access_secret_id := os.Getenv("CICD_AWS_ACCESS_SECRET")
	aws_region := os.Getenv("CICD_AWS_REGION")

	os.Setenv("AWS_ACCESS_KEY_ID", access_key_id)
	os.Setenv("AWS_SECRET_ACCESS_KEY", access_secret_id)
	os.Setenv("AWS_REGION", aws_region)

	cfg, err := config.LoadDefaultConfig(context.TODO())
	require.NoError(t, err)

	kmsClient := kms.NewFromConfig(cfg)

	encapKey, err := NewEncapsulatorMLKEM768(pubPEMBytes, awsconfigkmsKeyURI768, kmsClient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")

	enc, sender, err := hpke.NewSender(hpkePub, kdf, aead, info)
	require.NoError(t, err)

	sciphertext, err := sender.Seal(info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM768(awsconfigkmsKeyURI768, kmsClient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recipient, err := hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)
	require.NoError(t, err)

	recoveredplaintext, err := recipient.Open(info, sciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}

func TestAWSKMS768RemotePublic(t *testing.T) {

	access_key_id := os.Getenv("CICD_AWS_ACCESS_KEY")
	access_secret_id := os.Getenv("CICD_AWS_ACCESS_SECRET")
	aws_region := os.Getenv("CICD_AWS_REGION")

	os.Setenv("AWS_ACCESS_KEY_ID", access_key_id)
	os.Setenv("AWS_SECRET_ACCESS_KEY", access_secret_id)
	os.Setenv("AWS_REGION", aws_region)

	cfg, err := config.LoadDefaultConfig(context.TODO())
	require.NoError(t, err)

	kmsClient := kms.NewFromConfig(cfg)

	encapKey, err := NewEncapsulatorMLKEM768(nil, awsconfigkmsKeyURI768, kmsClient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM768(awsconfigkmsKeyURI768, kmsClient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}
