package gcpkms

import (
	"bytes"
	"context"
	"crypto/hpke"
	"os"
	"strings"
	"testing"

	kms "cloud.google.com/go/kms/apiv1"
	"github.com/go-openapi/testify/v2/require"
	"google.golang.org/api/option"
)

const (
	defaultGCPKMSKeyURI768 = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1"
	gcpkmsPublicKey768     = "../example/certs/pub-ml-kem-768-public-gcpkms.pem"

	defaultGCPKMSKeyURI1024 = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_2/cryptoKeyVersions/1"
	gcpkmsPublicKey1024     = "../example/certs/pub-ml-kem-1024-public-gcpkms.pem"
)

func loadLiveGCPKMSClient(t *testing.T) (*kms.KeyManagementClient, string, string) {
	t.Helper()

	saJSON := strings.TrimSpace(os.Getenv("CICD_SA_JSON"))
	if saJSON == "" {
		if os.Getenv("REQUIRE_LIVE_KMS") == "1" {
			t.Fatalf("REQUIRE_LIVE_KMS=1, but CICD_SA_JSON is unset")
		}
		t.Skip("skipping live GCP Cloud KMS integration test: CICD_SA_JSON not set")
	}

	uri768 := strings.TrimSpace(os.Getenv("CICD_GCP_KMS_KEY_URI_768"))
	if uri768 == "" {
		uri768 = defaultGCPKMSKeyURI768
	}
	uri1024 := strings.TrimSpace(os.Getenv("CICD_GCP_KMS_KEY_URI_1024"))
	if uri1024 == "" {
		uri1024 = defaultGCPKMSKeyURI1024
	}

	kmsClient, err := kms.NewKeyManagementClient(
		context.Background(),
		option.WithCredentialsJSON([]byte(saJSON)),
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = kmsClient.Close()
	})

	return kmsClient, uri768, uri1024
}

func TestGCPKMS768(t *testing.T) {
	kmsClient, uri768, _ := loadLiveGCPKMSClient(t)

	pubPEMBytes, err := os.ReadFile(gcpkmsPublicKey768)
	require.NoError(t, err)

	encapKey, err := NewEncapsulatorMLKEM768(pubPEMBytes, uri768, kmsClient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)
	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM768(uri768, kmsClient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredPlaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredPlaintext, plaintext))
}

func TestGCPKMS768SenderRecipient(t *testing.T) {
	kmsClient, uri768, _ := loadLiveGCPKMSClient(t)

	pubPEMBytes, err := os.ReadFile(gcpkmsPublicKey768)
	require.NoError(t, err)

	encapKey, err := NewEncapsulatorMLKEM768(pubPEMBytes, uri768, kmsClient)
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

	decapKey, err := NewDecapsulatorMLKEM768(uri768, kmsClient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recipient, err := hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)
	require.NoError(t, err)

	recoveredPlaintext, err := recipient.Open(aad, sciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredPlaintext, plaintext))
}

func TestGCPKMS768RemotePublic(t *testing.T) {
	kmsClient, uri768, _ := loadLiveGCPKMSClient(t)

	encapKey, err := NewEncapsulatorMLKEM768(nil, uri768, kmsClient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM768(uri768, kmsClient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredPlaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredPlaintext, plaintext))
}

func TestGCPKMS1024(t *testing.T) {
	kmsClient, _, uri1024 := loadLiveGCPKMSClient(t)

	pubPEMBytes, err := os.ReadFile(gcpkmsPublicKey1024)
	require.NoError(t, err)

	encapKey, err := NewEncapsulatorMLKEM1024(pubPEMBytes, uri1024, kmsClient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)
	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM1024(uri1024, kmsClient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredPlaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredPlaintext, plaintext))
}

func TestGCPKMS1024RemotePublic(t *testing.T) {
	kmsClient, _, uri1024 := loadLiveGCPKMSClient(t)

	encapKey, err := NewEncapsulatorMLKEM1024(nil, uri1024, kmsClient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM1024(uri1024, kmsClient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredPlaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredPlaintext, plaintext))
}
