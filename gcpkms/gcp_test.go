package gcpkms

import (
	"bytes"
	"context"
	"crypto/hpke"
	"os"
	"path/filepath"
	"testing"

	kms "cloud.google.com/go/kms/apiv1"
	"github.com/go-openapi/testify/v2/require"
)

const (
	gcpkmsKeyURI768    = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1"
	gcpkmsPublicKey768 = "../example/certs/pub-ml-kem-768-public-gcpkms.pem"

	gcpkmsKeyURI1024    = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_2/cryptoKeyVersions/1"
	gcpkmsPublicKey1024 = "../example/certs/pub-ml-kem-1024-public-gcpkms.pem"
)

func TestGCPKMS768(t *testing.T) {

	ctx := context.Background()

	pubPEMBytes, err := os.ReadFile(gcpkmsPublicKey768)
	require.NoError(t, err)

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err = os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	encapKey, err := NewEncapsulatorMLKEM768(pubPEMBytes, gcpkmsKeyURI768, kmsclient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)
	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM768(gcpkmsKeyURI768, kmsclient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}

func TestGCPKMS768SenderRecipient(t *testing.T) {

	ctx := context.Background()

	pubPEMBytes, err := os.ReadFile(gcpkmsPublicKey768)
	require.NoError(t, err)

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err = os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	encapKey, err := NewEncapsulatorMLKEM768(pubPEMBytes, gcpkmsKeyURI768, kmsclient)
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

	decapKey, err := NewDecapsulatorMLKEM768(gcpkmsKeyURI768, kmsclient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recipient, err := hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)
	require.NoError(t, err)

	recoveredplaintext, err := recipient.Open(info, sciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}

func TestGCPKMS768RemotePublic(t *testing.T) {

	ctx := context.Background()

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err := os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	encapKey, err := NewEncapsulatorMLKEM768(nil, gcpkmsKeyURI768, kmsclient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM768(gcpkmsKeyURI768, kmsclient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}

func TestGCPKMS1024(t *testing.T) {

	ctx := context.Background()

	pubPEMBytes, err := os.ReadFile(gcpkmsPublicKey1024)
	require.NoError(t, err)

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err = os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	encapKey, err := NewEncapsulatorMLKEM1024(pubPEMBytes, gcpkmsKeyURI1024, kmsclient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)
	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM1024(gcpkmsKeyURI1024, kmsclient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}

func TestGCPKMS1024RemotePublic(t *testing.T) {

	ctx := context.Background()

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err := os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	encapKey, err := NewEncapsulatorMLKEM1024(nil, gcpkmsKeyURI1024, kmsclient)
	require.NoError(t, err)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulatorMLKEM1024(gcpkmsKeyURI1024, kmsclient)
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}
