package main

import (
	"context"
	"crypto/hpke"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"os"

	kms "cloud.google.com/go/kms/apiv1"
	"github.com/salrashid123/kmshpke/gcpkms"
)

var (
	kmsURI    = flag.String("kmsURI", "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1", "CryptoKeyVersion resource name on GCP Cloud KMS")
	publicKey = flag.String("publicKey", "certs/pub-ml-kem-768-public-gcpkms.pem", "Public Key PEM path")
)

func main() {
	flag.Parse()

	ctx := context.Background()

	pubPEMBytes, err := os.ReadFile(*publicKey)
	if err != nil {
		log.Fatalf("unable to read public key PEM: %v", err)
	}
	fmt.Println(string(pubPEMBytes))

	kmsClient, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		log.Fatalf("unable to create GCP KMS client: %v", err)
	}
	defer func() {
		_ = kmsClient.Close()
	}()

	encapKey, err := gcpkms.NewEncapsulatorMLKEM768(pubPEMBytes, "", nil)
	if err != nil {
		log.Fatalf("unable to create ML-KEM-768 encapsulator: %v", err)
	}
	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	if err != nil {
		log.Fatalf("unable to create HPKE public key: %v", err)
	}

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	if err != nil {
		log.Fatalf("hpke.Seal failed: %v", err)
	}

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(ciphertext))

	decapKey, err := gcpkms.NewDecapsulatorMLKEM768(*kmsURI, kmsClient)
	if err != nil {
		log.Fatalf("unable to create KMS decapsulator: %v", err)
	}

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	if err != nil {
		log.Fatalf("unable to create HPKE private key: %v", err)
	}

	recoveredPlaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	if err != nil {
		log.Fatalf("hpke.Open failed: %v", err)
	}

	fmt.Printf("Decapsulated: %s\n\n", string(recoveredPlaintext))

	aad := []byte("my-message-aad")
	enc, sender, err := hpke.NewSender(hpkePub, kdf, aead, info)
	if err != nil {
		log.Fatalf("hpke.NewSender failed: %v", err)
	}
	sciphertext, err := sender.Seal(aad, []byte("secret message"))
	if err != nil {
		log.Fatalf("sender.Seal failed: %v", err)
	}
	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(sciphertext))

	recipient, err := hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)
	if err != nil {
		log.Fatalf("hpke.NewRecipient failed: %v", err)
	}
	cplaintext, err := recipient.Open(aad, sciphertext)
	if err != nil {
		log.Fatalf("recipient.Open failed: %v", err)
	}

	fmt.Printf("Decapsulated: %s\n", string(cplaintext))
}
