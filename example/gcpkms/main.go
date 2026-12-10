package main

import (
	"context"
	"crypto/hpke"
	"encoding/base64"

	"flag"
	"fmt"
	"os"

	kms "cloud.google.com/go/kms/apiv1"

	"github.com/salrashid123/kmshpke/gcpkms"
)

var (
	kmsURI        = flag.String("kmsURI", "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1", "PrivateKey Key on KMS")
	encryptedBlob = flag.String("encryptedBlob", "/tmp/encrypted.json", "Encrypted Blob")
	publicKey     = flag.String("publicKey", "certs/pub-ml-kem-768-public-gcpkms.pem", "Public Key")
)

func main() {
	flag.Parse()

	ctx := context.Background()

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/home/srashid/gcp_misc/certs/cicd-test-sa.json")

	pubPEMBytes, err := os.ReadFile(*publicKey)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(pubPEMBytes))

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		panic(err)
	}
	defer kmsclient.Close()

	encapKey, err := gcpkms.NewEncapsulatorMLKEM768(pubPEMBytes, "", nil)
	// or
	//	encapKey, err := gcpkms.NewEncapsulatorMLKEM768(pubPEMBytes, *kmsURI, kmsclient)
	if err != nil {
		panic(err)
	}
	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)
	if err != nil {
		panic(err)
	}

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(ciphertext))

	decapKey, err := gcpkms.NewDecapsulatorMLKEM768(*kmsURI, kmsclient)
	if err != nil {
		panic(err)
	}

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	if err != nil {
		panic(err)
	}

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Decapsulated: %s\n", string(recoveredplaintext))

	/// *************************

	fmt.Println()

	enc, sender, err := hpke.NewSender(hpkePub, kdf, aead, info)
	if err != nil {
		panic(err)
	}
	sciphertext, err := sender.Seal(info, []byte("secret message"))
	if err != nil {
		panic(err)
	}
	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(sciphertext))
	recipient, err := hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)
	if err != nil {
		panic(err)
	}
	cplaintext, err := recipient.Open(info, sciphertext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Decapsulated: %s\n", string(cplaintext))

}
