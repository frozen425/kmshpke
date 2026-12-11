package main

import (
	"context"
	"crypto/hpke"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awskms "github.com/salrashid123/kmshpke/awskms"
)

var (
	kmsURI    = flag.String("kmsURI", "arn:aws:kms:us-east-2:123456789012:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7", "PrivateKey Key ARN or Key ID on AWS KMS")
	publicKey = flag.String("publicKey", "certs/pub-ml-kem-768-public-awskms.pem", "Public Key PEM path")
)

func main() {
	flag.Parse()

	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		log.Fatalf("unable to load AWS SDK config: %v", err)
	}

	kmsClient := kms.NewFromConfig(cfg)

	pubPEMBytes, err := os.ReadFile(*publicKey)
	if err != nil {
		log.Fatalf("unable to read public key PEM: %v", err)
	}
	fmt.Println(string(pubPEMBytes))

	encapKey, err := awskms.NewEncapsulatorMLKEM768(pubPEMBytes, "", nil)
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

	decapKey, err := awskms.NewDecapsulatorMLKEM768(*kmsURI, kmsClient)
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
