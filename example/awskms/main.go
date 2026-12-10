package main

import (
	"context"
	"crypto/hpke"
	"encoding/base64"
	"log"

	"flag"
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awskms "github.com/salrashid123/kmshpke/awskms"
)

var (
	kmsURI        = flag.String("kmsURI", "arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7", "PrivateKey Key on KMS")
	encryptedBlob = flag.String("encryptedBlob", "/tmp/encrypted.json", "Encrypted Blob")
	publicKey     = flag.String("publicKey", "certs/pub-ml-kem-768-public-awskms.pem", "Public Key")
)

func main() {
	flag.Parse()

	cfg, err := config.LoadDefaultConfig(context.TODO())
	if err != nil {
		log.Fatalf("unable to load SDK config, %v", err)
	}

	kmsClient := kms.NewFromConfig(cfg)

	pubPEMBytes, err := os.ReadFile(*publicKey)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(pubPEMBytes))

	encapKey, err := awskms.NewEncapsulatorMLKEM768(pubPEMBytes, "", nil)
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

	decapKey, err := awskms.NewDecapsulatorMLKEM768(*kmsURI, kmsClient)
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
