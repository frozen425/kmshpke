# Post Quantum Cryptography crypto/hpke Encryption wrapper for GCP and AWS KMS

This is a simple go library and which implements  `Hybrid Public Key Encryption (HPKE)` for KMS based PQC keys based off of `ML-KEM`.

You can use this to perform basic Hybrid Encryption (HPKE) where the encapsulation key is ML-KEM.

It uses the standard `go1.24.0+` [crypto/mlkem](https://pkg.go.dev/crypto/mlkem@go1.24.0) library formatted for to be compatible with [crypto/hpke](https://pkg.go.dev/crypto/hpke). 

This library also supports various cloud provider's KMSs where the private key is on the KMS

* Google Cloud KMS
* AWS KMS

>> NOTE: this library is note supported by Google

Also see:

* [NIST Post-Quantum Cryptography Project](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography)
* [crypto: post-quantum support roadmap](https://github.com/golang/go/issues/64537)
* Key Encapsulation [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
* [Internet X.509 Public Key Infrastructure - Algorithm Identifiers for the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)](https://datatracker.ietf.org/doc/draft-ietf-lamps-kyber-certificates/08/)
* [Post-Quantum Cryptography (PQC) scratchpad](https://github.com/salrashid123/pqc_scratchpad)


Also see

- [AEAD encryption using Post Quantum Cryptography (ML-KEM)](https://github.com/salrashid123/go-pqc-wrapping)
   This uses Hashicorps KMS Wrapper library and a protobuf format to save everything

- [Json Web Encryption (JWE) using Post Quantum Cryptography (ML-KEM)](https://github.com/salrashid123/jwe-pqc)
   This is just JSON/JWE format

---

![images/key_exchange.png](images/key_exchange.png)

## Usage

The basic usage to encapsulate (encrypt) and decapsulate (decrypt) using a KMS (in this case GCP KMS)

To encrypt, you need to provide the PEM format of the ML-KEM public key:

```golang
import (
	kms "cloud.google.com/go/kms/apiv1"
	"github.com/salrashid123/kmshpke/gcpkms"
)

var (
	kmsURI        = flag.String("kmsURI", "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1", "PrivateKey Key on KMS")
	encryptedBlob = flag.String("encryptedBlob", "/tmp/encrypted.json", "Encrypted Blob")
	publicKey     = flag.String("publicKey", "certs/pub-ml-kem-768-public-gcpkms.pem", "Public Key")
)

	ctx := context.Background()

    // you can usually read the PEM Public KEM key file like this
	pubPEMBytes, err := os.ReadFile("pub-ml-kem-768-public-gcpkms.pem")

    // then initialize a KMS client
	kmsclient, err := kms.NewKeyManagementClient(ctx)
	defer kmsclient.Close()

    // create an ecapsulation key
	encapKey, err := gcpkms.NewEncapsulatorMLKEM768(pubPEMBytes, "", nil)
	// or retrieve the KMS public key via API
	//encapKey, err := gcpkms.NewEncapsulatorMLKEM768(nil, *kmsURI, kmsclient)


    // Encrypt with the PublicKey
	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()

	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(ciphertext))

    // Decrypt with theprivate key
	decapKey, err := gcpkms.NewDecapsulatorMLKEM768(*kmsURI, kmsclient)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)

	fmt.Printf("Decapsulated: %s\n", string(recoveredplaintext))
```

## GCP KMS

This library also support encapsulation using [GCP KMS MLKEM](https://docs.cloud.google.com/kms/docs/key-encapsulation-mechanisms) (yes, i'm aware [go-kms-wrapping](https://github.com/hashicorp/go-kms-wrapping) supports KMS but it doesn't yet support ML-KEM)

To use this mode, first create a kms key

```bash
gcloud kms keyrings create kem_kr --location=global

gcloud kms keys create kem_key_1 \
    --keyring kem_kr \
    --location global \
    --purpose "key-encapsulation" \
    --default-algorithm ml-kem-768 \
    --protection-level "software"


gcloud kms keys versions get-public-key 1 \
    --key kem_key_1 \
    --keyring kem_kr \
    --location global  \
    --output-file /tmp/kem_pub.nist \
    --public-key-format nist-pqc
```

The extract the public key into PEM format:

```bash
$ openssl --version
  OpenSSL 3.5.0-dev  (Library: OpenSSL 3.5.0-dev )

#### for ML-KEM-768  "MIIEsjALBglghkgBZQMEBAIDggShAA=="
#### for ML-KEM-1024 "MIIGMjALBglghkgBZQMEBAMDggYhAA=="
$ { echo -n "MIIEsjALBglghkgBZQMEBAIDggShAA==" | base64 -d ; cat /tmp/kem_pub.nist; } | openssl asn1parse -inform DER -in -
    0:d=0  hl=4 l=1202 cons: SEQUENCE          
    4:d=1  hl=2 l=  11 cons: SEQUENCE          
    6:d=2  hl=2 l=   9 prim: OBJECT            :ML-KEM-768
   17:d=1  hl=4 l=1185 prim: BIT STRING        

$ cd example/
$ { echo -n "MIIEsjALBglghkgBZQMEBAIDggShAA==" | base64 -d ; cat /tmp/kem_pub.nist; } \
   | openssl pkey -inform DER -pubin -pubout -out certs/pub-ml-kem-768-public-gcpkms.pem
```

The full example would be

For Direct:

```golang

	ctx := context.Background()

	pubPEMBytes, err := os.ReadFile("pub-ml-kem-768-public-gcpkms.pem")

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	defer kmsclient.Close()

    // Encrypt
	encapKey, err := gcpkms.NewEncapsulatorMLKEM768(pubPEMBytes, "", nil)
	// or
	//encapKey, err := gcpkms.NewEncapsulatorMLKEM768(pubPEMBytes, *kmsURI, kmsclient)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()

	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(ciphertext))

    // Decrypt
	decapKey, err := gcpkms.NewDecapsulatorMLKEM768(*kmsURI, kmsclient)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)

	fmt.Printf("Decapsulated: %s\n", string(recoveredplaintext))
```

If you want to use a `Sender/Recipient`:

```golang
	pubPEMBytes, err := os.ReadFile("pub-ml-kem-768-public-gcpkms.pem")

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	defer kmsclient.Close()

	encapKey, err := gcpkms.NewEncapsulatorMLKEM768(pubPEMBytes, "", nil)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()

	info := []byte("my-app-context")

	enc, sender, err := hpke.NewSender(hpkePub, kdf, aead, info)

	sciphertext, err := sender.Seal(info, []byte("secret message"))

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(sciphertext))

	recipient, err := hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)

	cplaintext, err := recipient.Open(info, sciphertext)

	fmt.Printf("Decapsulated: %s\n", string(cplaintext))
```

the KMS URI is `projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1 `

As an example, 

```bash
cd example/
go run gcpkms/main.go \
   --kmsURI="projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1" \
   --publicKey=certs/pub-ml-kem-768-public-gcpkms.pem
```

## AWS KMS

This library also support encapsulation using [AWS KMS MLKEM](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html) 

To use this mode, first create a kms key and specify the `--kmsURI` as the _fully qualified arn_

for example, if the key is described as 

```bash
export AWS_ACCESS_KEY_ID=AKIAU-redacted
export AWS_SECRET_ACCESS_KEY=TJ-Doredacted
export AWS_REGION="us-east-2"

$ aws kms describe-key --region=us-east-2 --key-id="44bf6a95-1106-42bc-b6d8-fe1fc724c3f7" 
{
    "KeyMetadata": {
        "AWSAccountId": "2917388redacted",
        "KeyId": "44bf6a95-1106-42bc-b6d8-fe1fc724c3f7",
        "Arn": "arn:aws:kms:us-east-2:291738redacted:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7",
        "CreationDate": "2026-12-03T16:14:19.401000-05:00",
        "Enabled": true,
        "Description": "",
        "KeyUsage": "ENCAPSULATE_DECAPSULATE",
        "KeyState": "Enabled",
        "Origin": "AWS_KMS",
        "KeyManager": "CUSTOMER",
        "CustomerMasterKeySpec": "ML_KEM_768"
    }
}

### to acquire the public PEM formatted key:
# aws kms get-public-key --region=us-east-2 --key-id="44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"  --output text --query PublicKey > /tmp/PublicKey.b64
# openssl enc -d -base64 -A -in /tmp/PublicKey.b64 -out /tmp/PublicKey.der
# openssl pkey -inform DER -pubin -in /tmp/PublicKey.der -outform PEM -out certs/pub-mlkem-768-public-awskms.pem
```

the ARN is `"arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7" `

As an example, 

```golang
import (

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
	kmsClient := kms.NewFromConfig(cfg)

	pubPEMBytes, err := os.ReadFile(*publicKey)

	fmt.Println(string(pubPEMBytes))

	encapKey, err := awskms.NewEncapsulatorMLKEM768(pubPEMBytes, "", nil)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(ciphertext))

	decapKey, err := awskms.NewDecapsulatorMLKEM768(*kmsURI, kmsClient)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)

	fmt.Printf("Decapsulated: %s\n", string(recoveredplaintext))
```

also see:

```bash
cd example/
go run awskms/main.go \
   --kmsURI="arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7" \
   --publicKey=certs/pub-ml-kem-768-public-awskms.pem
```

---


## PEM Key Conversion

The base interface allows for encapsulation/decapsulation and if you wanted a utility to convert the public key between PEM and go formats

This this library also comes with built in conversion utilites

- `GetEncapsulationKeyFromSubjectPublicKeyInfoPEM`:  converts a PEM bytes of `SubjectPublicKeyInfo` struct to the raw encapsulation key bytes

```golang
func GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(in []byte) ([]byte, asn1.ObjectIdentifier, error)
```

- `GetSubjectPublicKeyInfoPEMFromEncapsulationKey`:  converts encapsulation key bytes to  `SubjectPublicKeyInfo`  PEM bytes

```golang
func GetSubjectPublicKeyInfoPEMFromEncapsulationKey(in []byte, keyoid asn1.ObjectIdentifier) ([]byte, error)
```

```asn1
SubjectPublicKeyInfo ::= SEQUENCE {
    algorithm         AlgorithmIdentifier,
    subjectPublicKey  BIT STRING 
}

AlgorithmIdentifier ::= SEQUENCE {
    algorithm         OBJECT IDENTIFIER,
    parameters        ANY DEFINED BY algorithm OPTIONAL
}

PrivateKeyInfo ::= SEQUENCE {
  version                   Version,
  privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
  privateKey                PrivateKey,
  attributes                [0] IMPLICIT Attributes OPTIONAL
}

Version ::= INTEGER
PrivateKeyAlgorithmIdentifier ::= AlgorithmIdentifier
PrivateKey ::= OCTET STRING
Attributes ::= SET OF Attribute
```

