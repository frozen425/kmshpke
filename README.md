# Post Quantum Cryptography crypto/hpke Encryption wrapper for GCP and AWS KMS

This is a Go library that implements HPKE for KMS-based Post-Quantum Cryptography (PQC) keys backed by `ML-KEM` (`ML-KEM-768` and `ML-KEM-1024`).

You can use this library to perform Hybrid Public Key Encryption (HPKE) where the encapsulation key is ML-KEM and the non-exportable decapsulation private key resides inside a cloud KMS.

It uses the standard Go `1.26+` / `1.27.0` [`crypto/hpke`](https://pkg.go.dev/crypto/hpke) and [`crypto/mlkem`](https://pkg.go.dev/crypto/mlkem) packages.

Supported cloud KMS providers:

* Google Cloud KMS
* AWS KMS

>> NOTE: this library is not supported by Google

Also see:

* [NIST Post-Quantum Cryptography Project](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography)
* [crypto: post-quantum support roadmap](https://github.com/golang/go/issues/64537)
* Key Encapsulation [ML-KEM (NIST FIPS 203)](https://csrc.nist.gov/pubs/fips/203/final)
* [Internet X.509 Public Key Infrastructure - Algorithm Identifiers for the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)](https://datatracker.ietf.org/doc/rfc9881/)
* [Post-Quantum Cryptography (PQC) scratchpad](https://github.com/salrashid123/pqc_scratchpad)

Related projects:

- [AEAD encryption using Post Quantum Cryptography (ML-KEM)](https://github.com/salrashid123/go-pqc-wrapping)
   Uses HashiCorp's KMS Wrapper library and a protobuf format to save ciphertexts.

- [JSON Web Encryption (JWE) using Post Quantum Cryptography (ML-KEM)](https://github.com/salrashid123/jwe-pqc)
   Uses JSON/JWE formatting.

---

![images/key_exchange.png](images/key_exchange.png)

## Usage

Basic single-shot usage to encapsulate (encrypt) and decapsulate (decrypt) using Google Cloud KMS:

```golang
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
	kmsURI    = flag.String("kmsURI", "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1", "PrivateKey Key on KMS")
	publicKey = flag.String("publicKey", "certs/pub-ml-kem-768-public-gcpkms.pem", "Public Key")
)

	ctx := context.Background()

	// Read the PEM-encoded SubjectPublicKeyInfo ML-KEM public key
	pubPEMBytes, err := os.ReadFile(*publicKey)

	// Initialize a KMS client
	kmsClient, err := kms.NewKeyManagementClient(ctx)
	defer kmsClient.Close()

	// Create an encapsulation key offline from PEM
	encapKey, err := gcpkms.NewEncapsulatorMLKEM768(pubPEMBytes, "", nil)
	// Or fetch the KMS public key via API:
	// encapKey, err := gcpkms.NewEncapsulatorMLKEM768(nil, *kmsURI, kmsClient)
	// Or supply both to cross-verify the local PEM against the live KMS public key:
	// encapKey, err := gcpkms.NewEncapsulatorMLKEM768(pubPEMBytes, *kmsURI, kmsClient)

	// Encrypt with the PublicKey
	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(ciphertext))

	// Decrypt with the KMS-backed private key (supports optional gcpkms.WithContext / gcpkms.WithRPCTimeout)
	decapKey, err := gcpkms.NewDecapsulatorMLKEM768(*kmsURI, kmsClient)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)

	recoveredPlaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)

	fmt.Printf("Decapsulated: %s\n", string(recoveredPlaintext))
```

## GCP KMS

This library supports encapsulation and decapsulation using [GCP KMS ML-KEM](https://docs.cloud.google.com/kms/docs/key-encapsulation-mechanisms) (while [go-kms-wrapping](https://github.com/hashicorp/go-kms-wrapping) supports KMS, it does not yet natively target Go's `crypto/hpke` ML-KEM interfaces).

First, create a KMS key:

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
    --location global \
    --output-file /tmp/kem_pub.nist \
    --public-key-format nist-pqc
```

Extract the public key into PEM format:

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

For direct single-shot `hpke.Seal` / `hpke.Open`:

```golang
	ctx := context.Background()

	pubPEMBytes, err := os.ReadFile("pub-ml-kem-768-public-gcpkms.pem")

	kmsClient, err := kms.NewKeyManagementClient(ctx)
	defer kmsClient.Close()

	// Encrypt
	encapKey, err := gcpkms.NewEncapsulatorMLKEM768(pubPEMBytes, "", nil)
	// Or cross-verify PEM against KMS:
	// encapKey, err := gcpkms.NewEncapsulatorMLKEM768(pubPEMBytes, *kmsURI, kmsClient)

	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(ciphertext))

	// Decrypt
	decapKey, err := gcpkms.NewDecapsulatorMLKEM768(*kmsURI, kmsClient)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)

	recoveredPlaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)

	fmt.Printf("Decapsulated: %s\n", string(recoveredPlaintext))
```

For streaming `Sender` / `Recipient` contexts (note that `Sender.Seal` and `Recipient.Open` take per-message AEAD associated data `aad` as their first parameter, distinct from KeySchedule `info`):

```golang
	pubPEMBytes, err := os.ReadFile("pub-ml-kem-768-public-gcpkms.pem")

	kmsClient, err := kms.NewKeyManagementClient(ctx)
	defer kmsClient.Close()

	encapKey, err := gcpkms.NewEncapsulatorMLKEM768(pubPEMBytes, "", nil)
	hpkePub, err := hpke.NewMLKEMPublicKey(encapKey)

	decapKey, err := gcpkms.NewDecapsulatorMLKEM768(*kmsURI, kmsClient)
	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")
	aad := []byte("my-message-aad")

	enc, sender, err := hpke.NewSender(hpkePub, kdf, aead, info)

	sciphertext, err := sender.Seal(aad, []byte("secret message"))

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(sciphertext))

	recipient, err := hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)

	cplaintext, err := recipient.Open(aad, sciphertext)

	fmt.Printf("Decapsulated: %s\n", string(cplaintext))
```

The KMS URI format is `projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1`.

To run the example using Application Default Credentials:

```bash
cd example/
go run gcpkms/main.go \
   --kmsURI="projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1" \
   --publicKey=certs/pub-ml-kem-768-public-gcpkms.pem
```

## AWS KMS

This library also supports encapsulation and decapsulation using [AWS KMS ML-KEM](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html).

First, create an ML-KEM KMS key and specify `--kmsURI` as the key ARN (or key ID / alias):

```bash
export AWS_ACCESS_KEY_ID=AKIA-redacted
export AWS_SECRET_ACCESS_KEY=redacted
export AWS_REGION="us-east-2"

$ aws kms describe-key --region=us-east-2 --key-id="44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"
{
    "KeyMetadata": {
        "AWSAccountId": "123456789012",
        "KeyId": "44bf6a95-1106-42bc-b6d8-fe1fc724c3f7",
        "Arn": "arn:aws:kms:us-east-2:123456789012:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7",
        "CreationDate": "2026-12-03T16:14:19.401000-05:00",
        "Enabled": true,
        "Description": "",
        "KeyUsage": "ENCAPSULATE_DECAPSULATE",
        "KeyState": "Enabled",
        "Origin": "AWS_KMS",
        "KeyManager": "CUSTOMER",
        "CustomerMasterKeySpec": "ML_KEM_768",
        "KeySpec": "ML_KEM_768"
    }
}

### acquire the public PEM formatted key:
# aws kms get-public-key --region=us-east-2 --key-id="44bf6a95-1106-42bc-b6d8-fe1fc724c3f7" --output text --query PublicKey > /tmp/PublicKey.b64
# openssl enc -d -base64 -A -in /tmp/PublicKey.b64 -out /tmp/PublicKey.der
# openssl pkey -inform DER -pubin -in /tmp/PublicKey.der -outform PEM -out certs/pub-ml-kem-768-public-awskms.pem
```

The ARN format is `"arn:aws:kms:us-east-2:123456789012:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"`.

Example usage:

```golang
import (
	"context"
	"crypto/hpke"
	"encoding/base64"
	"flag"
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awskms "github.com/salrashid123/kmshpke/awskms"
)

var (
	kmsURI    = flag.String("kmsURI", "arn:aws:kms:us-east-2:123456789012:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7", "PrivateKey Key on KMS")
	publicKey = flag.String("publicKey", "certs/pub-ml-kem-768-public-awskms.pem", "Public Key")
)

func main() {
	flag.Parse()

	cfg, err := config.LoadDefaultConfig(context.Background())
	kmsClient := kms.NewFromConfig(cfg)

	pubPEMBytes, err := os.ReadFile(*publicKey)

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

	recoveredPlaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)

	fmt.Printf("Decapsulated: %s\n", string(recoveredPlaintext))
}
```

To run the AWS example:

```bash
cd example/
go run awskms/main.go \
   --kmsURI="arn:aws:kms:us-east-2:123456789012:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7" \
   --publicKey=certs/pub-ml-kem-768-public-awskms.pem
```

---

## PEM Key Conversion

The root `kmshpke` package provides canonical RFC 9881 / FIPS 203 conversion helpers between X.509 `SubjectPublicKeyInfo` PEM/DER and raw ML-KEM encapsulation keys:

- `GetEncapsulationKeyFromSubjectPublicKeyInfoPEM`: validates and converts `SubjectPublicKeyInfo` PEM bytes to raw ML-KEM encapsulation key bytes and algorithm OID.

```golang
func GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(in []byte) ([]byte, asn1.ObjectIdentifier, error)
```

- `GetSubjectPublicKeyInfoPEMFromEncapsulationKey`: validates raw ML-KEM encapsulation key bytes (including the NIST FIPS 203 Section 7.2 modulus check) and converts them to canonical `SubjectPublicKeyInfo` PEM bytes.

```golang
func GetSubjectPublicKeyInfoPEMFromEncapsulationKey(in []byte, keyoid asn1.ObjectIdentifier) ([]byte, error)
```

- Typed SPKI PEM/DER parsers (`ParseEncapsulationKey768FromSPKIPEM`, `ParseEncapsulationKey1024FromSPKIPEM`, `ParseEncapsulationKey768FromSPKIDER`, `ParseEncapsulationKey1024FromSPKIDER`).

```asn1
SubjectPublicKeyInfo ::= SEQUENCE {
    algorithm         AlgorithmIdentifier,
    subjectPublicKey  BIT STRING
}

AlgorithmIdentifier ::= SEQUENCE {
    algorithm         OBJECT IDENTIFIER
    -- parameters MUST be absent for id-alg-ml-kem-768 and id-alg-ml-kem-1024 (RFC 9881)
}
```

---

## Fuzzing and Soak Testing

This repository includes six hermetic Go native `testing.F` fuzz targets covering RFC 7468 / RFC 9881 SPKI PEM/DER parsing, NIST FIPS 203 ML-KEM-768 and ML-KEM-1024 encapsulation/decapsulation (including `crypto/mlkem/mlkemtest` derandomized KATs and implicit rejection), single-shot/streaming/hybrid `crypto/hpke`, AWS KMS alias-pinning and metadata boundaries, and Google Cloud KMS Castagnoli CRC32C and resource-name integrity boundaries:

* `kmshpke`: `FuzzParseSPKIPEM`, `FuzzParseSPKIDER`
* `kmshpke/awskms`: `FuzzAWSKMSHPKERoundTripAndTamper`, `FuzzAWSKMSPublicKeyAndConfigBoundary`
* `kmshpke/gcpkms`: `FuzzGCPKMSHPKERoundTripAndCRC32C`, `FuzzGCPKMSPublicKeyAndCRC32CBoundary`

Use `scripts/fuzz-soak.sh` to run pre-fuzz `-race` seed checks followed by configurable soak durations across all modules offline (no cloud credentials required):

```bash
# List all discovered fuzz targets
./scripts/fuzz-soak.sh --list

# Quick developer smoke soak (5s per target, ~30s total)
./scripts/fuzz-soak.sh --profile smoke

# Extended pre-release soak (5m per target, ~30m total)
./scripts/fuzz-soak.sh --profile deep

# Custom soak duration or fixed iteration count scoped to one module or target
./scripts/fuzz-soak.sh --module gcpkms --fuzztime 45s
./scripts/fuzz-soak.sh --target FuzzAWSKMSHPKERoundTripAndTamper --fuzztime 50000x
```

