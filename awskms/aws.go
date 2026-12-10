package gcpkms

import (
	"context"
	"crypto"
	"crypto/mlkem"
	"encoding/asn1"
	"encoding/pem"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/salrashid123/kmshpke"
)

type KMSDecapsulatorMLKEM768 struct {
	crypto.Decapsulator
	kMSURI       string // needed to sign
	kMSClient    *kms.Client
	encapsulator crypto.Encapsulator
}

func NewDecapsulatorMLKEM768(kmsURI string, kmsClient *kms.Client) (*KMSDecapsulatorMLKEM768, error) {
	var pukix kmshpke.SubjectPublicKeyInfo
	if kmsURI != "" && kmsClient != nil {
		ctx := context.Background()
		pk, err := kmsClient.GetPublicKey(ctx, &kms.GetPublicKeyInput{
			KeyId: &kmsURI,
		})
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error getting KMS Public Key %v", err)
		}
		_, err = asn1.Unmarshal(pk.PublicKey, &pukix)
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error unmarshalling subjectPublcKeyInfo %v", err)
		}
	} else {
		return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
	}

	e, err := mlkem.NewEncapsulationKey768(pukix.PublicKey.Bytes)
	if err != nil {
		return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
	}

	return &KMSDecapsulatorMLKEM768{
		kMSURI:       kmsURI,
		kMSClient:    kmsClient,
		encapsulator: e,
	}, nil
}

func (k *KMSDecapsulatorMLKEM768) Encapsulator() crypto.Encapsulator {
	return k.encapsulator
}

func (k *KMSDecapsulatorMLKEM768) Decapsulate(kemCipherText []byte) ([]byte, error) {
	if k.kMSURI == "" || k.kMSClient == nil {
		return nil, fmt.Errorf("kms-hpke: KMSURI and KMS Client must be set for Decapsulate")
	}

	ctx := context.Background()

	resp, err := k.kMSClient.Decapsulate(ctx, &kms.DecapsulateInput{
		KeyId:                      &k.kMSURI,
		SharedSecretCiphertextBlob: kemCipherText,
		EncapsulationAlgorithm:     types.EncapsulationAlgorithmSpecMlKem,
	})
	if err != nil {
		return nil, fmt.Errorf("kms-hpke: error decapsulating with KMS %v", err)
	}

	return resp.SharedSecret, nil
}

type KMSDecapsulatorMLKEM1024 struct {
	crypto.Decapsulator
	kMSURI       string // needed to sign
	kMSClient    *kms.Client
	encapsulator crypto.Encapsulator
}

func NewDecapsulatorMLKEM1024(kmsURI string, kmsClient *kms.Client) (*KMSDecapsulatorMLKEM1024, error) {
	var pukix kmshpke.SubjectPublicKeyInfo
	if kmsURI != "" && kmsClient != nil {
		ctx := context.Background()

		pk, err := kmsClient.GetPublicKey(ctx, &kms.GetPublicKeyInput{
			KeyId: &kmsURI,
		})
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error getting KMS Public Key %v", err)
		}
		_, err = asn1.Unmarshal(pk.PublicKey, &pukix)
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error unmarshalling subjectPublcKeyInfo %v", err)
		}
	} else {
		return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
	}

	e, err := mlkem.NewEncapsulationKey1024(pukix.PublicKey.Bytes)
	if err != nil {
		return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
	}

	return &KMSDecapsulatorMLKEM1024{
		kMSURI:       kmsURI,
		kMSClient:    kmsClient,
		encapsulator: e,
	}, nil
}

func (k *KMSDecapsulatorMLKEM1024) Encapsulator() crypto.Encapsulator {
	return k.encapsulator
}

func (k *KMSDecapsulatorMLKEM1024) Decapsulate(kemCipherText []byte) ([]byte, error) {
	if k.kMSURI == "" || k.kMSClient == nil {
		return nil, fmt.Errorf("kms-hpke: KMSURI and KMS Client must be set for Decapsulate")
	}

	ctx := context.Background()

	resp, err := k.kMSClient.Decapsulate(ctx, &kms.DecapsulateInput{
		KeyId:                      &k.kMSURI,
		SharedSecretCiphertextBlob: kemCipherText,
		EncapsulationAlgorithm:     types.EncapsulationAlgorithmSpecMlKem,
	})
	if err != nil {
		return nil, fmt.Errorf("kms-hpke: error decapsulating with KMS %v", err)
	}

	return resp.SharedSecret, nil
}

func NewEncapsulatorMLKEM768(publicKey []byte, kmsURI string, kmsClient *kms.Client) (*mlkem.EncapsulationKey768, error) {
	var pukix kmshpke.SubjectPublicKeyInfo
	if publicKey != nil {
		pubPEMblock, rest := pem.Decode(publicKey)
		if len(rest) != 0 {
			return nil, fmt.Errorf("kms-hpke: error decoding provided as PEM")
		}

		if rest, err := asn1.Unmarshal(pubPEMblock.Bytes, &pukix); err != nil {
			return nil, fmt.Errorf("kms-hpke: error unmarshaling public PEM to asn1: %w", err)
		} else if len(rest) != 0 {
			return nil, fmt.Errorf("kms-hpke: error unmarshaling publicKey PEM; rest not null")
		}
	} else if kmsURI != "" && kmsClient != nil {
		ctx := context.Background()

		pk, err := kmsClient.GetPublicKey(ctx, &kms.GetPublicKeyInput{
			KeyId: &kmsURI,
		})
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error getting KMS Public Key %v", err)
		}
		_, err = asn1.Unmarshal(pk.PublicKey, &pukix)
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error unmarshalling subjectPublcKeyInfo %v", err)
		}
	} else {
		return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
	}

	return mlkem.NewEncapsulationKey768(pukix.PublicKey.Bytes)

}

func NewEncapsulatorMLKEM1024(publicKey []byte, kmsURI string, kmsClient *kms.Client) (*mlkem.EncapsulationKey1024, error) {
	var pukix kmshpke.SubjectPublicKeyInfo
	if publicKey != nil {
		pubPEMblock, rest := pem.Decode(publicKey)
		if len(rest) != 0 {
			return nil, fmt.Errorf("kms-hpke: error decoding provided as PEM")
		}

		if rest, err := asn1.Unmarshal(pubPEMblock.Bytes, &pukix); err != nil {
			return nil, fmt.Errorf("kms-hpke: error unmarshaling public PEM to asn1: %w", err)
		} else if len(rest) != 0 {
			return nil, fmt.Errorf("kms-hpke: error unmarshaling publicKey PEM; rest not null")
		}
	} else if kmsURI != "" && kmsClient != nil {
		ctx := context.Background()

		pk, err := kmsClient.GetPublicKey(ctx, &kms.GetPublicKeyInput{
			KeyId: &kmsURI,
		})
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error getting KMS Public Key %v", err)
		}
		_, err = asn1.Unmarshal(pk.PublicKey, &pukix)
		if err != nil {
			return nil, fmt.Errorf("go-pqc-wrapping: error unmarshalling subjectPublcKeyInfo %v", err)
		}
	} else {
		return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
	}

	return mlkem.NewEncapsulationKey1024(pukix.PublicKey.Bytes)

}
