package gcpkms

import (
	"context"
	"crypto"
	"crypto/mlkem"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"

	"github.com/salrashid123/kmshpke"
)

type KMSDecapsulatorMLKEM768 struct {
	crypto.Decapsulator
	kMSURI       string // needed to sign
	kMSClient    *kms.KeyManagementClient
	encapsulator crypto.Encapsulator
}

func NewDecapsulatorMLKEM768(kmsURI string, kmsClient *kms.KeyManagementClient) (*KMSDecapsulatorMLKEM768, error) {
	var pukix kmshpke.SubjectPublicKeyInfo
	if kmsURI != "" && kmsClient != nil {
		ctx := context.Background()
		pk, err := kmsClient.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
			Name:            kmsURI,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC})
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: error getting KMS Public Key %v", err)
		}
		var alg asn1.ObjectIdentifier
		switch pk.Algorithm {
		case kmspb.CryptoKeyVersion_ML_KEM_768:
			alg = kmshpke.MLKEM768_OID
		default:
			return nil, fmt.Errorf("kms-hpke: error unsupported algorithm %s", pk.Algorithm)
		}

		pukix = kmshpke.SubjectPublicKeyInfo{
			Algorithm: pkix.AlgorithmIdentifier{
				Algorithm: alg,
			},
			PublicKey: asn1.BitString{
				Bytes:     pk.PublicKey.Data,
				BitLength: len(pk.PublicKey.Data) * 8,
			},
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
	resp, err := k.kMSClient.Decapsulate(ctx, &kmspb.DecapsulateRequest{
		Name:       k.kMSURI,
		Ciphertext: kemCipherText,
	})
	if err != nil {
		return nil, fmt.Errorf("kms-hpke: error decapsulating with KMS %v", err)
	}

	return resp.SharedSecret, nil
}

type KMSDecapsulatorMLKEM1024 struct {
	crypto.Decapsulator
	kMSURI       string // needed to sign
	kMSClient    *kms.KeyManagementClient
	encapsulator crypto.Encapsulator
}

func NewDecapsulatorMLKEM1024(kmsURI string, kmsClient *kms.KeyManagementClient) (*KMSDecapsulatorMLKEM1024, error) {
	var pukix kmshpke.SubjectPublicKeyInfo
	if kmsURI != "" && kmsClient != nil {
		ctx := context.Background()
		pk, err := kmsClient.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
			Name:            kmsURI,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC})
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: error getting KMS Public Key %v", err)
		}
		var alg asn1.ObjectIdentifier
		switch pk.Algorithm {
		case kmspb.CryptoKeyVersion_ML_KEM_1024:
			alg = kmshpke.MLKEM1024_OID
		default:
			return nil, fmt.Errorf("kms-hpke: error unsupported algorithm %s", pk.Algorithm)
		}

		pukix = kmshpke.SubjectPublicKeyInfo{
			Algorithm: pkix.AlgorithmIdentifier{
				Algorithm: alg,
			},
			PublicKey: asn1.BitString{
				Bytes:     pk.PublicKey.Data,
				BitLength: len(pk.PublicKey.Data) * 8,
			},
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

	resp, err := k.kMSClient.Decapsulate(ctx, &kmspb.DecapsulateRequest{
		Name:       k.kMSURI,
		Ciphertext: kemCipherText,
	})
	if err != nil {
		return nil, fmt.Errorf("kms-hpke: error decapsulating with KMS %v", err)
	}

	return resp.SharedSecret, nil
}

func NewEncapsulatorMLKEM768(publicKey []byte, kmsURI string, kmsClient *kms.KeyManagementClient) (*mlkem.EncapsulationKey768, error) {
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
		pk, err := kmsClient.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
			Name:            kmsURI,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC})
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: error getting KMS Public Key %v", err)
		}
		var alg asn1.ObjectIdentifier
		switch pk.Algorithm {
		case kmspb.CryptoKeyVersion_ML_KEM_768:
			alg = kmshpke.MLKEM768_OID
		default:
			return nil, fmt.Errorf("kms-hpke: error unsupported algorithm %s", pk.Algorithm)
		}

		pukix = kmshpke.SubjectPublicKeyInfo{
			Algorithm: pkix.AlgorithmIdentifier{
				Algorithm: alg,
			},
			PublicKey: asn1.BitString{
				Bytes:     pk.PublicKey.Data,
				BitLength: len(pk.PublicKey.Data) * 8,
			},
		}
	} else {
		return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
	}

	return mlkem.NewEncapsulationKey768(pukix.PublicKey.Bytes)

}

func NewEncapsulatorMLKEM1024(publicKey []byte, kmsURI string, kmsClient *kms.KeyManagementClient) (*mlkem.EncapsulationKey1024, error) {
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
		pk, err := kmsClient.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
			Name:            kmsURI,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC})
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: error getting KMS Public Key %v", err)
		}
		var alg asn1.ObjectIdentifier
		switch pk.Algorithm {
		case kmspb.CryptoKeyVersion_ML_KEM_1024:
			alg = kmshpke.MLKEM1024_OID
		default:
			return nil, fmt.Errorf("kms-hpke: error unsupported algorithm %s", pk.Algorithm)
		}

		pukix = kmshpke.SubjectPublicKeyInfo{
			Algorithm: pkix.AlgorithmIdentifier{
				Algorithm: alg,
			},
			PublicKey: asn1.BitString{
				Bytes:     pk.PublicKey.Data,
				BitLength: len(pk.PublicKey.Data) * 8,
			},
		}
	} else {
		return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
	}

	return mlkem.NewEncapsulationKey1024(pukix.PublicKey.Bytes)

}
