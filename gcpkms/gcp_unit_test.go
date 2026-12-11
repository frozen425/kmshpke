package gcpkms

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/googleapis/gax-go/v2"
	"github.com/salrashid123/kmshpke"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type fakeGCPKeyEntry struct {
	name    string
	alg     kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
	rawPub  []byte
	decapFn func(ct []byte) ([]byte, error)
}

type fakeGCPKMSClient struct {
	mu               sync.Mutex
	keys             map[string]*fakeGCPKeyEntry
	getPublicCalls   int
	decapsulateCalls int

	overrideGetPub func(ctx context.Context, req *kmspb.GetPublicKeyRequest) (*kmspb.PublicKey, error)
	overrideDecap  func(ctx context.Context, req *kmspb.DecapsulateRequest) (*kmspb.DecapsulateResponse, error)
}

func newFakeGCPKMSClient(t *testing.T) (*fakeGCPKMSClient, string, []byte, string, []byte) {
	t.Helper()

	dk768, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("GenerateKey768: %v", err)
	}
	raw768 := dk768.EncapsulationKey().Bytes()
	pem768, err := kmshpke.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(raw768, kmshpke.MLKEM768_OID)
	if err != nil {
		t.Fatalf("encode 768 PEM: %v", err)
	}

	dk1024, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatalf("GenerateKey1024: %v", err)
	}
	raw1024 := dk1024.EncapsulationKey().Bytes()
	pem1024, err := kmshpke.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(raw1024, kmshpke.MLKEM1024_OID)
	if err != nil {
		t.Fatalf("encode 1024 PEM: %v", err)
	}

	uri768 := "projects/test-proj/locations/global/keyRings/kr/cryptoKeys/k768/cryptoKeyVersions/1"
	uri1024 := "projects/test-proj/locations/global/keyRings/kr/cryptoKeys/k1024/cryptoKeyVersions/1"

	c := &fakeGCPKMSClient{
		keys: map[string]*fakeGCPKeyEntry{
			uri768: {
				name:    uri768,
				alg:     kmspb.CryptoKeyVersion_ML_KEM_768,
				rawPub:  raw768,
				decapFn: dk768.Decapsulate,
			},
			uri1024: {
				name:    uri1024,
				alg:     kmspb.CryptoKeyVersion_ML_KEM_1024,
				rawPub:  raw1024,
				decapFn: dk1024.Decapsulate,
			},
		},
	}
	return c, uri768, pem768, uri1024, pem1024
}

func (f *fakeGCPKMSClient) GetPublicKey(ctx context.Context, req *kmspb.GetPublicKeyRequest, _ ...gax.CallOption) (*kmspb.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.getPublicCalls++
	override := f.overrideGetPub
	f.mu.Unlock()

	if override != nil {
		return override(ctx, req)
	}

	f.mu.Lock()
	entry, ok := f.keys[req.Name]
	f.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("key not found: %s", req.Name)
	}

	raw := bytes.Clone(entry.rawPub)
	return &kmspb.PublicKey{
		Name:            entry.name,
		Algorithm:       entry.alg,
		PublicKeyFormat: req.PublicKeyFormat,
		PublicKey: &kmspb.ChecksummedData{
			Data:           raw,
			Crc32CChecksum: wrapperspb.Int64(crc32cChecksum(raw)),
		},
	}, nil
}

func (f *fakeGCPKMSClient) Decapsulate(ctx context.Context, req *kmspb.DecapsulateRequest, _ ...gax.CallOption) (*kmspb.DecapsulateResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.decapsulateCalls++
	override := f.overrideDecap
	f.mu.Unlock()

	if override != nil {
		return override(ctx, req)
	}

	if req.CiphertextCrc32C == nil || req.CiphertextCrc32C.Value != crc32cChecksum(req.Ciphertext) {
		return nil, fmt.Errorf("request CiphertextCrc32C missing or mismatched")
	}

	f.mu.Lock()
	entry, ok := f.keys[req.Name]
	f.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("key not found: %s", req.Name)
	}

	ss, err := entry.decapFn(req.Ciphertext)
	if err != nil {
		return nil, err
	}
	ssCRC := crc32cChecksum(ss)
	return &kmspb.DecapsulateResponse{
		Name:                     entry.name,
		SharedSecret:             ss,
		SharedSecretCrc32C:       &ssCRC,
		VerifiedCiphertextCrc32C: true,
	}, nil
}

func TestHermeticGCPEndToEndHPKE768And1024(t *testing.T) {
	t.Parallel()

	client, uri768, pem768, uri1024, pem1024 := newFakeGCPKMSClient(t)

	for _, mode := range []string{"offline_pem", "remote_kms", "dual_cross_verified"} {
		t.Run("MLKEM768_"+mode, func(t *testing.T) {
			var (
				ek  *mlkem.EncapsulationKey768
				err error
			)
			switch mode {
			case "offline_pem":
				ek, err = NewEncapsulatorMLKEM768(pem768, "", nil)
			case "remote_kms":
				ek, err = NewEncapsulatorMLKEM768(nil, uri768, client)
			case "dual_cross_verified":
				ek, err = NewEncapsulatorMLKEM768(pem768, uri768, client)
			}
			if err != nil {
				t.Fatalf("NewEncapsulatorMLKEM768(%s): %v", mode, err)
			}

			hpkePub, err := hpke.NewMLKEMPublicKey(ek)
			if err != nil {
				t.Fatalf("NewMLKEMPublicKey: %v", err)
			}
			decap, err := NewDecapsulatorMLKEM768(uri768, client)
			if err != nil {
				t.Fatalf("NewDecapsulatorMLKEM768: %v", err)
			}
			hpkePriv, err := hpke.NewMLKEMPrivateKey(decap)
			if err != nil {
				t.Fatalf("NewMLKEMPrivateKey: %v", err)
			}

			info := []byte("gcp-hpke-768-info")
			pt := []byte("confidential-gcp-768-payload")
			ct, err := hpke.Seal(hpkePub, hpke.HKDFSHA256(), hpke.AES256GCM(), info, pt)
			if err != nil {
				t.Fatalf("hpke.Seal: %v", err)
			}
			got, err := hpke.Open(hpkePriv, hpke.HKDFSHA256(), hpke.AES256GCM(), info, ct)
			if err != nil {
				t.Fatalf("hpke.Open: %v", err)
			}
			if !bytes.Equal(got, pt) {
				t.Fatalf("plaintext mismatch")
			}

			// Streaming Sender/Recipient with distinct aad.
			enc, sender, err := hpke.NewSender(hpkePub, hpke.HKDFSHA256(), hpke.AES128GCM(), info)
			if err != nil {
				t.Fatalf("NewSender: %v", err)
			}
			recipient, err := hpke.NewRecipient(enc, hpkePriv, hpke.HKDFSHA256(), hpke.AES128GCM(), info)
			if err != nil {
				t.Fatalf("NewRecipient: %v", err)
			}
			for seq := 0; seq < 3; seq++ {
				aad := []byte(fmt.Sprintf("gcp-aad-%d", seq))
				msg := []byte(fmt.Sprintf("gcp-msg-%d", seq))
				sct, err := sender.Seal(aad, msg)
				if err != nil {
					t.Fatalf("sender.Seal: %v", err)
				}
				decMsg, err := recipient.Open(aad, sct)
				if err != nil {
					t.Fatalf("recipient.Open: %v", err)
				}
				if !bytes.Equal(decMsg, msg) {
					t.Fatalf("streaming message %d mismatch", seq)
				}
			}

			// Hybrid MLKEM768-P256 compatibility proof.
			p256Priv, err := ecdh.P256().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("P256 GenerateKey: %v", err)
			}
			hybPub, err := hpke.NewHybridPublicKey(ek, p256Priv.PublicKey())
			if err != nil {
				t.Fatalf("NewHybridPublicKey: %v", err)
			}
			hybPriv, err := hpke.NewHybridPrivateKey(decap, p256Priv)
			if err != nil {
				t.Fatalf("NewHybridPrivateKey: %v", err)
			}
			hct, err := hpke.Seal(hybPub, hpke.HKDFSHA256(), hpke.AES256GCM(), info, pt)
			if err != nil {
				t.Fatalf("hybrid Seal: %v", err)
			}
			hgot, err := hpke.Open(hybPriv, hpke.HKDFSHA256(), hpke.AES256GCM(), info, hct)
			if err != nil {
				t.Fatalf("hybrid Open: %v", err)
			}
			if !bytes.Equal(hgot, pt) {
				t.Fatalf("hybrid plaintext mismatch")
			}
		})
	}

	for _, mode := range []string{"offline_pem", "remote_kms", "dual_cross_verified"} {
		t.Run("MLKEM1024_"+mode, func(t *testing.T) {
			var (
				ek  *mlkem.EncapsulationKey1024
				err error
			)
			switch mode {
			case "offline_pem":
				ek, err = NewEncapsulatorMLKEM1024(pem1024, "", nil)
			case "remote_kms":
				ek, err = NewEncapsulatorMLKEM1024(nil, uri1024, client)
			case "dual_cross_verified":
				ek, err = NewEncapsulatorMLKEM1024(pem1024, uri1024, client)
			}
			if err != nil {
				t.Fatalf("NewEncapsulatorMLKEM1024(%s): %v", mode, err)
			}

			hpkePub, err := hpke.NewMLKEMPublicKey(ek)
			if err != nil {
				t.Fatalf("NewMLKEMPublicKey(1024): %v", err)
			}
			decap, err := NewDecapsulatorMLKEM1024(uri1024, client)
			if err != nil {
				t.Fatalf("NewDecapsulatorMLKEM1024: %v", err)
			}
			hpkePriv, err := hpke.NewMLKEMPrivateKey(decap)
			if err != nil {
				t.Fatalf("NewMLKEMPrivateKey(1024): %v", err)
			}

			info := []byte("gcp-hpke-1024-info")
			pt := []byte("confidential-gcp-1024-payload")
			enc, sender, err := hpke.NewSender(hpkePub, hpke.HKDFSHA512(), hpke.AES256GCM(), info)
			if err != nil {
				t.Fatalf("NewSender(1024): %v", err)
			}
			recipient, err := hpke.NewRecipient(enc, hpkePriv, hpke.HKDFSHA512(), hpke.AES256GCM(), info)
			if err != nil {
				t.Fatalf("NewRecipient(1024): %v", err)
			}
			aad := []byte("aad-1024")
			sct, err := sender.Seal(aad, pt)
			if err != nil {
				t.Fatalf("sender.Seal(1024): %v", err)
			}
			got, err := recipient.Open(aad, sct)
			if err != nil {
				t.Fatalf("recipient.Open(1024): %v", err)
			}
			if !bytes.Equal(got, pt) {
				t.Fatalf("1024 streaming plaintext mismatch")
			}
		})
	}
}

func TestGCPNegativeIntegrityAndCRC32CFaultInjection(t *testing.T) {
	t.Parallel()

	client, uri768, pem768, uri1024, pem1024 := newFakeGCPKMSClient(t)

	// 1. Structural reflection gate: zero exported fields on decapsulator structs ([HIGH-03]).
	for _, typ := range []reflect.Type{
		reflect.TypeFor[KMSDecapsulatorMLKEM768](),
		reflect.TypeFor[KMSDecapsulatorMLKEM1024](),
	} {
		for i := 0; i < typ.NumField(); i++ {
			if typ.Field(i).IsExported() {
				t.Fatalf("%s must not expose exported field %s", typ.Name(), typ.Field(i).Name)
			}
		}
	}

	// Nil and zero-value receiver safety ([HIGH-03]).
	var nilDecap *KMSDecapsulatorMLKEM768
	if nilDecap.Encapsulator() != nil {
		t.Fatalf("expected nil receiver Encapsulator() to return nil")
	}
	if _, err := nilDecap.Decapsulate(make([]byte, mlkem.CiphertextSize768)); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig on nil receiver, got %v", err)
	}
	var zeroDecap KMSDecapsulatorMLKEM1024
	if zeroDecap.Encapsulator() != nil {
		t.Fatalf("expected zero-value Encapsulator() to return nil")
	}
	if _, err := zeroDecap.Decapsulate(make([]byte, mlkem.CiphertextSize1024)); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig on zero-value receiver, got %v", err)
	}

	// 2. Empty PEM slice & typed-nil *kms.KeyManagementClient ([CRIT-02], [HIGH-02]).
	if _, err := NewEncapsulatorMLKEM768([]byte{}, uri768, client); !errors.Is(err, kmshpke.ErrInvalidSPKI) {
		t.Fatalf("expected ErrInvalidSPKI on empty PEM slice, got %v", err)
	}
	if _, err := NewEncapsulatorMLKEM1024([]byte{}, uri1024, client); !errors.Is(err, kmshpke.ErrInvalidSPKI) {
		t.Fatalf("expected ErrInvalidSPKI on empty PEM slice (1024), got %v", err)
	}

	var typedNilClient *kms.KeyManagementClient
	if _, err := NewDecapsulatorMLKEM768(uri768, typedNilClient); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig on typed-nil *kms.KeyManagementClient, got %v", err)
	}
	if _, err := NewEncapsulatorMLKEM768(nil, uri768, typedNilClient); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig on typed-nil client in NewEncapsulator, got %v", err)
	}

	// 3. Cross-algorithm OID confusion & dual PEM/KMS key mismatch ([CRIT-01], [HIGH-04]).
	if _, err := NewEncapsulatorMLKEM768(pem1024, "", nil); !errors.Is(err, kmshpke.ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm for 1024 PEM on 768 constructor, got %v", err)
	}
	if _, err := NewEncapsulatorMLKEM1024(pem768, "", nil); !errors.Is(err, kmshpke.ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm for 768 PEM on 1024 constructor, got %v", err)
	}
	if _, err := NewDecapsulatorMLKEM768(uri1024, client); !errors.Is(err, kmshpke.ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm for 1024 KMS key on 768 decapsulator, got %v", err)
	}
	if _, err := NewDecapsulatorMLKEM1024(uri768, client); !errors.Is(err, kmshpke.ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm for 768 KMS key on 1024 decapsulator, got %v", err)
	}

	otherDK768, _ := mlkem.GenerateKey768()
	otherPEM768, _ := kmshpke.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(otherDK768.EncapsulationKey().Bytes(), kmshpke.MLKEM768_OID)
	if _, err := NewEncapsulatorMLKEM768(otherPEM768, uri768, client); !errors.Is(err, kmshpke.ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch when PEM != KMS key, got %v", err)
	}
	if _, err := NewEncapsulatorMLKEM768(pem768, uri768, nil); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig when kmsURI set without kmsClient, got %v", err)
	}
	if _, err := NewEncapsulatorMLKEM768(pem768, "   ", nil); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig on whitespace-only kmsURI, got %v", err)
	}

	// 4. Local ciphertext size gate blocks outbound KMS calls via hpke.NewRecipient ([CRIT-04]).
	decap1024, err := NewDecapsulatorMLKEM1024(uri1024, client)
	if err != nil {
		t.Fatalf("NewDecapsulatorMLKEM1024: %v", err)
	}
	hpkePriv1024, err := hpke.NewMLKEMPrivateKey(decap1024)
	if err != nil {
		t.Fatalf("NewMLKEMPrivateKey: %v", err)
	}
	beforeCalls := client.decapsulateCalls
	for _, badLen := range []int{0, 64, mlkem.CiphertextSize1024 - 1, mlkem.CiphertextSize1024 + 1, 128 * 1024} {
		_, err := hpke.NewRecipient(make([]byte, badLen), hpkePriv1024, hpke.HKDFSHA512(), hpke.AES256GCM(), nil)
		if !errors.Is(err, kmshpke.ErrInvalidCiphertextSize) {
			t.Fatalf("len=%d: expected ErrInvalidCiphertextSize, got %v", badLen, err)
		}
	}
	if client.decapsulateCalls != beforeCalls {
		t.Fatalf("expected 0 outbound GCP Decapsulate RPCs on invalid ciphertext sizes, got %d", client.decapsulateCalls-beforeCalls)
	}

	// 5. GCP KMS GetPublicKey CRC32C, nil PublicKey, Name, Format, and FIPS 203 modulus fault injection ([CRIT-02], [CRIT-04], [MED-02]).
	faultClient, _, _, _, _ := newFakeGCPKMSClient(t)
	raw768 := bytes.Clone(client.keys[uri768].rawPub)

	// Nil pk.PublicKey (must NOT panic!)
	faultClient.overrideGetPub = func(context.Context, *kmspb.GetPublicKeyRequest) (*kmspb.PublicKey, error) {
		return &kmspb.PublicKey{
			Name:            uri768,
			Algorithm:       kmspb.CryptoKeyVersion_ML_KEM_768,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
			PublicKey:       nil,
		}, nil
	}
	if _, err := NewDecapsulatorMLKEM768(uri768, faultClient); !errors.Is(err, kmshpke.ErrIntegrityCheckFailed) {
		t.Fatalf("expected ErrIntegrityCheckFailed on nil PublicKey field, got %v", err)
	}

	// Confused-deputy Name mismatch
	faultClient.overrideGetPub = func(context.Context, *kmspb.GetPublicKeyRequest) (*kmspb.PublicKey, error) {
		return &kmspb.PublicKey{
			Name:            uri1024,
			Algorithm:       kmspb.CryptoKeyVersion_ML_KEM_768,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
			PublicKey: &kmspb.ChecksummedData{
				Data:           raw768,
				Crc32CChecksum: wrapperspb.Int64(crc32cChecksum(raw768)),
			},
		}, nil
	}
	if _, err := NewDecapsulatorMLKEM768(uri768, faultClient); !errors.Is(err, kmshpke.ErrIntegrityCheckFailed) {
		t.Fatalf("expected ErrIntegrityCheckFailed on GetPublicKey Name mismatch, got %v", err)
	}

	// Corrupted PublicKey CRC32C (1-bit flip in Data)
	corruptedPub := bytes.Clone(raw768)
	corruptedPub[0] ^= 0x01
	faultClient.overrideGetPub = func(context.Context, *kmspb.GetPublicKeyRequest) (*kmspb.PublicKey, error) {
		return &kmspb.PublicKey{
			Name:            uri768,
			Algorithm:       kmspb.CryptoKeyVersion_ML_KEM_768,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
			PublicKey: &kmspb.ChecksummedData{
				Data:           corruptedPub,
				Crc32CChecksum: wrapperspb.Int64(crc32cChecksum(raw768)),
			},
		}, nil
	}
	if _, err := NewDecapsulatorMLKEM768(uri768, faultClient); !errors.Is(err, kmshpke.ErrIntegrityCheckFailed) {
		t.Fatalf("expected ErrIntegrityCheckFailed on GetPublicKey CRC32C mismatch, got %v", err)
	}

	// Unreduced FIPS 203 key returned with valid CRC32C -> must report ErrInvalidSPKI, NOT "both public and private key cannot be nil" ([MED-02])!
	badModulus := bytes.Repeat([]byte{0xFF}, mlkem.EncapsulationKeySize768)
	faultClient.overrideGetPub = func(context.Context, *kmspb.GetPublicKeyRequest) (*kmspb.PublicKey, error) {
		return &kmspb.PublicKey{
			Name:            uri768,
			Algorithm:       kmspb.CryptoKeyVersion_ML_KEM_768,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
			PublicKey: &kmspb.ChecksummedData{
				Data:           badModulus,
				Crc32CChecksum: wrapperspb.Int64(crc32cChecksum(badModulus)),
			},
		}, nil
	}
	if _, err := NewDecapsulatorMLKEM768(uri768, faultClient); !errors.Is(err, kmshpke.ErrInvalidSPKI) {
		t.Fatalf("expected ErrInvalidSPKI on unreduced FIPS 203 KMS key, got %v", err)
	}

	// 6. GCP KMS Decapsulate CRC32C, VerifiedCiphertextCrc32C, Name, and 32-byte SharedSecret fault injection ([CRIT-04]).
	faultClient.overrideGetPub = nil
	faultDecap, err := NewDecapsulatorMLKEM768(uri768, faultClient)
	if err != nil {
		t.Fatalf("NewDecapsulatorMLKEM768: %v", err)
	}

	validSS := bytes.Repeat([]byte{0x42}, mlkem.SharedKeySize)
	validSSCRC := crc32cChecksum(validSS)

	// VerifiedCiphertextCrc32C == false
	faultClient.overrideDecap = func(context.Context, *kmspb.DecapsulateRequest) (*kmspb.DecapsulateResponse, error) {
		return &kmspb.DecapsulateResponse{
			Name:                     uri768,
			SharedSecret:             validSS,
			SharedSecretCrc32C:       &validSSCRC,
			VerifiedCiphertextCrc32C: false,
		}, nil
	}
	if _, err := faultDecap.Decapsulate(make([]byte, mlkem.CiphertextSize768)); !errors.Is(err, kmshpke.ErrIntegrityCheckFailed) {
		t.Fatalf("expected ErrIntegrityCheckFailed when VerifiedCiphertextCrc32C is false, got %v", err)
	}

	// SharedSecret 1-bit flip against SharedSecretCrc32C
	flippedSS := bytes.Clone(validSS)
	flippedSS[15] ^= 0x80
	faultClient.overrideDecap = func(context.Context, *kmspb.DecapsulateRequest) (*kmspb.DecapsulateResponse, error) {
		return &kmspb.DecapsulateResponse{
			Name:                     uri768,
			SharedSecret:             flippedSS,
			SharedSecretCrc32C:       &validSSCRC,
			VerifiedCiphertextCrc32C: true,
		}, nil
	}
	if _, err := faultDecap.Decapsulate(make([]byte, mlkem.CiphertextSize768)); !errors.Is(err, kmshpke.ErrIntegrityCheckFailed) {
		t.Fatalf("expected ErrIntegrityCheckFailed on SharedSecret CRC32C mismatch, got %v", err)
	}

	// Confused-deputy Decapsulate Name mismatch
	faultClient.overrideDecap = func(context.Context, *kmspb.DecapsulateRequest) (*kmspb.DecapsulateResponse, error) {
		return &kmspb.DecapsulateResponse{
			Name:                     uri1024,
			SharedSecret:             validSS,
			SharedSecretCrc32C:       &validSSCRC,
			VerifiedCiphertextCrc32C: true,
		}, nil
	}
	if _, err := faultDecap.Decapsulate(make([]byte, mlkem.CiphertextSize768)); !errors.Is(err, kmshpke.ErrIntegrityCheckFailed) {
		t.Fatalf("expected ErrIntegrityCheckFailed on Decapsulate Name mismatch, got %v", err)
	}

	// Empty 0-byte SharedSecret with matching CRC32C (zero-entropy hazard!)
	emptyCRC := crc32cChecksum(nil)
	faultClient.overrideDecap = func(context.Context, *kmspb.DecapsulateRequest) (*kmspb.DecapsulateResponse, error) {
		return &kmspb.DecapsulateResponse{
			Name:                     uri768,
			SharedSecret:             nil,
			SharedSecretCrc32C:       &emptyCRC,
			VerifiedCiphertextCrc32C: true,
		}, nil
	}
	if _, err := faultDecap.Decapsulate(make([]byte, mlkem.CiphertextSize768)); !errors.Is(err, kmshpke.ErrInvalidSharedSecretSize) {
		t.Fatalf("expected ErrInvalidSharedSecretSize on empty SharedSecret, got %v", err)
	}

	// 7. Context & timeout enforcement ([HIGH-02]).
	faultClient.overrideDecap = func(ctx context.Context, _ *kmspb.DecapsulateRequest) (*kmspb.DecapsulateResponse, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	timedDecap, err := NewDecapsulatorMLKEM768(uri768, faultClient, WithRPCTimeout(10*time.Millisecond))
	if err != nil {
		t.Fatalf("NewDecapsulatorMLKEM768 with timeout: %v", err)
	}
	if _, err := timedDecap.Decapsulate(make([]byte, mlkem.CiphertextSize768)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from hung GCP KMS call, got %v", err)
	}
}
