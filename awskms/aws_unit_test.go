package gcpkms

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/salrashid123/kmshpke"
)

type fakeAWSKeyEntry struct {
	arn       string
	spec      types.KeySpec
	usage     types.KeyUsageType
	encAlgs   []types.EncapsulationAlgorithmSpec
	spkiDER   []byte
	decapFn   func(ct []byte) ([]byte, error)
}

type fakeAWSKMSClient struct {
	mu               sync.Mutex
	keys             map[string]*fakeAWSKeyEntry
	aliases          map[string]string
	getPublicCalls   int
	decapsulateCalls int
	lastDecapKeyID   string

	overrideGetPub  func(ctx context.Context, in *kms.GetPublicKeyInput) (*kms.GetPublicKeyOutput, error)
	overrideDecap   func(ctx context.Context, in *kms.DecapsulateInput) (*kms.DecapsulateOutput, error)
}

func newFakeAWSKMSClient(t *testing.T) (*fakeAWSKMSClient, string, []byte, string, []byte) {
	t.Helper()

	dk768, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("GenerateKey768: %v", err)
	}
	pem768, err := kmshpke.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(dk768.EncapsulationKey().Bytes(), kmshpke.MLKEM768_OID)
	if err != nil {
		t.Fatalf("encode 768 PEM: %v", err)
	}
	blk768, _ := pem.Decode(pem768)

	dk1024, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatalf("GenerateKey1024: %v", err)
	}
	pem1024, err := kmshpke.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(dk1024.EncapsulationKey().Bytes(), kmshpke.MLKEM1024_OID)
	if err != nil {
		t.Fatalf("encode 1024 PEM: %v", err)
	}
	blk1024, _ := pem.Decode(pem1024)

	arn768 := "arn:aws:kms:us-east-2:123456789012:key/11111111-2222-3333-4444-555555555555"
	arn1024 := "arn:aws:kms:us-east-2:123456789012:key/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

	c := &fakeAWSKMSClient{
		keys: map[string]*fakeAWSKeyEntry{
			arn768: {
				arn:     arn768,
				spec:    types.KeySpecMlKem768,
				usage:   types.KeyUsageTypeEncapsulateDecapsulate,
				encAlgs: []types.EncapsulationAlgorithmSpec{types.EncapsulationAlgorithmSpecMlKem},
				spkiDER: blk768.Bytes,
				decapFn: dk768.Decapsulate,
			},
			arn1024: {
				arn:     arn1024,
				spec:    types.KeySpecMlKem1024,
				usage:   types.KeyUsageTypeEncapsulateDecapsulate,
				encAlgs: []types.EncapsulationAlgorithmSpec{types.EncapsulationAlgorithmSpecMlKem},
				spkiDER: blk1024.Bytes,
				decapFn: dk1024.Decapsulate,
			},
		},
		aliases: map[string]string{
			"alias/hpke-768":                       arn768,
			"11111111-2222-3333-4444-555555555555": arn768,
			"alias/hpke-1024":                      arn1024,
		},
	}
	return c, arn768, pem768, arn1024, pem1024
}

func (f *fakeAWSKMSClient) resolve(id string) (*fakeAWSKeyEntry, error) {
	if target, ok := f.aliases[id]; ok {
		id = target
	}
	entry, ok := f.keys[id]
	if !ok {
		return nil, fmt.Errorf("key not found: %s", id)
	}
	return entry, nil
}

func (f *fakeAWSKMSClient) GetPublicKey(ctx context.Context, params *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.getPublicCalls++
	override := f.overrideGetPub
	f.mu.Unlock()

	if override != nil {
		return override(ctx, params)
	}

	f.mu.Lock()
	entry, err := f.resolve(*params.KeyId)
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	arn := entry.arn
	return &kms.GetPublicKeyOutput{
		KeyId:                   &arn,
		KeySpec:                 entry.spec,
		KeyUsage:                entry.usage,
		EncapsulationAlgorithms: bytesCloneAlgs(entry.encAlgs),
		PublicKey:               bytes.Clone(entry.spkiDER),
	}, nil
}

func bytesCloneAlgs(in []types.EncapsulationAlgorithmSpec) []types.EncapsulationAlgorithmSpec {
	out := make([]types.EncapsulationAlgorithmSpec, len(in))
	copy(out, in)
	return out
}

func (f *fakeAWSKMSClient) Decapsulate(ctx context.Context, params *kms.DecapsulateInput, _ ...func(*kms.Options)) (*kms.DecapsulateOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.decapsulateCalls++
	if params.KeyId != nil {
		f.lastDecapKeyID = *params.KeyId
	}
	override := f.overrideDecap
	f.mu.Unlock()

	if override != nil {
		return override(ctx, params)
	}

	f.mu.Lock()
	entry, err := f.resolve(*params.KeyId)
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	ss, err := entry.decapFn(params.SharedSecretCiphertextBlob)
	if err != nil {
		return nil, err
	}
	arn := entry.arn
	return &kms.DecapsulateOutput{
		KeyId:                  &arn,
		EncapsulationAlgorithm: types.EncapsulationAlgorithmSpecMlKem,
		SharedSecret:           ss,
	}, nil
}

func TestHermeticEndToEndHPKE768And1024(t *testing.T) {
	t.Parallel()

	client, arn768, pem768, arn1024, pem1024 := newFakeAWSKMSClient(t)

	// 1. ML-KEM-768: Offline PEM, Remote KMS Public, Dual Cross-Verified, Streaming Sender/Recipient, and X-Wing Hybrid!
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
				ek, err = NewEncapsulatorMLKEM768(nil, arn768, client)
			case "dual_cross_verified":
				ek, err = NewEncapsulatorMLKEM768(pem768, arn768, client)
			}
			if err != nil {
				t.Fatalf("NewEncapsulatorMLKEM768(%s): %v", mode, err)
			}

			hpkePub, err := hpke.NewMLKEMPublicKey(ek)
			if err != nil {
				t.Fatalf("NewMLKEMPublicKey: %v", err)
			}
			decap, err := NewDecapsulatorMLKEM768(arn768, client)
			if err != nil {
				t.Fatalf("NewDecapsulatorMLKEM768: %v", err)
			}
			hpkePriv, err := hpke.NewMLKEMPrivateKey(decap)
			if err != nil {
				t.Fatalf("NewMLKEMPrivateKey: %v", err)
			}

			info := []byte("aws-hpke-768-info")
			pt := []byte("confidential-mlkem-768-payload")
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
			enc, sender, err := hpke.NewSender(hpkePub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info)
			if err != nil {
				t.Fatalf("NewSender: %v", err)
			}
			recipient, err := hpke.NewRecipient(enc, hpkePriv, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info)
			if err != nil {
				t.Fatalf("NewRecipient: %v", err)
			}
			for seq := 0; seq < 3; seq++ {
				aad := []byte(fmt.Sprintf("seq-aad-%d", seq))
				msg := []byte(fmt.Sprintf("msg-%d", seq))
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

			// Go 1.27 Hybrid X-Wing (MLKEM768-X25519) compatibility proof.
			xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("X25519 GenerateKey: %v", err)
			}
			hybPub, err := hpke.NewHybridPublicKey(ek, xPriv.PublicKey())
			if err != nil {
				t.Fatalf("NewHybridPublicKey: %v", err)
			}
			hybPriv, err := hpke.NewHybridPrivateKey(decap, xPriv)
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

	// 2. ML-KEM-1024: Offline PEM, Remote KMS Public, Dual Cross-Verified, Streaming, and MLKEM1024-P384 Hybrid!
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
				ek, err = NewEncapsulatorMLKEM1024(nil, arn1024, client)
			case "dual_cross_verified":
				ek, err = NewEncapsulatorMLKEM1024(pem1024, arn1024, client)
			}
			if err != nil {
				t.Fatalf("NewEncapsulatorMLKEM1024(%s): %v", mode, err)
			}

			hpkePub, err := hpke.NewMLKEMPublicKey(ek)
			if err != nil {
				t.Fatalf("NewMLKEMPublicKey(1024): %v", err)
			}
			decap, err := NewDecapsulatorMLKEM1024(arn1024, client)
			if err != nil {
				t.Fatalf("NewDecapsulatorMLKEM1024: %v", err)
			}
			hpkePriv, err := hpke.NewMLKEMPrivateKey(decap)
			if err != nil {
				t.Fatalf("NewMLKEMPrivateKey(1024): %v", err)
			}

			info := []byte("aws-hpke-1024-info")
			pt := []byte("confidential-mlkem-1024-payload")
			ct, err := hpke.Seal(hpkePub, hpke.HKDFSHA512(), hpke.AES256GCM(), info, pt)
			if err != nil {
				t.Fatalf("hpke.Seal(1024): %v", err)
			}
			got, err := hpke.Open(hpkePriv, hpke.HKDFSHA512(), hpke.AES256GCM(), info, ct)
			if err != nil {
				t.Fatalf("hpke.Open(1024): %v", err)
			}
			if !bytes.Equal(got, pt) {
				t.Fatalf("1024 plaintext mismatch")
			}

			p384Priv, err := ecdh.P384().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("P384 GenerateKey: %v", err)
			}
			hybPub, err := hpke.NewHybridPublicKey(ek, p384Priv.PublicKey())
			if err != nil {
				t.Fatalf("NewHybridPublicKey(1024): %v", err)
			}
			hybPriv, err := hpke.NewHybridPrivateKey(decap, p384Priv)
			if err != nil {
				t.Fatalf("NewHybridPrivateKey(1024): %v", err)
			}
			hct, err := hpke.Seal(hybPub, hpke.HKDFSHA512(), hpke.AES256GCM(), info, pt)
			if err != nil {
				t.Fatalf("hybrid 1024 Seal: %v", err)
			}
			hgot, err := hpke.Open(hybPriv, hpke.HKDFSHA512(), hpke.AES256GCM(), info, hct)
			if err != nil {
				t.Fatalf("hybrid 1024 Open: %v", err)
			}
			if !bytes.Equal(hgot, pt) {
				t.Fatalf("hybrid 1024 plaintext mismatch")
			}
		})
	}
}

func TestAliasPinningPreventsRotationSplitBrain(t *testing.T) {
	t.Parallel()

	client, arn768, pem768, _, _ := newFakeAWSKMSClient(t)

	// Construct decapsulator using mutable alias "alias/hpke-768".
	decap, err := NewDecapsulatorMLKEM768("alias/hpke-768", client)
	if err != nil {
		t.Fatalf("NewDecapsulatorMLKEM768(alias): %v", err)
	}

	ek, err := NewEncapsulatorMLKEM768(pem768, "", nil)
	if err != nil {
		t.Fatalf("NewEncapsulatorMLKEM768: %v", err)
	}
	hpkePub, _ := hpke.NewMLKEMPublicKey(ek)
	hpkePriv, _ := hpke.NewMLKEMPrivateKey(decap)
	ct, err := hpke.Seal(hpkePub, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("ctx"), []byte("before-rotation"))
	if err != nil {
		t.Fatalf("hpke.Seal: %v", err)
	}

	// Rotate "alias/hpke-768" in KMS to a completely new V2 key!
	dkV2, _ := mlkem.GenerateKey768()
	pemV2, _ := kmshpke.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(dkV2.EncapsulationKey().Bytes(), kmshpke.MLKEM768_OID)
	blkV2, _ := pem.Decode(pemV2)
	arnV2 := "arn:aws:kms:us-east-2:123456789012:key/99999999-9999-9999-9999-999999999999"
	client.mu.Lock()
	client.keys[arnV2] = &fakeAWSKeyEntry{
		arn:     arnV2,
		spec:    types.KeySpecMlKem768,
		usage:   types.KeyUsageTypeEncapsulateDecapsulate,
		encAlgs: []types.EncapsulationAlgorithmSpec{types.EncapsulationAlgorithmSpecMlKem},
		spkiDER: blkV2.Bytes,
		decapFn: dkV2.Decapsulate,
	}
	client.aliases["alias/hpke-768"] = arnV2
	client.mu.Unlock()

	// Decapsulator must use its pinned V1 ARN, NOT re-resolve the mutated alias!
	got, err := hpke.Open(hpkePriv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("ctx"), ct)
	if err != nil {
		t.Fatalf("expected pinned ARN decapsulation to succeed after alias rotation, got: %v", err)
	}
	if !bytes.Equal(got, []byte("before-rotation")) {
		t.Fatalf("unexpected plaintext: %s", got)
	}
	if client.lastDecapKeyID != arn768 {
		t.Fatalf("expected Decapsulate to send pinned ARN %s, got %s", arn768, client.lastDecapKeyID)
	}
}

func TestNegativeSecurityAndFaultInjection(t *testing.T) {
	t.Parallel()

	client, arn768, pem768, arn1024, pem1024 := newFakeAWSKMSClient(t)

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
	var nilDecap768 *KMSDecapsulatorMLKEM768
	if nilDecap768.Encapsulator() != nil {
		t.Fatalf("expected nil receiver Encapsulator() to return nil")
	}
	if _, err := nilDecap768.Decapsulate(make([]byte, mlkem.CiphertextSize768)); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig on nil receiver, got %v", err)
	}
	var zeroDecap1024 KMSDecapsulatorMLKEM1024
	if zeroDecap1024.Encapsulator() != nil {
		t.Fatalf("expected zero-value Encapsulator() to return nil")
	}
	if _, err := zeroDecap1024.Decapsulate(make([]byte, mlkem.CiphertextSize1024)); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig on zero-value receiver, got %v", err)
	}

	// 2. Empty non-nil PEM slice must NOT panic or fall through silently ([CRIT-02]).
	if _, err := NewEncapsulatorMLKEM768([]byte{}, arn768, client); !errors.Is(err, kmshpke.ErrInvalidSPKI) {
		t.Fatalf("expected ErrInvalidSPKI on empty PEM slice, got %v", err)
	}
	if _, err := NewEncapsulatorMLKEM1024([]byte{}, arn1024, client); !errors.Is(err, kmshpke.ErrInvalidSPKI) {
		t.Fatalf("expected ErrInvalidSPKI on empty PEM slice (1024), got %v", err)
	}

	// 3. Typed-nil *kms.Client handling ([HIGH-02]).
	var typedNilClient *kms.Client
	if _, err := NewDecapsulatorMLKEM768(arn768, typedNilClient); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig on typed-nil *kms.Client, got %v", err)
	}
	if _, err := NewEncapsulatorMLKEM768(nil, arn768, typedNilClient); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig on typed-nil *kms.Client in NewEncapsulator, got %v", err)
	}

	// 4. Dual PEM + KMS key mismatch detection ([HIGH-04] / D-02).
	otherDK768, _ := mlkem.GenerateKey768()
	otherPEM768, _ := kmshpke.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(otherDK768.EncapsulationKey().Bytes(), kmshpke.MLKEM768_OID)
	if _, err := NewEncapsulatorMLKEM768(otherPEM768, arn768, client); !errors.Is(err, kmshpke.ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch when PEM key != KMS key, got %v", err)
	}
	if _, err := NewEncapsulatorMLKEM768(pem768, arn768, nil); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig when kmsURI set without kmsClient, got %v", err)
	}
	if _, err := NewEncapsulatorMLKEM768(pem768, "", client); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig when kmsClient set without kmsURI, got %v", err)
	}
	if _, err := NewEncapsulatorMLKEM768(pem768, "   ", nil); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig on whitespace-only kmsURI, got %v", err)
	}

	otherDK1024, _ := mlkem.GenerateKey1024()
	otherPEM1024, _ := kmshpke.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(otherDK1024.EncapsulationKey().Bytes(), kmshpke.MLKEM1024_OID)
	if _, err := NewEncapsulatorMLKEM1024(otherPEM1024, arn1024, client); !errors.Is(err, kmshpke.ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch (1024) when PEM key != KMS key, got %v", err)
	}

	// 5. Cross-algorithm / OID confusion ([CRIT-01]).
	if _, err := NewEncapsulatorMLKEM768(pem1024, "", nil); !errors.Is(err, kmshpke.ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm for 1024 PEM on 768 constructor, got %v", err)
	}
	if _, err := NewEncapsulatorMLKEM1024(pem768, "", nil); !errors.Is(err, kmshpke.ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm for 768 PEM on 1024 constructor, got %v", err)
	}
	if _, err := NewDecapsulatorMLKEM768(arn1024, client); !errors.Is(err, kmshpke.ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm for 1024 KMS key on 768 decapsulator, got %v", err)
	}
	if _, err := NewDecapsulatorMLKEM1024(arn768, client); !errors.Is(err, kmshpke.ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm for 768 KMS key on 1024 decapsulator, got %v", err)
	}

	// 6. Local ciphertext length gate prevents KMS RPCs via hpke.NewRecipient ([CRIT-04]).
	decap768, err := NewDecapsulatorMLKEM768(arn768, client)
	if err != nil {
		t.Fatalf("NewDecapsulatorMLKEM768: %v", err)
	}
	hpkePriv768, err := hpke.NewMLKEMPrivateKey(decap768)
	if err != nil {
		t.Fatalf("NewMLKEMPrivateKey: %v", err)
	}
	beforeCalls := client.decapsulateCalls
	for _, badLen := range []int{0, 32, mlkem.CiphertextSize768 - 1, mlkem.CiphertextSize768 + 1, 64 * 1024} {
		_, err := hpke.NewRecipient(make([]byte, badLen), hpkePriv768, hpke.HKDFSHA256(), hpke.AES256GCM(), nil)
		if !errors.Is(err, kmshpke.ErrInvalidCiphertextSize) {
			t.Fatalf("len=%d: expected ErrInvalidCiphertextSize, got %v", badLen, err)
		}
	}
	if client.decapsulateCalls != beforeCalls {
		t.Fatalf("expected 0 outbound KMS Decapsulate RPCs on invalid ciphertext lengths, got %d", client.decapsulateCalls-beforeCalls)
	}

	// 7. Faulty KMS GetPublicKey responses ([CRIT-01], [CRIT-04]).
	blk768, _ := pem.Decode(pem768)
	faultClient, _, _, _, _ := newFakeAWSKMSClient(t)

	// Wrong KeyUsage
	faultClient.overrideGetPub = func(context.Context, *kms.GetPublicKeyInput) (*kms.GetPublicKeyOutput, error) {
		id := arn768
		return &kms.GetPublicKeyOutput{
			KeyId:                   &id,
			KeySpec:                 types.KeySpecMlKem768,
			KeyUsage:                types.KeyUsageTypeSignVerify,
			EncapsulationAlgorithms: []types.EncapsulationAlgorithmSpec{types.EncapsulationAlgorithmSpecMlKem},
			PublicKey:               blk768.Bytes,
		}, nil
	}
	if _, err := NewDecapsulatorMLKEM768(arn768, faultClient); !errors.Is(err, kmshpke.ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm on wrong KeyUsage, got %v", err)
	}

	// Missing EncapsulationAlgorithms
	faultClient.overrideGetPub = func(context.Context, *kms.GetPublicKeyInput) (*kms.GetPublicKeyOutput, error) {
		id := arn768
		return &kms.GetPublicKeyOutput{
			KeyId:     &id,
			KeySpec:   types.KeySpecMlKem768,
			KeyUsage:  types.KeyUsageTypeEncapsulateDecapsulate,
			PublicKey: blk768.Bytes,
		}, nil
	}
	if _, err := NewDecapsulatorMLKEM768(arn768, faultClient); !errors.Is(err, kmshpke.ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm on missing EncapsulationAlgorithms, got %v", err)
	}

	// Draft Kyber OID inside DER returned by GetPublicKey despite KeySpecMlKem768
	var parsedSPKI kmshpke.SubjectPublicKeyInfo
	_, _ = asn1.Unmarshal(blk768.Bytes, &parsedSPKI)
	spoofedDER, _ := asn1.Marshal(kmshpke.SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 2, 267, 8, 6, 5}},
		PublicKey: parsedSPKI.PublicKey,
	})
	faultClient.overrideGetPub = func(context.Context, *kms.GetPublicKeyInput) (*kms.GetPublicKeyOutput, error) {
		id := arn768
		return &kms.GetPublicKeyOutput{
			KeyId:                   &id,
			KeySpec:                 types.KeySpecMlKem768,
			KeyUsage:                types.KeyUsageTypeEncapsulateDecapsulate,
			EncapsulationAlgorithms: []types.EncapsulationAlgorithmSpec{types.EncapsulationAlgorithmSpecMlKem},
			PublicKey:               spoofedDER,
		}, nil
	}
	if _, err := NewDecapsulatorMLKEM768(arn768, faultClient); !errors.Is(err, kmshpke.ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm on spoofed DER OID, got %v", err)
	}

	// 8. Faulty KMS Decapsulate responses: empty/wrong-size SharedSecret, wrong KeyId, wrong algorithm ([CRIT-04]).
	faultClient.overrideGetPub = nil
	faultDecap, err := NewDecapsulatorMLKEM768(arn768, faultClient)
	if err != nil {
		t.Fatalf("NewDecapsulatorMLKEM768: %v", err)
	}

	// Empty 0-byte SharedSecret (zero-entropy hazard!)
	faultClient.overrideDecap = func(context.Context, *kms.DecapsulateInput) (*kms.DecapsulateOutput, error) {
		id := arn768
		return &kms.DecapsulateOutput{
			KeyId:                  &id,
			EncapsulationAlgorithm: types.EncapsulationAlgorithmSpecMlKem,
			SharedSecret:           nil,
		}, nil
	}
	if _, err := faultDecap.Decapsulate(make([]byte, mlkem.CiphertextSize768)); !errors.Is(err, kmshpke.ErrInvalidSharedSecretSize) {
		t.Fatalf("expected ErrInvalidSharedSecretSize on empty SharedSecret, got %v", err)
	}

	// Wrong KeyId in DecapsulateOutput (confused-deputy response!)
	faultClient.overrideDecap = func(context.Context, *kms.DecapsulateInput) (*kms.DecapsulateOutput, error) {
		wrongID := arn1024
		return &kms.DecapsulateOutput{
			KeyId:                  &wrongID,
			EncapsulationAlgorithm: types.EncapsulationAlgorithmSpecMlKem,
			SharedSecret:           make([]byte, mlkem.SharedKeySize),
		}, nil
	}
	if _, err := faultDecap.Decapsulate(make([]byte, mlkem.CiphertextSize768)); !errors.Is(err, kmshpke.ErrIntegrityCheckFailed) {
		t.Fatalf("expected ErrIntegrityCheckFailed on KeyId mismatch, got %v", err)
	}

	// Wrong EncapsulationAlgorithm in DecapsulateOutput
	faultClient.overrideDecap = func(context.Context, *kms.DecapsulateInput) (*kms.DecapsulateOutput, error) {
		id := arn768
		return &kms.DecapsulateOutput{
			KeyId:                  &id,
			EncapsulationAlgorithm: types.EncapsulationAlgorithmSpec("WRONG"),
			SharedSecret:           make([]byte, mlkem.SharedKeySize),
		}, nil
	}
	if _, err := faultDecap.Decapsulate(make([]byte, mlkem.CiphertextSize768)); !errors.Is(err, kmshpke.ErrIntegrityCheckFailed) {
		t.Fatalf("expected ErrIntegrityCheckFailed on algorithm mismatch, got %v", err)
	}

	// 9. Context cancellation and WithRPCTimeout enforcement ([HIGH-02]).
	if _, err := NewDecapsulatorMLKEM768(arn768, client, WithContext(nil)); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig on nil WithContext, got %v", err)
	}
	if _, err := NewDecapsulatorMLKEM768(arn768, client, WithRPCTimeout(0)); !errors.Is(err, kmshpke.ErrInvalidKMSConfig) {
		t.Fatalf("expected ErrInvalidKMSConfig on zero WithRPCTimeout, got %v", err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewDecapsulatorMLKEM768(arn768, client, WithContext(canceledCtx)); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on pre-canceled context, got %v", err)
	}

	faultClient.overrideDecap = func(ctx context.Context, _ *kms.DecapsulateInput) (*kms.DecapsulateOutput, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	timedDecap, err := NewDecapsulatorMLKEM768(arn768, faultClient, WithRPCTimeout(10*time.Millisecond))
	if err != nil {
		t.Fatalf("NewDecapsulatorMLKEM768 with timeout: %v", err)
	}
	if _, err := timedDecap.Decapsulate(make([]byte, mlkem.CiphertextSize768)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from hung KMS call, got %v", err)
	}
}
