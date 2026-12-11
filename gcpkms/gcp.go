package gcpkms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mlkem"
	"fmt"
	"hash/crc32"
	"reflect"
	"strings"
	"time"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/googleapis/gax-go/v2"
	"github.com/salrashid123/kmshpke"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

var castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

func crc32cChecksum(data []byte) int64 {
	return int64(crc32.Checksum(data, castagnoliTable))
}

// Client is the minimal Google Cloud KMS API surface required for ML-KEM public-key retrieval and decapsulation.
// *kms.KeyManagementClient satisfies this interface directly.
type Client interface {
	GetPublicKey(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...gax.CallOption) (*kmspb.PublicKey, error)
	Decapsulate(ctx context.Context, req *kmspb.DecapsulateRequest, opts ...gax.CallOption) (*kmspb.DecapsulateResponse, error)
}

// Option configures context propagation and per-RPC deadlines for Google Cloud KMS operations.
type Option func(*clientConfig) error

type clientConfig struct {
	baseCtx    context.Context
	rpcTimeout time.Duration
}

// WithContext sets the base context used for outbound Google Cloud KMS RPCs.
func WithContext(ctx context.Context) Option {
	return func(cfg *clientConfig) error {
		if ctx == nil {
			return fmt.Errorf("kmshpke/gcpkms: nil context passed to WithContext: %w", kmshpke.ErrInvalidKMSConfig)
		}
		cfg.baseCtx = ctx
		return nil
	}
}

// WithRPCTimeout sets the per-call timeout applied to outbound Google Cloud KMS RPCs.
func WithRPCTimeout(d time.Duration) Option {
	return func(cfg *clientConfig) error {
		if d <= 0 {
			return fmt.Errorf("kmshpke/gcpkms: invalid non-positive RPC timeout %v: %w", d, kmshpke.ErrInvalidKMSConfig)
		}
		cfg.rpcTimeout = d
		return nil
	}
}

func resolveConfig(opts []Option) (clientConfig, error) {
	cfg := clientConfig{
		baseCtx:    context.Background(),
		rpcTimeout: kmshpke.DefaultRPCTimeout,
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&cfg); err != nil {
			return clientConfig{}, err
		}
	}
	return cfg, nil
}

func (c clientConfig) callContext() (context.Context, context.CancelFunc) {
	base := c.baseCtx
	if base == nil {
		base = context.Background()
	}
	timeout := c.rpcTimeout
	if timeout <= 0 {
		timeout = kmshpke.DefaultRPCTimeout
	}
	return context.WithTimeout(base, timeout)
}

func isNilClient(c Client) bool {
	if c == nil {
		return true
	}
	v := reflect.ValueOf(c)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

func validateGCPPublicKeyResponse(pk *kmspb.PublicKey, expectedURI string, expectedAlg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) ([]byte, error) {
	if pk == nil {
		return nil, fmt.Errorf("kmshpke/gcpkms: empty GetPublicKey response: %w", kmshpke.ErrIntegrityCheckFailed)
	}
	if pk.Name != expectedURI {
		return nil, fmt.Errorf("kmshpke/gcpkms: GetPublicKey resource name mismatch (expected %q, got %q): %w", expectedURI, pk.Name, kmshpke.ErrIntegrityCheckFailed)
	}
	if pk.PublicKeyFormat != kmspb.PublicKey_NIST_PQC {
		return nil, fmt.Errorf("kmshpke/gcpkms: unexpected public key format %v (expected NIST_PQC): %w", pk.PublicKeyFormat, kmshpke.ErrIntegrityCheckFailed)
	}
	if pk.Algorithm != expectedAlg {
		return nil, fmt.Errorf("kmshpke/gcpkms: unexpected KMS algorithm %v (expected %v): %w", pk.Algorithm, expectedAlg, kmshpke.ErrUnsupportedAlgorithm)
	}
	if pk.PublicKey == nil || pk.PublicKey.Crc32CChecksum == nil {
		return nil, fmt.Errorf("kmshpke/gcpkms: missing PublicKey data or CRC32C checksum: %w", kmshpke.ErrIntegrityCheckFailed)
	}
	if pk.PublicKey.Crc32CChecksum.Value != crc32cChecksum(pk.PublicKey.Data) {
		return nil, fmt.Errorf("kmshpke/gcpkms: GetPublicKey CRC32C checksum mismatch: %w", kmshpke.ErrIntegrityCheckFailed)
	}
	return pk.PublicKey.Data, nil
}

func fetchPublicKey768(cfg clientConfig, kmsURI string, kmsClient Client) (*mlkem.EncapsulationKey768, error) {
	ctx, cancel := cfg.callContext()
	defer cancel()

	pk, err := kmsClient.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
		Name:            kmsURI,
		PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
	})
	if err != nil {
		return nil, fmt.Errorf("kmshpke/gcpkms: error getting KMS public key: %w", err)
	}
	raw, err := validateGCPPublicKeyResponse(pk, kmsURI, kmspb.CryptoKeyVersion_ML_KEM_768)
	if err != nil {
		return nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(raw)
	if err != nil {
		return nil, fmt.Errorf("kmshpke/gcpkms: invalid ML-KEM-768 key from KMS: %w: %w", kmshpke.ErrInvalidSPKI, err)
	}
	return ek, nil
}

func fetchPublicKey1024(cfg clientConfig, kmsURI string, kmsClient Client) (*mlkem.EncapsulationKey1024, error) {
	ctx, cancel := cfg.callContext()
	defer cancel()

	pk, err := kmsClient.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
		Name:            kmsURI,
		PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
	})
	if err != nil {
		return nil, fmt.Errorf("kmshpke/gcpkms: error getting KMS public key: %w", err)
	}
	raw, err := validateGCPPublicKeyResponse(pk, kmsURI, kmspb.CryptoKeyVersion_ML_KEM_1024)
	if err != nil {
		return nil, err
	}
	ek, err := mlkem.NewEncapsulationKey1024(raw)
	if err != nil {
		return nil, fmt.Errorf("kmshpke/gcpkms: invalid ML-KEM-1024 key from KMS: %w: %w", kmshpke.ErrInvalidSPKI, err)
	}
	return ek, nil
}

func decapsulateWithKMS(cfg clientConfig, kmsURI string, kmsClient Client, kemCipherText []byte, expectedCiphertextSize int) ([]byte, error) {
	if kmsURI == "" || isNilClient(kmsClient) {
		return nil, fmt.Errorf("kmshpke/gcpkms: KMS URI and client must be configured for Decapsulate: %w", kmshpke.ErrInvalidKMSConfig)
	}
	if len(kemCipherText) != expectedCiphertextSize {
		return nil, fmt.Errorf("kmshpke/gcpkms: expected %d-byte ciphertext, got %d: %w", expectedCiphertextSize, len(kemCipherText), kmshpke.ErrInvalidCiphertextSize)
	}

	ctx, cancel := cfg.callContext()
	defer cancel()

	resp, err := kmsClient.Decapsulate(ctx, &kmspb.DecapsulateRequest{
		Name:             kmsURI,
		Ciphertext:       kemCipherText,
		CiphertextCrc32C: wrapperspb.Int64(crc32cChecksum(kemCipherText)),
	})
	if err != nil {
		return nil, fmt.Errorf("kmshpke/gcpkms: error decapsulating with KMS: %w", err)
	}
	if resp == nil {
		return nil, fmt.Errorf("kmshpke/gcpkms: empty Decapsulate response: %w", kmshpke.ErrIntegrityCheckFailed)
	}
	if resp.Name != kmsURI {
		return nil, fmt.Errorf("kmshpke/gcpkms: Decapsulate resource name mismatch (expected %q, got %q): %w", kmsURI, resp.Name, kmshpke.ErrIntegrityCheckFailed)
	}
	if !resp.VerifiedCiphertextCrc32C {
		return nil, fmt.Errorf("kmshpke/gcpkms: KMS did not verify request CiphertextCrc32C: %w", kmshpke.ErrIntegrityCheckFailed)
	}
	if resp.SharedSecretCrc32C == nil || *resp.SharedSecretCrc32C != crc32cChecksum(resp.SharedSecret) {
		return nil, fmt.Errorf("kmshpke/gcpkms: Decapsulate SharedSecret CRC32C checksum mismatch: %w", kmshpke.ErrIntegrityCheckFailed)
	}
	if len(resp.SharedSecret) != mlkem.SharedKeySize {
		return nil, fmt.Errorf("kmshpke/gcpkms: expected %d-byte shared secret, got %d: %w", mlkem.SharedKeySize, len(resp.SharedSecret), kmshpke.ErrInvalidSharedSecretSize)
	}

	return bytes.Clone(resp.SharedSecret), nil
}

type KMSDecapsulatorMLKEM768 struct {
	kMSURI       string
	kMSClient    Client
	encapsulator *mlkem.EncapsulationKey768
	cfg          clientConfig
}

var _ crypto.Decapsulator = (*KMSDecapsulatorMLKEM768)(nil)

func NewDecapsulatorMLKEM768(kmsURI string, kmsClient Client, opts ...Option) (*KMSDecapsulatorMLKEM768, error) {
	if strings.TrimSpace(kmsURI) == "" || isNilClient(kmsClient) {
		return nil, fmt.Errorf("kmshpke/gcpkms: kmsURI and kmsClient are required: %w", kmshpke.ErrInvalidKMSConfig)
	}
	cfg, err := resolveConfig(opts)
	if err != nil {
		return nil, err
	}
	ek, err := fetchPublicKey768(cfg, kmsURI, kmsClient)
	if err != nil {
		return nil, err
	}
	return &KMSDecapsulatorMLKEM768{
		kMSURI:       kmsURI,
		kMSClient:    kmsClient,
		encapsulator: ek,
		cfg:          cfg,
	}, nil
}

func (k *KMSDecapsulatorMLKEM768) Encapsulator() crypto.Encapsulator {
	if k == nil || k.encapsulator == nil {
		return nil
	}
	return k.encapsulator
}

func (k *KMSDecapsulatorMLKEM768) Decapsulate(kemCipherText []byte) ([]byte, error) {
	if k == nil || k.encapsulator == nil {
		return nil, fmt.Errorf("kmshpke/gcpkms: uninitialized ML-KEM-768 decapsulator: %w", kmshpke.ErrInvalidKMSConfig)
	}
	return decapsulateWithKMS(k.cfg, k.kMSURI, k.kMSClient, kemCipherText, mlkem.CiphertextSize768)
}

type KMSDecapsulatorMLKEM1024 struct {
	kMSURI       string
	kMSClient    Client
	encapsulator *mlkem.EncapsulationKey1024
	cfg          clientConfig
}

var _ crypto.Decapsulator = (*KMSDecapsulatorMLKEM1024)(nil)

func NewDecapsulatorMLKEM1024(kmsURI string, kmsClient Client, opts ...Option) (*KMSDecapsulatorMLKEM1024, error) {
	if strings.TrimSpace(kmsURI) == "" || isNilClient(kmsClient) {
		return nil, fmt.Errorf("kmshpke/gcpkms: kmsURI and kmsClient are required: %w", kmshpke.ErrInvalidKMSConfig)
	}
	cfg, err := resolveConfig(opts)
	if err != nil {
		return nil, err
	}
	ek, err := fetchPublicKey1024(cfg, kmsURI, kmsClient)
	if err != nil {
		return nil, err
	}
	return &KMSDecapsulatorMLKEM1024{
		kMSURI:       kmsURI,
		kMSClient:    kmsClient,
		encapsulator: ek,
		cfg:          cfg,
	}, nil
}

func (k *KMSDecapsulatorMLKEM1024) Encapsulator() crypto.Encapsulator {
	if k == nil || k.encapsulator == nil {
		return nil
	}
	return k.encapsulator
}

func (k *KMSDecapsulatorMLKEM1024) Decapsulate(kemCipherText []byte) ([]byte, error) {
	if k == nil || k.encapsulator == nil {
		return nil, fmt.Errorf("kmshpke/gcpkms: uninitialized ML-KEM-1024 decapsulator: %w", kmshpke.ErrInvalidKMSConfig)
	}
	return decapsulateWithKMS(k.cfg, k.kMSURI, k.kMSClient, kemCipherText, mlkem.CiphertextSize1024)
}

func NewEncapsulatorMLKEM768(publicKey []byte, kmsURI string, kmsClient Client, opts ...Option) (*mlkem.EncapsulationKey768, error) {
	cfg, err := resolveConfig(opts)
	if err != nil {
		return nil, err
	}

	if kmsURI != "" && strings.TrimSpace(kmsURI) == "" {
		return nil, fmt.Errorf("kmshpke/gcpkms: kmsURI cannot be whitespace-only: %w", kmshpke.ErrInvalidKMSConfig)
	}
	hasURI := kmsURI != ""
	hasClient := !isNilClient(kmsClient)

	if publicKey != nil {
		pemEK, err := kmshpke.ParseEncapsulationKey768FromSPKIPEM(publicKey)
		if err != nil {
			return nil, fmt.Errorf("kmshpke/gcpkms: invalid publicKey PEM: %w", err)
		}
		if hasURI || hasClient {
			if !hasURI || !hasClient {
				return nil, fmt.Errorf("kmshpke/gcpkms: both kmsURI and kmsClient must be provided when cross-verifying publicKey PEM: %w", kmshpke.ErrInvalidKMSConfig)
			}
			kmsEK, err := fetchPublicKey768(cfg, kmsURI, kmsClient)
			if err != nil {
				return nil, err
			}
			if err := kmshpke.ValidateEncapsulationKey768Match(pemEK, kmsEK); err != nil {
				return nil, fmt.Errorf("kmshpke/gcpkms: %w", err)
			}
		}
		return pemEK, nil
	}

	if !hasURI || !hasClient {
		return nil, fmt.Errorf("kmshpke/gcpkms: either publicKey PEM or both kmsURI and kmsClient must be provided: %w", kmshpke.ErrInvalidKMSConfig)
	}
	return fetchPublicKey768(cfg, kmsURI, kmsClient)
}

func NewEncapsulatorMLKEM1024(publicKey []byte, kmsURI string, kmsClient Client, opts ...Option) (*mlkem.EncapsulationKey1024, error) {
	cfg, err := resolveConfig(opts)
	if err != nil {
		return nil, err
	}

	if kmsURI != "" && strings.TrimSpace(kmsURI) == "" {
		return nil, fmt.Errorf("kmshpke/gcpkms: kmsURI cannot be whitespace-only: %w", kmshpke.ErrInvalidKMSConfig)
	}
	hasURI := kmsURI != ""
	hasClient := !isNilClient(kmsClient)

	if publicKey != nil {
		pemEK, err := kmshpke.ParseEncapsulationKey1024FromSPKIPEM(publicKey)
		if err != nil {
			return nil, fmt.Errorf("kmshpke/gcpkms: invalid publicKey PEM: %w", err)
		}
		if hasURI || hasClient {
			if !hasURI || !hasClient {
				return nil, fmt.Errorf("kmshpke/gcpkms: both kmsURI and kmsClient must be provided when cross-verifying publicKey PEM: %w", kmshpke.ErrInvalidKMSConfig)
			}
			kmsEK, err := fetchPublicKey1024(cfg, kmsURI, kmsClient)
			if err != nil {
				return nil, err
			}
			if err := kmshpke.ValidateEncapsulationKey1024Match(pemEK, kmsEK); err != nil {
				return nil, fmt.Errorf("kmshpke/gcpkms: %w", err)
			}
		}
		return pemEK, nil
	}

	if !hasURI || !hasClient {
		return nil, fmt.Errorf("kmshpke/gcpkms: either publicKey PEM or both kmsURI and kmsClient must be provided: %w", kmshpke.ErrInvalidKMSConfig)
	}
	return fetchPublicKey1024(cfg, kmsURI, kmsClient)
}
