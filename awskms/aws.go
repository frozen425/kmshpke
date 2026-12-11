package gcpkms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mlkem"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/salrashid123/kmshpke"
)

// Client is the minimal AWS KMS API surface required for ML-KEM public-key retrieval and decapsulation.
// *kms.Client satisfies this interface directly.
type Client interface {
	GetPublicKey(ctx context.Context, params *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Decapsulate(ctx context.Context, params *kms.DecapsulateInput, optFns ...func(*kms.Options)) (*kms.DecapsulateOutput, error)
}

// Option configures context propagation and per-RPC deadlines for AWS KMS operations.
type Option func(*clientConfig) error

type clientConfig struct {
	baseCtx    context.Context
	rpcTimeout time.Duration
}

// WithContext sets the base context used for outbound AWS KMS RPCs.
func WithContext(ctx context.Context) Option {
	return func(cfg *clientConfig) error {
		if ctx == nil {
			return fmt.Errorf("kmshpke/awskms: nil context passed to WithContext: %w", kmshpke.ErrInvalidKMSConfig)
		}
		cfg.baseCtx = ctx
		return nil
	}
}

// WithRPCTimeout sets the per-call timeout applied to outbound AWS KMS RPCs.
func WithRPCTimeout(d time.Duration) Option {
	return func(cfg *clientConfig) error {
		if d <= 0 {
			return fmt.Errorf("kmshpke/awskms: invalid non-positive RPC timeout %v: %w", d, kmshpke.ErrInvalidKMSConfig)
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

func validateAWSPublicKeyMetadata(pk *kms.GetPublicKeyOutput, expectedSpec types.KeySpec) (string, error) {
	if pk == nil {
		return "", fmt.Errorf("kmshpke/awskms: empty GetPublicKey response: %w", kmshpke.ErrIntegrityCheckFailed)
	}
	if pk.KeyId == nil || strings.TrimSpace(*pk.KeyId) == "" {
		return "", fmt.Errorf("kmshpke/awskms: GetPublicKey response missing resolved KeyId: %w", kmshpke.ErrIntegrityCheckFailed)
	}
	if pk.KeyUsage != types.KeyUsageTypeEncapsulateDecapsulate {
		return "", fmt.Errorf("kmshpke/awskms: unexpected KeyUsage %q (expected %q): %w", pk.KeyUsage, types.KeyUsageTypeEncapsulateDecapsulate, kmshpke.ErrUnsupportedAlgorithm)
	}
	if pk.KeySpec != expectedSpec {
		return "", fmt.Errorf("kmshpke/awskms: unexpected KeySpec %q (expected %q): %w", pk.KeySpec, expectedSpec, kmshpke.ErrUnsupportedAlgorithm)
	}
	if !slices.Contains(pk.EncapsulationAlgorithms, types.EncapsulationAlgorithmSpecMlKem) {
		return "", fmt.Errorf("kmshpke/awskms: key does not advertise %q encapsulation support: %w", types.EncapsulationAlgorithmSpecMlKem, kmshpke.ErrUnsupportedAlgorithm)
	}
	return *pk.KeyId, nil
}

func fetchPublicKey768(cfg clientConfig, kmsURI string, kmsClient Client) (*mlkem.EncapsulationKey768, string, error) {
	ctx, cancel := cfg.callContext()
	defer cancel()

	pk, err := kmsClient.GetPublicKey(ctx, &kms.GetPublicKeyInput{
		KeyId: &kmsURI,
	})
	if err != nil {
		return nil, "", fmt.Errorf("kmshpke/awskms: error getting KMS public key: %w", err)
	}
	resolvedID, err := validateAWSPublicKeyMetadata(pk, types.KeySpecMlKem768)
	if err != nil {
		return nil, "", err
	}
	ek, err := kmshpke.ParseEncapsulationKey768FromSPKIDER(pk.PublicKey)
	if err != nil {
		return nil, "", fmt.Errorf("kmshpke/awskms: invalid SPKI public key from KMS: %w", err)
	}
	return ek, resolvedID, nil
}

func fetchPublicKey1024(cfg clientConfig, kmsURI string, kmsClient Client) (*mlkem.EncapsulationKey1024, string, error) {
	ctx, cancel := cfg.callContext()
	defer cancel()

	pk, err := kmsClient.GetPublicKey(ctx, &kms.GetPublicKeyInput{
		KeyId: &kmsURI,
	})
	if err != nil {
		return nil, "", fmt.Errorf("kmshpke/awskms: error getting KMS public key: %w", err)
	}
	resolvedID, err := validateAWSPublicKeyMetadata(pk, types.KeySpecMlKem1024)
	if err != nil {
		return nil, "", err
	}
	ek, err := kmshpke.ParseEncapsulationKey1024FromSPKIDER(pk.PublicKey)
	if err != nil {
		return nil, "", fmt.Errorf("kmshpke/awskms: invalid SPKI public key from KMS: %w", err)
	}
	return ek, resolvedID, nil
}

func decapsulateWithKMS(cfg clientConfig, pinnedKeyID string, kmsClient Client, kemCipherText []byte, expectedCiphertextSize int) ([]byte, error) {
	if pinnedKeyID == "" || isNilClient(kmsClient) {
		return nil, fmt.Errorf("kmshpke/awskms: KMS key ID and client must be configured for Decapsulate: %w", kmshpke.ErrInvalidKMSConfig)
	}
	if len(kemCipherText) != expectedCiphertextSize {
		return nil, fmt.Errorf("kmshpke/awskms: expected %d-byte ciphertext, got %d: %w", expectedCiphertextSize, len(kemCipherText), kmshpke.ErrInvalidCiphertextSize)
	}

	ctx, cancel := cfg.callContext()
	defer cancel()

	keyID := pinnedKeyID
	resp, err := kmsClient.Decapsulate(ctx, &kms.DecapsulateInput{
		KeyId:                      &keyID,
		SharedSecretCiphertextBlob: kemCipherText,
		EncapsulationAlgorithm:     types.EncapsulationAlgorithmSpecMlKem,
	})
	if err != nil {
		return nil, fmt.Errorf("kmshpke/awskms: error decapsulating with KMS: %w", err)
	}
	if resp == nil {
		return nil, fmt.Errorf("kmshpke/awskms: empty Decapsulate response: %w", kmshpke.ErrIntegrityCheckFailed)
	}
	if resp.KeyId == nil || *resp.KeyId != pinnedKeyID {
		gotID := "<nil>"
		if resp.KeyId != nil {
			gotID = *resp.KeyId
		}
		return nil, fmt.Errorf("kmshpke/awskms: Decapsulate KeyId mismatch (expected %q, got %q): %w", pinnedKeyID, gotID, kmshpke.ErrIntegrityCheckFailed)
	}
	if resp.EncapsulationAlgorithm != types.EncapsulationAlgorithmSpecMlKem {
		return nil, fmt.Errorf("kmshpke/awskms: unexpected Decapsulate algorithm %q: %w", resp.EncapsulationAlgorithm, kmshpke.ErrIntegrityCheckFailed)
	}
	if len(resp.SharedSecret) != mlkem.SharedKeySize {
		return nil, fmt.Errorf("kmshpke/awskms: expected %d-byte shared secret, got %d: %w", mlkem.SharedKeySize, len(resp.SharedSecret), kmshpke.ErrInvalidSharedSecretSize)
	}

	return bytes.Clone(resp.SharedSecret), nil
}

type KMSDecapsulatorMLKEM768 struct {
	pinnedKeyID  string
	kMSClient    Client
	encapsulator *mlkem.EncapsulationKey768
	cfg          clientConfig
}

var _ crypto.Decapsulator = (*KMSDecapsulatorMLKEM768)(nil)

func NewDecapsulatorMLKEM768(kmsURI string, kmsClient Client, opts ...Option) (*KMSDecapsulatorMLKEM768, error) {
	if strings.TrimSpace(kmsURI) == "" || isNilClient(kmsClient) {
		return nil, fmt.Errorf("kmshpke/awskms: kmsURI and kmsClient are required: %w", kmshpke.ErrInvalidKMSConfig)
	}
	cfg, err := resolveConfig(opts)
	if err != nil {
		return nil, err
	}
	ek, resolvedID, err := fetchPublicKey768(cfg, kmsURI, kmsClient)
	if err != nil {
		return nil, err
	}
	return &KMSDecapsulatorMLKEM768{
		pinnedKeyID:  resolvedID,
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
		return nil, fmt.Errorf("kmshpke/awskms: uninitialized ML-KEM-768 decapsulator: %w", kmshpke.ErrInvalidKMSConfig)
	}
	return decapsulateWithKMS(k.cfg, k.pinnedKeyID, k.kMSClient, kemCipherText, mlkem.CiphertextSize768)
}

type KMSDecapsulatorMLKEM1024 struct {
	pinnedKeyID  string
	kMSClient    Client
	encapsulator *mlkem.EncapsulationKey1024
	cfg          clientConfig
}

var _ crypto.Decapsulator = (*KMSDecapsulatorMLKEM1024)(nil)

func NewDecapsulatorMLKEM1024(kmsURI string, kmsClient Client, opts ...Option) (*KMSDecapsulatorMLKEM1024, error) {
	if strings.TrimSpace(kmsURI) == "" || isNilClient(kmsClient) {
		return nil, fmt.Errorf("kmshpke/awskms: kmsURI and kmsClient are required: %w", kmshpke.ErrInvalidKMSConfig)
	}
	cfg, err := resolveConfig(opts)
	if err != nil {
		return nil, err
	}
	ek, resolvedID, err := fetchPublicKey1024(cfg, kmsURI, kmsClient)
	if err != nil {
		return nil, err
	}
	return &KMSDecapsulatorMLKEM1024{
		pinnedKeyID:  resolvedID,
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
		return nil, fmt.Errorf("kmshpke/awskms: uninitialized ML-KEM-1024 decapsulator: %w", kmshpke.ErrInvalidKMSConfig)
	}
	return decapsulateWithKMS(k.cfg, k.pinnedKeyID, k.kMSClient, kemCipherText, mlkem.CiphertextSize1024)
}

func NewEncapsulatorMLKEM768(publicKey []byte, kmsURI string, kmsClient Client, opts ...Option) (*mlkem.EncapsulationKey768, error) {
	cfg, err := resolveConfig(opts)
	if err != nil {
		return nil, err
	}

	if kmsURI != "" && strings.TrimSpace(kmsURI) == "" {
		return nil, fmt.Errorf("kmshpke/awskms: kmsURI cannot be whitespace-only: %w", kmshpke.ErrInvalidKMSConfig)
	}
	hasURI := kmsURI != ""
	hasClient := !isNilClient(kmsClient)

	if publicKey != nil {
		pemEK, err := kmshpke.ParseEncapsulationKey768FromSPKIPEM(publicKey)
		if err != nil {
			return nil, fmt.Errorf("kmshpke/awskms: invalid publicKey PEM: %w", err)
		}
		if hasURI || hasClient {
			if !hasURI || !hasClient {
				return nil, fmt.Errorf("kmshpke/awskms: both kmsURI and kmsClient must be provided when cross-verifying publicKey PEM: %w", kmshpke.ErrInvalidKMSConfig)
			}
			kmsEK, _, err := fetchPublicKey768(cfg, kmsURI, kmsClient)
			if err != nil {
				return nil, err
			}
			if err := kmshpke.ValidateEncapsulationKey768Match(pemEK, kmsEK); err != nil {
				return nil, fmt.Errorf("kmshpke/awskms: %w", err)
			}
		}
		return pemEK, nil
	}

	if !hasURI || !hasClient {
		return nil, fmt.Errorf("kmshpke/awskms: either publicKey PEM or both kmsURI and kmsClient must be provided: %w", kmshpke.ErrInvalidKMSConfig)
	}
	kmsEK, _, err := fetchPublicKey768(cfg, kmsURI, kmsClient)
	if err != nil {
		return nil, err
	}
	return kmsEK, nil
}

func NewEncapsulatorMLKEM1024(publicKey []byte, kmsURI string, kmsClient Client, opts ...Option) (*mlkem.EncapsulationKey1024, error) {
	cfg, err := resolveConfig(opts)
	if err != nil {
		return nil, err
	}

	if kmsURI != "" && strings.TrimSpace(kmsURI) == "" {
		return nil, fmt.Errorf("kmshpke/awskms: kmsURI cannot be whitespace-only: %w", kmshpke.ErrInvalidKMSConfig)
	}
	hasURI := kmsURI != ""
	hasClient := !isNilClient(kmsClient)

	if publicKey != nil {
		pemEK, err := kmshpke.ParseEncapsulationKey1024FromSPKIPEM(publicKey)
		if err != nil {
			return nil, fmt.Errorf("kmshpke/awskms: invalid publicKey PEM: %w", err)
		}
		if hasURI || hasClient {
			if !hasURI || !hasClient {
				return nil, fmt.Errorf("kmshpke/awskms: both kmsURI and kmsClient must be provided when cross-verifying publicKey PEM: %w", kmshpke.ErrInvalidKMSConfig)
			}
			kmsEK, _, err := fetchPublicKey1024(cfg, kmsURI, kmsClient)
			if err != nil {
				return nil, err
			}
			if err := kmshpke.ValidateEncapsulationKey1024Match(pemEK, kmsEK); err != nil {
				return nil, fmt.Errorf("kmshpke/awskms: %w", err)
			}
		}
		return pemEK, nil
	}

	if !hasURI || !hasClient {
		return nil, fmt.Errorf("kmshpke/awskms: either publicKey PEM or both kmsURI and kmsClient must be provided: %w", kmshpke.ErrInvalidKMSConfig)
	}
	kmsEK, _, err := fetchPublicKey1024(cfg, kmsURI, kmsClient)
	if err != nil {
		return nil, err
	}
	return kmsEK, nil
}
