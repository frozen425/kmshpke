package kmshpke

import (
	"bytes"
	"crypto/mlkem"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

var (
	// Deprecated: ML-KEM-512 is not supported by Go's crypto/mlkem or crypto/hpke packages.
	// Use MLKEM768_OID or MLKEM1024_OID instead.
	MLKEM512_OID  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
	MLKEM768_OID  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	MLKEM1024_OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
)

const (
	// Deprecated: ML-KEM-512 is not supported by Go's crypto/mlkem or crypto/hpke packages.
	// Use MLKEM768 or MLKEM1024 instead.
	MLKEM512  = "ML-KEM-512"
	MLKEM768  = "ML-KEM-768"
	MLKEM1024 = "ML-KEM-1024"

	// MaxSPKIPEMBytes bounds untrusted PEM public key inputs before decoding.
	// A valid ML-KEM-1024 SubjectPublicKeyInfo PEM is ~2.2 KiB.
	MaxSPKIPEMBytes = 8192

	// MaxSPKIDERBytes bounds untrusted DER SubjectPublicKeyInfo inputs before ASN.1 unmarshaling.
	// A valid ML-KEM-1024 SubjectPublicKeyInfo DER is 1,590 bytes.
	MaxSPKIDERBytes = 4096

	// DefaultRPCTimeout is the default per-call deadline applied to outbound KMS RPCs
	// when the caller's context does not already carry an earlier deadline.
	DefaultRPCTimeout = 15 * time.Second
)

var (
	ErrInvalidSPKI             = errors.New("kmshpke: invalid SubjectPublicKeyInfo")
	ErrUnsupportedAlgorithm    = errors.New("kmshpke: unsupported ML-KEM algorithm")
	ErrKeyMismatch             = errors.New("kmshpke: provided PEM public key does not match KMS public key")
	ErrIntegrityCheckFailed    = errors.New("kmshpke: KMS response integrity verification failed")
	ErrInvalidCiphertextSize   = errors.New("kmshpke: invalid ML-KEM ciphertext size")
	ErrInvalidSharedSecretSize = errors.New("kmshpke: invalid ML-KEM shared secret size")
	ErrInvalidKMSConfig        = errors.New("kmshpke: invalid KMS URI or client configuration")
)

// Deprecated: PrivateKeyInfo is retained only for v0.0.1 API backward compatibility.
// KMS-backed ML-KEM private keys remain non-exportable inside cloud HSM/KMS boundaries.
type PrivateKeyInfo struct {
	Version             int
	PrivateKeyAlgorithm pkix.AlgorithmIdentifier
	PrivateKey          []byte      `asn1:""`
	Attributes          []Attribute `asn1:"optional,tag:0,implicit,set"`
}

// Deprecated: Attribute is retained only for v0.0.1 API backward compatibility.
type Attribute struct {
	Type     asn1.ObjectIdentifier
	RawValue []asn1.RawValue `asn1:"set"`
}

// SubjectPublicKeyInfo represents an RFC 5280 / RFC 9881 X.509 SubjectPublicKeyInfo SEQUENCE.
type SubjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// decodeSPKIPEMToDER strictly validates an RFC 7468 "PUBLIC KEY" PEM block and returns its DER payload.
func decodeSPKIPEMToDER(in []byte) ([]byte, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("%w: empty PEM input", ErrInvalidSPKI)
	}
	if len(in) > MaxSPKIPEMBytes {
		return nil, fmt.Errorf("%w: PEM input length %d exceeds %d-byte limit", ErrInvalidSPKI, len(in), MaxSPKIPEMBytes)
	}

	trimmed := bytes.TrimSpace(in)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		return nil, fmt.Errorf("%w: unexpected data before PEM header", ErrInvalidSPKI)
	}
	if bytes.Count(trimmed, []byte("-----BEGIN ")) != 1 || bytes.Count(trimmed, []byte("-----END ")) != 1 {
		return nil, fmt.Errorf("%w: multiple or unclosed PEM delimiters", ErrInvalidSPKI)
	}

	block, rest := pem.Decode(trimmed)
	if block == nil {
		return nil, fmt.Errorf("%w: no valid PEM block found", ErrInvalidSPKI)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%w: trailing data found after PEM block", ErrInvalidSPKI)
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("%w: unexpected PEM block type %q (expected \"PUBLIC KEY\")", ErrInvalidSPKI, block.Type)
	}
	if len(block.Headers) != 0 {
		return nil, fmt.Errorf("%w: unexpected PEM headers in SubjectPublicKeyInfo block", ErrInvalidSPKI)
	}
	return block.Bytes, nil
}

// parseSPKIDER strictly parses and canonically verifies an RFC 9881 ML-KEM SubjectPublicKeyInfo DER payload.
func parseSPKIDER(der []byte) ([]byte, asn1.ObjectIdentifier, error) {
	if len(der) == 0 {
		return nil, nil, fmt.Errorf("%w: empty DER input", ErrInvalidSPKI)
	}
	if len(der) > MaxSPKIDERBytes {
		return nil, nil, fmt.Errorf("%w: DER input length %d exceeds %d-byte limit", ErrInvalidSPKI, len(der), MaxSPKIDERBytes)
	}

	var si SubjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &si)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: asn1 unmarshal failed: %w", ErrInvalidSPKI, err)
	}
	if len(rest) != 0 {
		return nil, nil, fmt.Errorf("%w: trailing data after SubjectPublicKeyInfo DER", ErrInvalidSPKI)
	}
	// RFC 9881 Section 3: For ML-KEM SubjectPublicKeyInfo, AlgorithmIdentifier.parameters MUST be absent.
	if len(si.Algorithm.Parameters.FullBytes) != 0 {
		return nil, nil, fmt.Errorf("%w: ML-KEM AlgorithmIdentifier parameters must be absent", ErrInvalidSPKI)
	}
	if si.PublicKey.BitLength != len(si.PublicKey.Bytes)*8 {
		return nil, nil, fmt.Errorf("%w: SubjectPublicKeyInfo BIT STRING must be byte-aligned", ErrInvalidSPKI)
	}

	// Enforce injective DER canonicalization to reject extra inner SEQUENCE fields or non-canonical BER encodings.
	canonicalDER, err := asn1.Marshal(SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: si.Algorithm.Algorithm,
		},
		PublicKey: asn1.BitString{
			Bytes:     si.PublicKey.Bytes,
			BitLength: len(si.PublicKey.Bytes) * 8,
		},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: canonical DER verification failed: %w", ErrInvalidSPKI, err)
	}
	if !bytes.Equal(canonicalDER, der) {
		return nil, nil, fmt.Errorf("%w: non-canonical SubjectPublicKeyInfo DER encoding", ErrInvalidSPKI)
	}

	switch {
	case si.Algorithm.Algorithm.Equal(MLKEM768_OID):
		ek, err := mlkem.NewEncapsulationKey768(si.PublicKey.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid ML-KEM-768 encapsulation key: %w", ErrInvalidSPKI, err)
		}
		return ek.Bytes(), asn1.ObjectIdentifier(append([]int(nil), MLKEM768_OID...)), nil
	case si.Algorithm.Algorithm.Equal(MLKEM1024_OID):
		ek, err := mlkem.NewEncapsulationKey1024(si.PublicKey.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid ML-KEM-1024 encapsulation key: %w", ErrInvalidSPKI, err)
		}
		return ek.Bytes(), asn1.ObjectIdentifier(append([]int(nil), MLKEM1024_OID...)), nil
	default:
		return nil, nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, si.Algorithm.Algorithm.String())
	}
}

// GetEncapsulationKeyFromSubjectPublicKeyInfoPEM parses a PEM-encoded SubjectPublicKeyInfo
// and returns the FIPS 203-validated ML-KEM encapsulation key bytes and algorithm OID.
func GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(in []byte) ([]byte, asn1.ObjectIdentifier, error) {
	der, err := decodeSPKIPEMToDER(in)
	if err != nil {
		return nil, nil, err
	}
	return parseSPKIDER(der)
}

// ParseEncapsulationKey768FromSPKIPEM parses and validates an ML-KEM-768 encapsulation key from SPKI PEM bytes.
func ParseEncapsulationKey768FromSPKIPEM(in []byte) (*mlkem.EncapsulationKey768, error) {
	der, err := decodeSPKIPEMToDER(in)
	if err != nil {
		return nil, err
	}
	return ParseEncapsulationKey768FromSPKIDER(der)
}

// ParseEncapsulationKey1024FromSPKIPEM parses and validates an ML-KEM-1024 encapsulation key from SPKI PEM bytes.
func ParseEncapsulationKey1024FromSPKIPEM(in []byte) (*mlkem.EncapsulationKey1024, error) {
	der, err := decodeSPKIPEMToDER(in)
	if err != nil {
		return nil, err
	}
	return ParseEncapsulationKey1024FromSPKIDER(der)
}

// ParseEncapsulationKey768FromSPKIDER parses and validates an ML-KEM-768 encapsulation key from SPKI DER bytes.
func ParseEncapsulationKey768FromSPKIDER(der []byte) (*mlkem.EncapsulationKey768, error) {
	raw, oid, err := parseSPKIDER(der)
	if err != nil {
		return nil, err
	}
	if !oid.Equal(MLKEM768_OID) {
		return nil, fmt.Errorf("%w: expected OID %s (ML-KEM-768), got %s", ErrUnsupportedAlgorithm, MLKEM768_OID.String(), oid.String())
	}
	return mlkem.NewEncapsulationKey768(raw)
}

// ParseEncapsulationKey1024FromSPKIDER parses and validates an ML-KEM-1024 encapsulation key from SPKI DER bytes.
func ParseEncapsulationKey1024FromSPKIDER(der []byte) (*mlkem.EncapsulationKey1024, error) {
	raw, oid, err := parseSPKIDER(der)
	if err != nil {
		return nil, err
	}
	if !oid.Equal(MLKEM1024_OID) {
		return nil, fmt.Errorf("%w: expected OID %s (ML-KEM-1024), got %s", ErrUnsupportedAlgorithm, MLKEM1024_OID.String(), oid.String())
	}
	return mlkem.NewEncapsulationKey1024(raw)
}

// ValidateEncapsulationKey768Match verifies in constant time that two ML-KEM-768 encapsulation keys are identical.
func ValidateEncapsulationKey768Match(a, b *mlkem.EncapsulationKey768) error {
	if a == nil || b == nil {
		return fmt.Errorf("%w: nil encapsulation key", ErrKeyMismatch)
	}
	if subtle.ConstantTimeCompare(a.Bytes(), b.Bytes()) != 1 {
		return ErrKeyMismatch
	}
	return nil
}

// ValidateEncapsulationKey1024Match verifies in constant time that two ML-KEM-1024 encapsulation keys are identical.
func ValidateEncapsulationKey1024Match(a, b *mlkem.EncapsulationKey1024) error {
	if a == nil || b == nil {
		return fmt.Errorf("%w: nil encapsulation key", ErrKeyMismatch)
	}
	if subtle.ConstantTimeCompare(a.Bytes(), b.Bytes()) != 1 {
		return ErrKeyMismatch
	}
	return nil
}

// GetSubjectPublicKeyInfoPEMFromEncapsulationKey validates raw ML-KEM encapsulation key bytes
// per NIST FIPS 203 Section 7.2 and encodes them into a canonical RFC 9881 SubjectPublicKeyInfo PEM block.
func GetSubjectPublicKeyInfoPEMFromEncapsulationKey(in []byte, keyoid asn1.ObjectIdentifier) ([]byte, error) {
	var validatedBytes []byte
	var canonicalOID asn1.ObjectIdentifier

	switch {
	case keyoid.Equal(MLKEM768_OID):
		if len(in) != mlkem.EncapsulationKeySize768 {
			return nil, fmt.Errorf("%w: keysize mismatch, expected %d bytes, got %d", ErrInvalidSPKI, mlkem.EncapsulationKeySize768, len(in))
		}
		ek, err := mlkem.NewEncapsulationKey768(in)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid ML-KEM-768 encapsulation key: %w", ErrInvalidSPKI, err)
		}
		validatedBytes = ek.Bytes()
		canonicalOID = MLKEM768_OID
	case keyoid.Equal(MLKEM1024_OID):
		if len(in) != mlkem.EncapsulationKeySize1024 {
			return nil, fmt.Errorf("%w: keysize mismatch, expected %d bytes, got %d", ErrInvalidSPKI, mlkem.EncapsulationKeySize1024, len(in))
		}
		ek, err := mlkem.NewEncapsulationKey1024(in)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid ML-KEM-1024 encapsulation key: %w", ErrInvalidSPKI, err)
		}
		validatedBytes = ek.Bytes()
		canonicalOID = MLKEM1024_OID
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, keyoid.String())
	}

	publicKey := SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: canonicalOID,
		},
		PublicKey: asn1.BitString{
			BitLength: len(validatedBytes) * 8,
			Bytes:     validatedBytes,
		},
	}
	der, err := asn1.Marshal(publicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: error marshaling SubjectPublicKeyInfo: %w", ErrInvalidSPKI, err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	}), nil
}
