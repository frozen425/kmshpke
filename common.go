package kmshpke

import (
	"crypto/mlkem"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
)

var (
	MLKEM512_OID  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
	MLKEM768_OID  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	MLKEM1024_OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
)

const (
	MLKEM512  = "ML-KEM-512"
	MLKEM768  = "ML-KEM-768"
	MLKEM1024 = "ML-KEM-1024"
)

//	PrivateKeyInfo ::= SEQUENCE {
//	  version                   Version,
//	  privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
//	  privateKey                PrivateKey,
//	  attributes           [0]  IMPLICIT Attributes OPTIONAL }
//
// Version ::= INTEGER
// PrivateKeyAlgorithmIdentifier ::= AlgorithmIdentifier
// PrivateKey ::= OCTET STRING
// Attributes ::= SET OF Attribute
type PrivateKeyInfo struct {
	Version             int
	PrivateKeyAlgorithm pkix.AlgorithmIdentifier
	PrivateKey          []byte      `asn1:""`                            // The actual key data, an OCTET STRING
	Attributes          []Attribute `asn1:"optional,tag:0,implicit,set"` // Optional attributes
}

//	Attribute ::= SEQUENCE {
//	  attrType OBJECT IDENTIFIER,
//	  attrValues SET OF AttributeValue }
//
// AttributeValue ::= ANY
type Attribute struct {
	Type asn1.ObjectIdentifier
	// This should be a SET OF ANY, but Go's asn1 parser can't handle slices of
	// RawValues. Use value() to get an AnySet of the value.
	RawValue []asn1.RawValue `asn1:"set"`
}

//	SubjectPublicKeyInfo  ::=  SEQUENCE  {
//	     algorithm            AlgorithmIdentifier,
//	     subjectPublicKey     BIT STRING  }
type SubjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

const ()

// given a PEM bytes, this returns MLKEM encapsulation bytes and the OID associated with this key type
func GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(in []byte) ([]byte, asn1.ObjectIdentifier, error) {

	pubPEMblock, rest := pem.Decode(in)
	if len(rest) != 0 {
		return nil, nil, fmt.Errorf("trailing data found during pemDecode")
	}

	var si SubjectPublicKeyInfo

	if rest, err := asn1.Unmarshal(pubPEMblock.Bytes, &si); err != nil {
		return nil, nil, fmt.Errorf("error unmarshaling publicKey PEM to asn1: %v", err)

	} else if len(rest) != 0 {
		return nil, nil, fmt.Errorf("error unmarshaling public PEM; rest not null")
	}

	if si.Algorithm.Algorithm.Equal(MLKEM768_OID) {
		ek, err := mlkem.NewEncapsulationKey768(si.PublicKey.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("error creating encapsulation key %v", err)
		}
		return ek.Bytes(), MLKEM768_OID, nil
	} else if si.Algorithm.Algorithm.Equal(MLKEM1024_OID) {
		ek, err := mlkem.NewEncapsulationKey1024(si.PublicKey.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("error creating encapsulation key %v", err)
		}
		return ek.Bytes(), MLKEM1024_OID, nil
	} else {
		return nil, nil, fmt.Errorf("error unsupported algorithm %s", si.Algorithm.Algorithm.String())
	}
}

// given an encapsulation key bytes and oid, return the bytes for a subjectPublicKey PEM
func GetSubjectPublicKeyInfoPEMFromEncapsulationKey(in []byte, keyoid asn1.ObjectIdentifier) ([]byte, error) {
	if keyoid.Equal(MLKEM768_OID) {
		if len(in) != 1184 {
			return nil, fmt.Errorf("keysize mismatch, expected key of size %d, got %d", 1184, len(in))
		}
		publicKey := SubjectPublicKeyInfo{
			Algorithm: pkix.AlgorithmIdentifier{
				Algorithm: keyoid,
			},
			PublicKey: asn1.BitString{
				BitLength: len(in),
				Bytes:     in,
			},
		}
		ppkb, err := asn1.Marshal(publicKey)
		if err != nil {
			return nil, fmt.Errorf("error marshalling key %v", err)
		}
		publicKeyBlock := &pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: ppkb,
		}
		return pem.EncodeToMemory(publicKeyBlock), nil
	} else if keyoid.Equal(MLKEM1024_OID) {
		if len(in) != 1568 {
			return nil, fmt.Errorf("keysize mismatch, expected key of size %d, got %d", 1568, len(in))
		}
		publicKey := SubjectPublicKeyInfo{
			Algorithm: pkix.AlgorithmIdentifier{
				Algorithm: keyoid,
			},
			PublicKey: asn1.BitString{
				BitLength: len(in),
				Bytes:     in,
			},
		}
		ppkb, err := asn1.Marshal(publicKey)
		if err != nil {
			return nil, fmt.Errorf("error marshalling key %v", err)
		}
		publicKeyBlock := &pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: ppkb,
		}
		return pem.EncodeToMemory(publicKeyBlock), nil
	} else {
		return nil, fmt.Errorf("error unsupported algorithm %s", keyoid.String())
	}
}
