package kmshpke

import (
	"bytes"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGoldenFixtureCertsCharacterization(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		relPath     string
		expectedOID asn1.ObjectIdentifier
		expectedLen int
	}{
		{
			name:        "AWS_KMS_MLKEM768",
			relPath:     filepath.Join("example", "certs", "pub-ml-kem-768-public-awskms.pem"),
			expectedOID: MLKEM768_OID,
			expectedLen: mlkem.EncapsulationKeySize768,
		},
		{
			name:        "GCP_KMS_MLKEM768",
			relPath:     filepath.Join("example", "certs", "pub-ml-kem-768-public-gcpkms.pem"),
			expectedOID: MLKEM768_OID,
			expectedLen: mlkem.EncapsulationKeySize768,
		},
		{
			name:        "GCP_KMS_MLKEM1024",
			relPath:     filepath.Join("example", "certs", "pub-ml-kem-1024-public-gcpkms.pem"),
			expectedOID: MLKEM1024_OID,
			expectedLen: mlkem.EncapsulationKeySize1024,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pemBytes, err := os.ReadFile(tc.relPath)
			if err != nil {
				t.Fatalf("os.ReadFile(%s): %v", tc.relPath, err)
			}

			raw, oid, err := GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(pemBytes)
			if err != nil {
				t.Fatalf("GetEncapsulationKeyFromSubjectPublicKeyInfoPEM failed: %v", err)
			}
			if !oid.Equal(tc.expectedOID) {
				t.Fatalf("expected OID %s, got %s", tc.expectedOID, oid)
			}
			if len(raw) != tc.expectedLen {
				t.Fatalf("expected raw key size %d, got %d", tc.expectedLen, len(raw))
			}

			reencodedPEM, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey(raw, oid)
			if err != nil {
				t.Fatalf("GetSubjectPublicKeyInfoPEMFromEncapsulationKey failed: %v", err)
			}
			if !bytes.Equal(bytes.TrimSpace(reencodedPEM), bytes.TrimSpace(pemBytes)) {
				t.Fatalf("re-encoded PEM diverged from golden fixture %s", tc.relPath)
			}

			// Verify trailing blank lines are tolerated on valid single-block PEMs.
			withTrailingNewlines := append(bytes.Clone(pemBytes), '\n', '\r', '\n')
			raw2, oid2, err := GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(withTrailingNewlines)
			if err != nil {
				t.Fatalf("expected trailing newlines to parse cleanly, got: %v", err)
			}
			if !bytes.Equal(raw, raw2) || !oid.Equal(oid2) {
				t.Fatalf("parsed output changed with trailing whitespace")
			}
		})
	}
}

func TestSPKIParsingNegativeSecurityVectors(t *testing.T) {
	t.Parallel()

	dk768, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("GenerateKey768: %v", err)
	}
	ek768Bytes := dk768.EncapsulationKey().Bytes()
	valid768PEM, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey(ek768Bytes, MLKEM768_OID)
	if err != nil {
		t.Fatalf("GetSubjectPublicKeyInfoPEMFromEncapsulationKey(768): %v", err)
	}
	valid768Block, _ := pem.Decode(valid768PEM)

	dk1024, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatalf("GenerateKey1024: %v", err)
	}
	ek1024Bytes := dk1024.EncapsulationKey().Bytes()
	valid1024PEM, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey(ek1024Bytes, MLKEM1024_OID)
	if err != nil {
		t.Fatalf("GetSubjectPublicKeyInfoPEMFromEncapsulationKey(1024): %v", err)
	}

	// Build a Draft CRYSTALS-Kyber-768 SPKI (valid 1184-byte polynomial payload, wrong OID).
	draftKyber768OID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 2, 267, 8, 6, 5}
	kyberDER, err := asn1.Marshal(SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: draftKyber768OID},
		PublicKey: asn1.BitString{Bytes: ek768Bytes, BitLength: len(ek768Bytes) * 8},
	})
	if err != nil {
		t.Fatalf("asn1.Marshal kyberDER: %v", err)
	}
	kyberPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: kyberDER})

	// Build SPKI with forbidden ASN.1 NULL parameter (violates RFC 9881 Section 3).
	withNullParamDER, err := asn1.Marshal(SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm:  MLKEM768_OID,
			Parameters: asn1.NullRawValue,
		},
		PublicKey: asn1.BitString{Bytes: ek768Bytes, BitLength: len(ek768Bytes) * 8},
	})
	if err != nil {
		t.Fatalf("asn1.Marshal withNullParamDER: %v", err)
	}
	withNullParamPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: withNullParamDER})

	// Build SPKI with non-zero BIT STRING padding bits (3 unused trailing bits, last byte zeroed in low 3 bits).
	paddedKeyBytes := bytes.Clone(ek768Bytes)
	paddedKeyBytes[len(paddedKeyBytes)-1] &^= 0x07
	nonAlignedDER, err := asn1.Marshal(SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: MLKEM768_OID},
		PublicKey: asn1.BitString{Bytes: paddedKeyBytes, BitLength: len(paddedKeyBytes)*8 - 3},
	})
	if err != nil {
		t.Fatalf("asn1.Marshal nonAlignedDER: %v", err)
	}
	nonAlignedPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: nonAlignedDER})

	// Build SPKI with an extra hidden inner field inside the outer SubjectPublicKeyInfo SEQUENCE.
	type extendedSPKI struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
		Extra     int
	}
	extraInnerFieldDER, err := asn1.Marshal(extendedSPKI{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: MLKEM768_OID},
		PublicKey: asn1.BitString{Bytes: ek768Bytes, BitLength: len(ek768Bytes) * 8},
		Extra:     42,
	})
	if err != nil {
		t.Fatalf("asn1.Marshal extraInnerFieldDER: %v", err)
	}
	extraInnerFieldPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: extraInnerFieldDER})

	// Build SPKI with unreduced FIPS 203 polynomial coefficients (>= q = 3329, all 0xFF).
	unreduced768DER, err := asn1.Marshal(SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: MLKEM768_OID},
		PublicKey: asn1.BitString{
			Bytes:     bytes.Repeat([]byte{0xFF}, mlkem.EncapsulationKeySize768),
			BitLength: mlkem.EncapsulationKeySize768 * 8,
		},
	})
	if err != nil {
		t.Fatalf("asn1.Marshal unreduced768DER: %v", err)
	}
	unreduced768PEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: unreduced768DER})

	// Build SPKI where MLKEM768_OID wraps an ML-KEM-1024 byte payload.
	sizeMismatchDER, err := asn1.Marshal(SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: MLKEM768_OID},
		PublicKey: asn1.BitString{Bytes: ek1024Bytes, BitLength: len(ek1024Bytes) * 8},
	})
	if err != nil {
		t.Fatalf("asn1.Marshal sizeMismatchDER: %v", err)
	}
	sizeMismatchPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: sizeMismatchDER})

	wrongTypePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: valid768Block.Bytes})
	withHeadersPEM := pem.EncodeToMemory(&pem.Block{
		Type:    "PUBLIC KEY",
		Headers: map[string]string{"X-Custom": "smuggled"},
		Bytes:   valid768Block.Bytes,
	})
	trailingDERPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: append(bytes.Clone(valid768Block.Bytes), 0x00),
	})

	negCases := []struct {
		name        string
		input       []byte
		expectedErr error
	}{
		{name: "NilInput_NoPanic", input: nil, expectedErr: ErrInvalidSPKI},
		{name: "EmptySlice_NoPanic", input: []byte{}, expectedErr: ErrInvalidSPKI},
		{name: "WhitespaceOnly_NoPanic", input: []byte("   \n\t\r\n "), expectedErr: ErrInvalidSPKI},
		{name: "PlainTextNotPEM", input: []byte("not a pem block"), expectedErr: ErrInvalidSPKI},
		{name: "PreambleBeforeBegin", input: append([]byte("preamble\n"), valid768PEM...), expectedErr: ErrInvalidSPKI},
		{name: "RepeatedUnclosedBeginSmuggling", input: append([]byte("-----BEGIN PUBLIC KEY-----\n"), valid768PEM...), expectedErr: ErrInvalidSPKI},
		{name: "MultiBlockPEMBundle", input: append(bytes.Clone(valid768PEM), valid1024PEM...), expectedErr: ErrInvalidSPKI},
		{name: "TrailingGarbageAfterPEM", input: append(bytes.Clone(valid768PEM), []byte("trailing")...), expectedErr: ErrInvalidSPKI},
		{name: "WrongPEMBlockType", input: wrongTypePEM, expectedErr: ErrInvalidSPKI},
		{name: "UnexpectedPEMHeaders", input: withHeadersPEM, expectedErr: ErrInvalidSPKI},
		{name: "TrailingBytesInsideDER", input: trailingDERPEM, expectedErr: ErrInvalidSPKI},
		{name: "DraftKyber768OIDConfusion", input: kyberPEM, expectedErr: ErrUnsupportedAlgorithm},
		{name: "ExplicitNullAlgorithmParameters", input: withNullParamPEM, expectedErr: ErrInvalidSPKI},
		{name: "NonByteAlignedBitString", input: nonAlignedPEM, expectedErr: ErrInvalidSPKI},
		{name: "ExtraInnerSequenceField", input: extraInnerFieldPEM, expectedErr: ErrInvalidSPKI},
		{name: "UnreducedFIPS203ModulusCoefficients", input: unreduced768PEM, expectedErr: ErrInvalidSPKI},
		{name: "OID768With1024Payload", input: sizeMismatchPEM, expectedErr: ErrInvalidSPKI},
		{name: "OversizedPEMAboveCeiling", input: bytes.Repeat([]byte("A"), MaxSPKIPEMBytes+1), expectedErr: ErrInvalidSPKI},
	}

	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(tc.input); !errors.Is(err, tc.expectedErr) {
				t.Fatalf("expected error wrapping %v, got %v", tc.expectedErr, err)
			}
			if _, err := ParseEncapsulationKey768FromSPKIPEM(tc.input); !errors.Is(err, tc.expectedErr) {
				t.Fatalf("ParseEncapsulationKey768FromSPKIPEM: expected error wrapping %v, got %v", tc.expectedErr, err)
			}
		})
	}

	// Cross-size typed parser rejection: valid 1024 PEM fed to 768 parser and vice versa.
	if _, err := ParseEncapsulationKey768FromSPKIPEM(valid1024PEM); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ML-KEM-1024 PEM on 768 parser to fail with ErrUnsupportedAlgorithm, got %v", err)
	}
	if _, err := ParseEncapsulationKey1024FromSPKIPEM(valid768PEM); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ML-KEM-768 PEM on 1024 parser to fail with ErrUnsupportedAlgorithm, got %v", err)
	}

	// DER boundary negative tests.
	if _, err := ParseEncapsulationKey768FromSPKIDER(nil); !errors.Is(err, ErrInvalidSPKI) {
		t.Fatalf("expected ErrInvalidSPKI on nil DER, got %v", err)
	}
	if _, err := ParseEncapsulationKey768FromSPKIDER(bytes.Repeat([]byte{0x30}, MaxSPKIDERBytes+1)); !errors.Is(err, ErrInvalidSPKI) {
		t.Fatalf("expected ErrInvalidSPKI on oversized DER, got %v", err)
	}
}

func TestEncodeSPKIFIPS203ValidationAndBitLength(t *testing.T) {
	t.Parallel()

	// Unreduced 0xFF coefficients must be rejected during encoding as well (FIPS 203 Section 7.2).
	if _, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey(
		bytes.Repeat([]byte{0xFF}, mlkem.EncapsulationKeySize768),
		MLKEM768_OID,
	); !errors.Is(err, ErrInvalidSPKI) {
		t.Fatalf("expected unreduced 768 key to fail FIPS 203 check with ErrInvalidSPKI, got %v", err)
	}

	if _, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey(
		bytes.Repeat([]byte{0xFF}, mlkem.EncapsulationKeySize1024),
		MLKEM1024_OID,
	); !errors.Is(err, ErrInvalidSPKI) {
		t.Fatalf("expected unreduced 1024 key to fail FIPS 203 check with ErrInvalidSPKI, got %v", err)
	}

	if _, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey([]byte{1, 2, 3}, MLKEM768_OID); !errors.Is(err, ErrInvalidSPKI) {
		t.Fatalf("expected short 768 key to fail with ErrInvalidSPKI, got %v", err)
	}
	if _, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey([]byte{1, 2, 3}, MLKEM1024_OID); !errors.Is(err, ErrInvalidSPKI) {
		t.Fatalf("expected short 1024 key to fail with ErrInvalidSPKI, got %v", err)
	}
	if _, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey(make([]byte, 800), MLKEM512_OID); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ML-KEM-512 OID to fail with ErrUnsupportedAlgorithm, got %v", err)
	}
}

func TestRandomizedRoundTripAndHPKEProperty(t *testing.T) {
	t.Parallel()

	for i := 0; i < 16; i++ {
		dk768, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatalf("GenerateKey768: %v", err)
		}
		pem768, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey(dk768.EncapsulationKey().Bytes(), MLKEM768_OID)
		if err != nil {
			t.Fatalf("encode 768: %v", err)
		}

		// Verify BitLength inside DER is exact bit count (1184 * 8 = 9472).
		blk, _ := pem.Decode(pem768)
		var spki SubjectPublicKeyInfo
		if _, err := asn1.Unmarshal(blk.Bytes, &spki); err != nil {
			t.Fatalf("asn1.Unmarshal: %v", err)
		}
		if spki.PublicKey.BitLength != mlkem.EncapsulationKeySize768*8 {
			t.Fatalf("expected BitLength %d, got %d", mlkem.EncapsulationKeySize768*8, spki.PublicKey.BitLength)
		}

		ek768, err := ParseEncapsulationKey768FromSPKIPEM(pem768)
		if err != nil {
			t.Fatalf("ParseEncapsulationKey768FromSPKIPEM: %v", err)
		}
		if err := ValidateEncapsulationKey768Match(ek768, dk768.EncapsulationKey()); err != nil {
			t.Fatalf("ValidateEncapsulationKey768Match failed on identical key: %v", err)
		}

		hpkePub, err := hpke.NewMLKEMPublicKey(ek768)
		if err != nil {
			t.Fatalf("NewMLKEMPublicKey: %v", err)
		}
		hpkePriv, err := hpke.NewMLKEMPrivateKey(dk768)
		if err != nil {
			t.Fatalf("NewMLKEMPrivateKey: %v", err)
		}
		pt := []byte("roundtrip-hpke-768-property")
		info := []byte("kmshpke-prop-context")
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

		// ML-KEM-1024 round-trip + HPKE Seal/Open
		dk1024, err := mlkem.GenerateKey1024()
		if err != nil {
			t.Fatalf("GenerateKey1024: %v", err)
		}
		pem1024, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey(dk1024.EncapsulationKey().Bytes(), MLKEM1024_OID)
		if err != nil {
			t.Fatalf("encode 1024: %v", err)
		}
		ek1024, err := ParseEncapsulationKey1024FromSPKIPEM(pem1024)
		if err != nil {
			t.Fatalf("ParseEncapsulationKey1024FromSPKIPEM: %v", err)
		}
		if err := ValidateEncapsulationKey1024Match(ek1024, dk1024.EncapsulationKey()); err != nil {
			t.Fatalf("ValidateEncapsulationKey1024Match failed: %v", err)
		}
		hpkePub1024, err := hpke.NewMLKEMPublicKey(ek1024)
		if err != nil {
			t.Fatalf("NewMLKEMPublicKey(1024): %v", err)
		}
		hpkePriv1024, err := hpke.NewMLKEMPrivateKey(dk1024)
		if err != nil {
			t.Fatalf("NewMLKEMPrivateKey(1024): %v", err)
		}
		ct1024, err := hpke.Seal(hpkePub1024, hpke.HKDFSHA512(), hpke.AES256GCM(), info, pt)
		if err != nil {
			t.Fatalf("hpke.Seal(1024): %v", err)
		}
		got1024, err := hpke.Open(hpkePriv1024, hpke.HKDFSHA512(), hpke.AES256GCM(), info, ct1024)
		if err != nil {
			t.Fatalf("hpke.Open(1024): %v", err)
		}
		if !bytes.Equal(got1024, pt) {
			t.Fatalf("1024 plaintext mismatch")
		}
	}

	// Mismatch & nil checks on constant-time validators.
	k1, _ := mlkem.GenerateKey768()
	k2, _ := mlkem.GenerateKey768()
	if err := ValidateEncapsulationKey768Match(k1.EncapsulationKey(), k2.EncapsulationKey()); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch, got %v", err)
	}
	if err := ValidateEncapsulationKey768Match(nil, k2.EncapsulationKey()); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch on nil key, got %v", err)
	}

	m1, _ := mlkem.GenerateKey1024()
	m2, _ := mlkem.GenerateKey1024()
	if err := ValidateEncapsulationKey1024Match(m1.EncapsulationKey(), m2.EncapsulationKey()); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch, got %v", err)
	}
	if err := ValidateEncapsulationKey1024Match(m1.EncapsulationKey(), nil); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch on nil key, got %v", err)
	}
}

// requireCostRatio verifies self-relative bounded/linear scaling without fixed wall-clock thresholds.
func requireCostRatio(t *testing.T, smallSize, largeSize int, maxMultiplier float64, fn func(size int)) {
	t.Helper()

	const (
		rounds = 5
		iters  = 400
	)
	// Warm up caches/allocator.
	for i := 0; i < 50; i++ {
		fn(smallSize)
		fn(largeSize)
	}

	var bestRatio float64
	for r := 0; r < rounds; r++ {
		startSmall := time.Now()
		for i := 0; i < iters; i++ {
			fn(smallSize)
		}
		dSmall := time.Since(startSmall)
		if dSmall <= 0 {
			dSmall = time.Nanosecond
		}

		startLarge := time.Now()
		for i := 0; i < iters; i++ {
			fn(largeSize)
		}
		dLarge := time.Since(startLarge)

		ratio := float64(dLarge) / float64(dSmall)
		if r == 0 || ratio < bestRatio {
			bestRatio = ratio
		}
	}

	sizeRatio := float64(largeSize) / float64(smallSize)
	allowed := sizeRatio * maxMultiplier
	if bestRatio > allowed {
		t.Fatalf("non-linear cost ratio %.2f exceeded allowed %.2f (small=%d, large=%d)", bestRatio, allowed, smallSize, largeSize)
	}
}

func TestOversizedInputBoundedScaling(t *testing.T) {
	const (
		smallBytes = 16 * 1024   // 16 KiB (> MaxSPKIPEMBytes)
		largeBytes = 512 * 1024  // 512 KiB (>= 256 KiB pathological input)
	)
	bufLarge := append([]byte("-----BEGIN PUBLIC KEY-----\n"), bytes.Repeat([]byte("A"), largeBytes)...)

	requireCostRatio(t, smallBytes, largeBytes, 1.5, func(size int) {
		_, _, err := GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(bufLarge[:size])
		if !errors.Is(err, ErrInvalidSPKI) {
			t.Fatalf("expected ErrInvalidSPKI, got %v", err)
		}
	})
}

func FuzzParseSPKIPEM(f *testing.F) {
	for _, rel := range []string{
		filepath.Join("example", "certs", "pub-ml-kem-768-public-awskms.pem"),
		filepath.Join("example", "certs", "pub-ml-kem-768-public-gcpkms.pem"),
		filepath.Join("example", "certs", "pub-ml-kem-1024-public-gcpkms.pem"),
	} {
		if b, err := os.ReadFile(rel); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte{})
	f.Add([]byte("-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		raw, oid, err := GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(data)
		if err != nil {
			return
		}
		reencoded, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey(raw, oid)
		if err != nil {
			t.Fatalf("parsed valid SPKI PEM but failed to re-encode: %v", err)
		}
		raw2, oid2, err := GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(reencoded)
		if err != nil {
			t.Fatalf("failed to re-parse canonical PEM: %v", err)
		}
		if !bytes.Equal(raw, raw2) || !oid.Equal(oid2) {
			t.Fatalf("round-trip mismatch after fuzz parse")
		}
	})
}

func FuzzParseSPKIDER(f *testing.F) {
	for _, rel := range []string{
		filepath.Join("example", "certs", "pub-ml-kem-768-public-awskms.pem"),
		filepath.Join("example", "certs", "pub-ml-kem-768-public-gcpkms.pem"),
		filepath.Join("example", "certs", "pub-ml-kem-1024-public-gcpkms.pem"),
	} {
		if b, err := os.ReadFile(rel); err == nil {
			if blk, _ := pem.Decode(b); blk != nil {
				f.Add(blk.Bytes)
			}
		}
	}
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, der []byte) {
		raw, oid, err := parseSPKIDER(der)
		if err != nil {
			return
		}
		reencodedPEM, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey(raw, oid)
		if err != nil {
			t.Fatalf("parsed valid DER but failed to re-encode: %v", err)
		}
		blk, _ := pem.Decode(reencodedPEM)
		if blk == nil || !bytes.Equal(blk.Bytes, der) {
			t.Fatalf("non-bijective DER accepted by parseSPKIDER")
		}
	})
}
