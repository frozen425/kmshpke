package gcpkms

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/rand"
	"errors"
	"os"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/salrashid123/kmshpke"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type immutableGCPFuzzFixtures struct {
	uri768     string
	dk768      *mlkem.DecapsulationKey768
	raw768     []byte
	pem768     []byte
	uri1024    string
	dk1024     *mlkem.DecapsulationKey1024
	raw1024    []byte
	pem1024    []byte
	x25519Priv *ecdh.PrivateKey
	p256Priv   *ecdh.PrivateKey
	p384Priv   *ecdh.PrivateKey
}

func mustBuildGCPFuzzFixtures(tb testing.TB) *immutableGCPFuzzFixtures {
	tb.Helper()

	dk768, err := mlkem.GenerateKey768()
	if err != nil {
		tb.Fatalf("GenerateKey768: %v", err)
	}
	raw768 := dk768.EncapsulationKey().Bytes()
	pem768, err := kmshpke.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(raw768, kmshpke.MLKEM768_OID)
	if err != nil {
		tb.Fatalf("encode 768 PEM: %v", err)
	}

	dk1024, err := mlkem.GenerateKey1024()
	if err != nil {
		tb.Fatalf("GenerateKey1024: %v", err)
	}
	raw1024 := dk1024.EncapsulationKey().Bytes()
	pem1024, err := kmshpke.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(raw1024, kmshpke.MLKEM1024_OID)
	if err != nil {
		tb.Fatalf("encode 1024 PEM: %v", err)
	}

	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatalf("X25519 GenerateKey: %v", err)
	}
	p256Priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatalf("P256 GenerateKey: %v", err)
	}
	p384Priv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatalf("P384 GenerateKey: %v", err)
	}

	return &immutableGCPFuzzFixtures{
		uri768:     "projects/fuzz-proj/locations/global/keyRings/kr/cryptoKeys/k768/cryptoKeyVersions/1",
		dk768:      dk768,
		raw768:     raw768,
		pem768:     pem768,
		uri1024:    "projects/fuzz-proj/locations/global/keyRings/kr/cryptoKeys/k1024/cryptoKeyVersions/1",
		dk1024:     dk1024,
		raw1024:    raw1024,
		pem1024:    pem1024,
		x25519Priv: xPriv,
		p256Priv:   p256Priv,
		p384Priv:   p384Priv,
	}
}

func (fx *immutableGCPFuzzFixtures) newIsolatedClient() *fakeGCPKMSClient {
	return &fakeGCPKMSClient{
		keys: map[string]*fakeGCPKeyEntry{
			fx.uri768: {
				name:    fx.uri768,
				alg:     kmspb.CryptoKeyVersion_ML_KEM_768,
				rawPub:  fx.raw768,
				decapFn: fx.dk768.Decapsulate,
			},
			fx.uri1024: {
				name:    fx.uri1024,
				alg:     kmspb.CryptoKeyVersion_ML_KEM_1024,
				rawPub:  fx.raw1024,
				decapFn: fx.dk1024.Decapsulate,
			},
		},
	}
}

func selectGCPHPKEKDF(sel uint8) hpke.KDF {
	switch sel % 5 {
	case 0:
		return hpke.HKDFSHA256()
	case 1:
		return hpke.HKDFSHA384()
	case 2:
		return hpke.HKDFSHA512()
	case 3:
		return hpke.SHAKE128()
	default:
		return hpke.SHAKE256()
	}
}

func selectGCPHPKEAEAD(sel uint8) (hpke.AEAD, bool) {
	switch sel % 4 {
	case 0:
		return hpke.AES128GCM(), false
	case 1:
		return hpke.AES256GCM(), false
	case 2:
		return hpke.ChaCha20Poly1305(), false
	default:
		return hpke.ExportOnly(), true
	}
}

func FuzzGCPKMSHPKERoundTripAndCRC32C(f *testing.F) {
	fx := mustBuildGCPFuzzFixtures(f)

	seed32 := bytes.Repeat([]byte{0xA5}, 32)
	f.Add(uint8(0), uint8(0), uint8(1), []byte("gcp-info"), []byte("gcp-aad"), []byte("gcp-secret"), seed32, uint8(0), uint16(0), byte(0x01))
	f.Add(uint8(1), uint8(2), uint8(2), []byte(""), []byte(""), []byte(""), seed32, uint8(0), uint16(7), byte(0x80))
	f.Add(uint8(2), uint8(4), uint8(0), []byte("shake256-ctx"), []byte("aad"), []byte("stream-payload"), seed32, uint8(1), uint16(33), byte(0x20))
	f.Add(uint8(3), uint8(3), uint8(3), []byte("export-ctx"), []byte(""), []byte(""), seed32, uint8(0), uint16(8), byte(0x01))
	f.Add(uint8(4), uint8(1), uint8(1), []byte("hybrid-p256"), []byte("aad-h"), []byte("hybrid-data"), seed32, uint8(2), uint16(5), byte(0x04))
	f.Add(uint8(5), uint8(0), uint8(1), []byte("short-enc"), []byte(""), []byte("pt"), seed32, uint8(5), uint16(12), byte(0x03))
	f.Add(uint8(6), uint8(2), uint8(1), []byte("crc32c-fault"), []byte("aad"), []byte("pt"), seed32, uint8(6), uint16(2), byte(0x10))

	f.Fuzz(func(t *testing.T, mode, kdfSel, aeadSel uint8, info, aad, plaintext, randSeed []byte, tamperOp uint8, tamperPos uint16, tamperMask byte) {
		if len(info) > 1024 || len(aad) > 1024 || len(plaintext) > 16384 {
			return
		}
		if tamperMask == 0 {
			tamperMask = 0x01
		}

		client := fx.newIsolatedClient()
		kdf := selectGCPHPKEKDF(kdfSel)
		aead, exportOnly := selectGCPHPKEAEAD(aeadSel)
		use1024 := (mode & 1) == 1
		keySource := (mode >> 1) % 3
		flow := (mode >> 3) % 4 // 0: single-shot, 1: streaming, 2: hybrid, 3: derandomized mlkemtest KAT

		var (
			hpkePub     hpke.PublicKey
			hpkePriv    hpke.PrivateKey
			encSize     int
			expectedURI string
			decap768    *KMSDecapsulatorMLKEM768
			decap1024   *KMSDecapsulatorMLKEM1024
			ek768       *mlkem.EncapsulationKey768
			ek1024      *mlkem.EncapsulationKey1024
			err         error
		)

		if !use1024 {
			expectedURI = fx.uri768
			encSize = mlkem.CiphertextSize768
			switch keySource {
			case 0:
				ek768, err = NewEncapsulatorMLKEM768(fx.pem768, "", nil)
			case 1:
				ek768, err = NewEncapsulatorMLKEM768(nil, fx.uri768, client)
			default:
				ek768, err = NewEncapsulatorMLKEM768(fx.pem768, fx.uri768, client)
			}
			if err != nil {
				t.Fatalf("NewEncapsulatorMLKEM768: %v", err)
			}
			decap768, err = NewDecapsulatorMLKEM768(fx.uri768, client)
			if err != nil {
				t.Fatalf("NewDecapsulatorMLKEM768: %v", err)
			}

			if flow == 2 {
				tKey := fx.x25519Priv
				if (mode>>5)&1 == 1 {
					tKey = fx.p256Priv
					encSize += 65
				} else {
					encSize += 32
				}
				hpkePub, err = hpke.NewHybridPublicKey(ek768, tKey.PublicKey())
				if err != nil {
					t.Fatalf("NewHybridPublicKey(768): %v", err)
				}
				hpkePriv, err = hpke.NewHybridPrivateKey(decap768, tKey)
				if err != nil {
					t.Fatalf("NewHybridPrivateKey(768): %v", err)
				}
			} else {
				hpkePub, err = hpke.NewMLKEMPublicKey(ek768)
				if err != nil {
					t.Fatalf("NewMLKEMPublicKey(768): %v", err)
				}
				hpkePriv, err = hpke.NewMLKEMPrivateKey(decap768)
				if err != nil {
					t.Fatalf("NewMLKEMPrivateKey(768): %v", err)
				}
			}
		} else {
			expectedURI = fx.uri1024
			encSize = mlkem.CiphertextSize1024
			switch keySource {
			case 0:
				ek1024, err = NewEncapsulatorMLKEM1024(fx.pem1024, "", nil)
			case 1:
				ek1024, err = NewEncapsulatorMLKEM1024(nil, fx.uri1024, client)
			default:
				ek1024, err = NewEncapsulatorMLKEM1024(fx.pem1024, fx.uri1024, client)
			}
			if err != nil {
				t.Fatalf("NewEncapsulatorMLKEM1024: %v", err)
			}
			decap1024, err = NewDecapsulatorMLKEM1024(fx.uri1024, client)
			if err != nil {
				t.Fatalf("NewDecapsulatorMLKEM1024: %v", err)
			}

			if flow == 2 {
				encSize += 97
				hpkePub, err = hpke.NewHybridPublicKey(ek1024, fx.p384Priv.PublicKey())
				if err != nil {
					t.Fatalf("NewHybridPublicKey(1024): %v", err)
				}
				hpkePriv, err = hpke.NewHybridPrivateKey(decap1024, fx.p384Priv)
				if err != nil {
					t.Fatalf("NewHybridPrivateKey(1024): %v", err)
				}
			} else {
				hpkePub, err = hpke.NewMLKEMPublicKey(ek1024)
				if err != nil {
					t.Fatalf("NewMLKEMPublicKey(1024): %v", err)
				}
				hpkePriv, err = hpke.NewMLKEMPrivateKey(decap1024)
				if err != nil {
					t.Fatalf("NewMLKEMPrivateKey(1024): %v", err)
				}
			}
		}

		// Flow 3: Deterministic FIPS 203 mlkemtest Encaps_internal + CRC32C-verified KMS Decapsulate.
		if flow == 3 && len(randSeed) >= 32 {
			r32 := randSeed[:32]
			if !use1024 {
				ss, ct, err := mlkemtest.Encapsulate768(ek768, r32)
				if err != nil {
					t.Fatalf("mlkemtest.Encapsulate768: %v", err)
				}
				if tamperOp%2 == 0 {
					gotSS, err := decap768.Decapsulate(ct)
					if err != nil {
						t.Fatalf("Decapsulate768 KAT failed: %v", err)
					}
					if !bytes.Equal(gotSS, ss) {
						t.Fatalf("Decapsulate768 KAT shared secret mismatch")
					}
				} else {
					mutCT := bytes.Clone(ct)
					mutCT[int(tamperPos)%len(mutCT)] ^= tamperMask
					gotSS, err := decap768.Decapsulate(mutCT)
					if err != nil {
						t.Fatalf("FIPS 203 implicit rejection failed: %v", err)
					}
					if len(gotSS) != mlkem.SharedKeySize || bytes.Equal(gotSS, ss) {
						t.Fatalf("FIPS 203 implicit rejection did not diverge")
					}
				}
			} else {
				ss, ct, err := mlkemtest.Encapsulate1024(ek1024, r32)
				if err != nil {
					t.Fatalf("mlkemtest.Encapsulate1024: %v", err)
				}
				if tamperOp%2 == 0 {
					gotSS, err := decap1024.Decapsulate(ct)
					if err != nil {
						t.Fatalf("Decapsulate1024 KAT failed: %v", err)
					}
					if !bytes.Equal(gotSS, ss) {
						t.Fatalf("Decapsulate1024 KAT shared secret mismatch")
					}
				} else {
					mutCT := bytes.Clone(ct)
					mutCT[int(tamperPos)%len(mutCT)] ^= tamperMask
					gotSS, err := decap1024.Decapsulate(mutCT)
					if err != nil {
						t.Fatalf("FIPS 203 implicit rejection (1024) failed: %v", err)
					}
					if len(gotSS) != mlkem.SharedKeySize || bytes.Equal(gotSS, ss) {
						t.Fatalf("FIPS 203 implicit rejection (1024) did not diverge")
					}
				}
			}
			return
		}

		op := tamperOp % 7

		// Op 5: Invalid encapsulated key length must fail locally with 0 GCP KMS RPCs.
		if op == 5 {
			badLen := int(tamperPos) % (encSize + 256)
			if badLen == encSize {
				badLen = encSize + 1
			}
			before := client.decapsulateCalls
			_, err := hpke.NewRecipient(make([]byte, badLen), hpkePriv, kdf, aead, info)
			if flow == 2 {
				if err == nil {
					t.Fatalf("hybrid len=%d (expected %d): expected error, got nil", badLen, encSize)
				}
			} else if !errors.Is(err, kmshpke.ErrInvalidCiphertextSize) {
				t.Fatalf("len=%d (expected %d): expected ErrInvalidCiphertextSize, got %v", badLen, encSize, err)
			}
			if client.decapsulateCalls != before {
				t.Fatalf("expected 0 GCP Decapsulate RPCs on invalid enc size, got %d", client.decapsulateCalls-before)
			}
			return
		}

		// Op 6: GCP KMS CRC32C, VerifiedCiphertextCrc32C, Name, and SharedSecret length fault injection.
		if op == 6 {
			faultKind := tamperPos % 6
			client.overrideDecap = func(_ context.Context, req *kmspb.DecapsulateRequest) (*kmspb.DecapsulateResponse, error) {
				// Also verify outgoing request always includes exact Castagnoli CRC32C!
				if req.CiphertextCrc32C == nil || req.CiphertextCrc32C.Value != crc32cChecksum(req.Ciphertext) {
					t.Fatalf("outgoing DecapsulateRequest missing valid CiphertextCrc32C")
				}
				validSS := bytes.Repeat([]byte{tamperMask}, mlkem.SharedKeySize)
				validCRC := crc32cChecksum(validSS)

				switch faultKind {
				case 0: // 1-bit flip in SharedSecret without updating CRC32C
					corruptSS := bytes.Clone(validSS)
					corruptSS[int(tamperPos)%len(corruptSS)] ^= tamperMask
					return &kmspb.DecapsulateResponse{
						Name:                     expectedURI,
						SharedSecret:             corruptSS,
						SharedSecretCrc32C:       &validCRC,
						VerifiedCiphertextCrc32C: true,
					}, nil
				case 1: // VerifiedCiphertextCrc32C == false
					return &kmspb.DecapsulateResponse{
						Name:                     expectedURI,
						SharedSecret:             validSS,
						SharedSecretCrc32C:       &validCRC,
						VerifiedCiphertextCrc32C: false,
					}, nil
				case 2: // Out-of-range / high-bit / negative int64 SharedSecretCrc32C
					badCRC := validCRC ^ (int64(1) << 33)
					return &kmspb.DecapsulateResponse{
						Name:                     expectedURI,
						SharedSecret:             validSS,
						SharedSecretCrc32C:       &badCRC,
						VerifiedCiphertextCrc32C: true,
					}, nil
				case 3: // Nil SharedSecretCrc32C
					return &kmspb.DecapsulateResponse{
						Name:                     expectedURI,
						SharedSecret:             validSS,
						SharedSecretCrc32C:       nil,
						VerifiedCiphertextCrc32C: true,
					}, nil
				case 4: // Confused-deputy Name mismatch
					return &kmspb.DecapsulateResponse{
						Name:                     expectedURI + "-spoofed",
						SharedSecret:             validSS,
						SharedSecretCrc32C:       &validCRC,
						VerifiedCiphertextCrc32C: true,
					}, nil
				default: // Valid CRC32C over wrong-length SharedSecret (0..31 bytes)
					shortSS := make([]byte, int(tamperMask)%mlkem.SharedKeySize)
					shortCRC := crc32cChecksum(shortSS)
					return &kmspb.DecapsulateResponse{
						Name:                     expectedURI,
						SharedSecret:             shortSS,
						SharedSecretCrc32C:       &shortCRC,
						VerifiedCiphertextCrc32C: true,
					}, nil
				}
			}

			enc, _, err := hpke.NewSender(hpkePub, kdf, aead, info)
			if err != nil {
				t.Fatalf("NewSender: %v", err)
			}
			_, err = hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)
			if faultKind < 5 {
				if !errors.Is(err, kmshpke.ErrIntegrityCheckFailed) {
					t.Fatalf("faultKind=%d: expected ErrIntegrityCheckFailed, got %v", faultKind, err)
				}
			} else {
				if !errors.Is(err, kmshpke.ErrInvalidSharedSecretSize) {
					t.Fatalf("expected ErrInvalidSharedSecretSize, got %v", err)
				}
			}
			return
		}

		// ExportOnly AEAD mode
		if exportOnly {
			enc, sender, err := hpke.NewSender(hpkePub, kdf, aead, info)
			if err != nil {
				t.Fatalf("NewSender(ExportOnly): %v", err)
			}
			openInfo := info
			if op == 3 {
				openInfo = append(bytes.Clone(info), tamperMask)
			}
			if op == 1 {
				enc = bytes.Clone(enc)
				enc[int(tamperPos)%len(enc)] ^= tamperMask
			}
			recipient, err := hpke.NewRecipient(enc, hpkePriv, kdf, aead, openInfo)
			if err != nil {
				if op == 1 && flow == 2 {
					return
				}
				t.Fatalf("NewRecipient(ExportOnly): %v", err)
			}
			expLen := int(tamperPos%64) + 16
			sExp, err := sender.Export("gcpkms-fuzz-exporter", expLen)
			if err != nil {
				t.Fatalf("sender.Export: %v", err)
			}
			rExp, err := recipient.Export("gcpkms-fuzz-exporter", expLen)
			if err != nil {
				t.Fatalf("recipient.Export: %v", err)
			}
			if op == 0 || op == 2 || op == 4 {
				if !bytes.Equal(sExp, rExp) {
					t.Fatalf("ExportOnly secret mismatch")
				}
			} else if bytes.Equal(sExp, rExp) {
				t.Fatalf("ExportOnly secrets unexpectedly matched despite tampering (op=%d)", op)
			}
			return
		}

		// Single-shot hpke.Seal / hpke.Open
		if flow == 0 {
			ct, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
			if err != nil {
				t.Fatalf("hpke.Seal: %v", err)
			}
			openInfo := info
			mutCT := bytes.Clone(ct)
			switch op {
			case 1:
				mutCT[int(tamperPos)%encSize] ^= tamperMask
			case 2:
				bodyLen := len(mutCT) - encSize
				mutCT[encSize+(int(tamperPos)%bodyLen)] ^= tamperMask
			case 3:
				openInfo = append(bytes.Clone(info), tamperMask)
			}

			got, err := hpke.Open(hpkePriv, kdf, aead, openInfo, mutCT)
			if op == 0 || op == 4 {
				if err != nil {
					t.Fatalf("untampered hpke.Open failed: %v", err)
				}
				if !bytes.Equal(got, plaintext) {
					t.Fatalf("single-shot plaintext mismatch")
				}
			} else if err == nil {
				t.Fatalf("expected tampered single-shot hpke.Open (op=%d) to fail", op)
			}
			return
		}

		// Streaming / Hybrid Sender / Recipient
		enc, sender, err := hpke.NewSender(hpkePub, kdf, aead, info)
		if err != nil {
			t.Fatalf("NewSender: %v", err)
		}
		sct, err := sender.Seal(aad, plaintext)
		if err != nil {
			t.Fatalf("sender.Seal: %v", err)
		}

		openInfo := info
		mutEnc := bytes.Clone(enc)
		mutSCT := bytes.Clone(sct)
		openAAD := aad
		switch op {
		case 1:
			mutEnc[int(tamperPos)%len(mutEnc)] ^= tamperMask
		case 2:
			mutSCT[int(tamperPos)%len(mutSCT)] ^= tamperMask
		case 3:
			openInfo = append(bytes.Clone(info), tamperMask)
		case 4:
			openAAD = append(bytes.Clone(aad), tamperMask)
		}

		recipient, err := hpke.NewRecipient(mutEnc, hpkePriv, kdf, aead, openInfo)
		if err != nil {
			if op == 1 && flow == 2 {
				return
			}
			t.Fatalf("NewRecipient: %v", err)
		}
		got, err := recipient.Open(openAAD, mutSCT)
		if op == 0 {
			if err != nil {
				t.Fatalf("untampered recipient.Open failed: %v", err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Fatalf("streaming plaintext mismatch")
			}
		} else if err == nil {
			t.Fatalf("expected tampered streaming recipient.Open (op=%d) to fail", op)
		}
	})
}

func FuzzGCPKMSPublicKeyAndCRC32CBoundary(f *testing.F) {
	fx := mustBuildGCPFuzzFixtures(f)

	if b, err := os.ReadFile(gcpkmsPublicKey768); err == nil {
		f.Add(b, fx.uri768, fx.uri768, int32(kmspb.CryptoKeyVersion_ML_KEM_768), int32(kmspb.PublicKey_NIST_PQC), fx.raw768, int64(0), false, true)
	}
	if b, err := os.ReadFile(gcpkmsPublicKey1024); err == nil {
		f.Add(b, fx.uri1024, fx.uri1024, int32(kmspb.CryptoKeyVersion_ML_KEM_1024), int32(kmspb.PublicKey_NIST_PQC), fx.raw1024, int64(0), false, false)
	}
	f.Add([]byte{}, "   ", "", int32(0), int32(0), []byte{0xFF}, int64(1), true, true)

	f.Fuzz(func(t *testing.T, rawPEM []byte, kmsURI, respName string, algVal, fmtVal int32, pubData []byte, crcDelta int64, nilCRC, use768 bool) {
		if len(rawPEM) > 16384 || len(pubData) > 16384 || len(kmsURI) > 512 || len(respName) > 512 {
			return
		}

		client := fx.newIsolatedClient()
		client.overrideGetPub = func(context.Context, *kmspb.GetPublicKeyRequest) (*kmspb.PublicKey, error) {
			var csum *wrapperspb.Int64Value
			if !nilCRC {
				csum = wrapperspb.Int64(crc32cChecksum(pubData) ^ crcDelta)
			}
			return &kmspb.PublicKey{
				Name:            respName,
				Algorithm:       kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm(algVal),
				PublicKeyFormat: kmspb.PublicKey_PublicKeyFormat(fmtVal),
				PublicKey: &kmspb.ChecksummedData{
					Data:           pubData,
					Crc32CChecksum: csum,
				},
			}, nil
		}

		var pemArg []byte
		if len(rawPEM) > 0 {
			pemArg = rawPEM
		}

		if use768 {
			if ek, err := NewEncapsulatorMLKEM768(pemArg, kmsURI, client); err == nil {
				if len(ek.Bytes()) != mlkem.EncapsulationKeySize768 {
					t.Fatalf("unexpected 768 encapsulator size %d", len(ek.Bytes()))
				}
				if _, err := hpke.NewMLKEMPublicKey(ek); err != nil {
					t.Fatalf("accepted 768 key rejected by hpke.NewMLKEMPublicKey: %v", err)
				}
			}
			if decap, err := NewDecapsulatorMLKEM768(kmsURI, client); err == nil {
				if decap.Encapsulator() == nil || len(decap.Encapsulator().Bytes()) != mlkem.EncapsulationKeySize768 {
					t.Fatalf("accepted 768 decapsulator has invalid Encapsulator()")
				}
				if _, err := hpke.NewMLKEMPrivateKey(decap); err != nil {
					t.Fatalf("accepted 768 decapsulator rejected by hpke.NewMLKEMPrivateKey: %v", err)
				}
			}
		} else {
			if ek, err := NewEncapsulatorMLKEM1024(pemArg, kmsURI, client); err == nil {
				if len(ek.Bytes()) != mlkem.EncapsulationKeySize1024 {
					t.Fatalf("unexpected 1024 encapsulator size %d", len(ek.Bytes()))
				}
				if _, err := hpke.NewMLKEMPublicKey(ek); err != nil {
					t.Fatalf("accepted 1024 key rejected by hpke.NewMLKEMPublicKey: %v", err)
				}
			}
			if decap, err := NewDecapsulatorMLKEM1024(kmsURI, client); err == nil {
				if decap.Encapsulator() == nil || len(decap.Encapsulator().Bytes()) != mlkem.EncapsulationKeySize1024 {
					t.Fatalf("accepted 1024 decapsulator has invalid Encapsulator()")
				}
				if _, err := hpke.NewMLKEMPrivateKey(decap); err != nil {
					t.Fatalf("accepted 1024 decapsulator rejected by hpke.NewMLKEMPrivateKey: %v", err)
				}
			}
		}
	})
}
