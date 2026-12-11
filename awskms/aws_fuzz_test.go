package gcpkms

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/salrashid123/kmshpke"
)

type immutableAWSFuzzFixtures struct {
	arn768     string
	dk768      *mlkem.DecapsulationKey768
	pem768     []byte
	der768     []byte
	arn1024    string
	dk1024     *mlkem.DecapsulationKey1024
	pem1024    []byte
	der1024    []byte
	x25519Priv *ecdh.PrivateKey
	p256Priv   *ecdh.PrivateKey
	p384Priv   *ecdh.PrivateKey
}

func mustBuildAWSFuzzFixtures(tb testing.TB) *immutableAWSFuzzFixtures {
	tb.Helper()

	dk768, err := mlkem.GenerateKey768()
	if err != nil {
		tb.Fatalf("GenerateKey768: %v", err)
	}
	pem768, err := kmshpke.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(dk768.EncapsulationKey().Bytes(), kmshpke.MLKEM768_OID)
	if err != nil {
		tb.Fatalf("encode 768 PEM: %v", err)
	}
	blk768, _ := pem.Decode(pem768)

	dk1024, err := mlkem.GenerateKey1024()
	if err != nil {
		tb.Fatalf("GenerateKey1024: %v", err)
	}
	pem1024, err := kmshpke.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(dk1024.EncapsulationKey().Bytes(), kmshpke.MLKEM1024_OID)
	if err != nil {
		tb.Fatalf("encode 1024 PEM: %v", err)
	}
	blk1024, _ := pem.Decode(pem1024)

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

	return &immutableAWSFuzzFixtures{
		arn768:     "arn:aws:kms:us-east-2:123456789012:key/11111111-2222-3333-4444-555555555555",
		dk768:      dk768,
		pem768:     pem768,
		der768:     blk768.Bytes,
		arn1024:    "arn:aws:kms:us-east-2:123456789012:key/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		dk1024:     dk1024,
		pem1024:    pem1024,
		der1024:    blk1024.Bytes,
		x25519Priv: xPriv,
		p256Priv:   p256Priv,
		p384Priv:   p384Priv,
	}
}

func (fx *immutableAWSFuzzFixtures) newIsolatedClient() *fakeAWSKMSClient {
	return &fakeAWSKMSClient{
		keys: map[string]*fakeAWSKeyEntry{
			fx.arn768: {
				arn:     fx.arn768,
				spec:    types.KeySpecMlKem768,
				usage:   types.KeyUsageTypeEncapsulateDecapsulate,
				encAlgs: []types.EncapsulationAlgorithmSpec{types.EncapsulationAlgorithmSpecMlKem},
				spkiDER: fx.der768,
				decapFn: fx.dk768.Decapsulate,
			},
			fx.arn1024: {
				arn:     fx.arn1024,
				spec:    types.KeySpecMlKem1024,
				usage:   types.KeyUsageTypeEncapsulateDecapsulate,
				encAlgs: []types.EncapsulationAlgorithmSpec{types.EncapsulationAlgorithmSpecMlKem},
				spkiDER: fx.der1024,
				decapFn: fx.dk1024.Decapsulate,
			},
		},
		aliases: map[string]string{
			"alias/hpke-768":  fx.arn768,
			"alias/hpke-1024": fx.arn1024,
		},
	}
}

func selectHPKEKDF(sel uint8) hpke.KDF {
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

func selectHPKEAEAD(sel uint8) (hpke.AEAD, bool) {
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

func FuzzAWSKMSHPKERoundTripAndTamper(f *testing.F) {
	fx := mustBuildAWSFuzzFixtures(f)

	seed32 := bytes.Repeat([]byte{0x5A}, 32)
	f.Add(uint8(0), uint8(0), uint8(1), []byte("app-info"), []byte("msg-aad"), []byte("secret-payload"), seed32, uint8(0), uint16(0), byte(0x01))
	f.Add(uint8(1), uint8(2), uint8(2), []byte(""), []byte(""), []byte(""), seed32, uint8(0), uint16(5), byte(0x80))
	f.Add(uint8(2), uint8(3), uint8(0), []byte("shake-ctx"), []byte("aad-2"), []byte("streaming-check"), seed32, uint8(1), uint16(17), byte(0x40))
	f.Add(uint8(3), uint8(4), uint8(3), []byte("export-only-ctx"), []byte(""), []byte("ignored"), seed32, uint8(0), uint16(0), byte(0x01))
	f.Add(uint8(4), uint8(1), uint8(1), []byte("hybrid-xwing"), []byte("aad-h"), []byte("hybrid-pt"), seed32, uint8(2), uint16(3), byte(0x02))
	f.Add(uint8(5), uint8(0), uint8(0), []byte("bad-size"), []byte(""), []byte("pt"), seed32, uint8(5), uint16(99), byte(0x11))
	f.Add(uint8(6), uint8(2), uint8(1), []byte("fault-kms"), []byte("aad"), []byte("pt"), seed32, uint8(6), uint16(1), byte(0x04))

	f.Fuzz(func(t *testing.T, mode, kdfSel, aeadSel uint8, info, aad, plaintext, randSeed []byte, tamperOp uint8, tamperPos uint16, tamperMask byte) {
		if len(info) > 1024 || len(aad) > 1024 || len(plaintext) > 16384 {
			return
		}
		if tamperMask == 0 {
			tamperMask = 0x01
		}

		client := fx.newIsolatedClient()
		kdf := selectHPKEKDF(kdfSel)
		aead, exportOnly := selectHPKEAEAD(aeadSel)
		use1024 := (mode & 1) == 1
		keySource := (mode >> 1) % 4
		flow := (mode >> 3) % 4 // 0: single-shot, 1: streaming, 2: hybrid, 3: derandomized mlkemtest KAT

		var (
			hpkePub     hpke.PublicKey
			hpkePriv    hpke.PrivateKey
			encSize     int
			expectedARN string
			decap768    *KMSDecapsulatorMLKEM768
			decap1024   *KMSDecapsulatorMLKEM1024
			ek768       *mlkem.EncapsulationKey768
			ek1024      *mlkem.EncapsulationKey1024
			err         error
		)

		if !use1024 {
			expectedARN = fx.arn768
			encSize = mlkem.CiphertextSize768
			uri := fx.arn768
			if keySource == 3 {
				uri = "alias/hpke-768"
			}
			switch keySource {
			case 0:
				ek768, err = NewEncapsulatorMLKEM768(fx.pem768, "", nil)
			case 1, 3:
				ek768, err = NewEncapsulatorMLKEM768(nil, uri, client)
			default:
				ek768, err = NewEncapsulatorMLKEM768(fx.pem768, uri, client)
			}
			if err != nil {
				t.Fatalf("NewEncapsulatorMLKEM768: %v", err)
			}
			decap768, err = NewDecapsulatorMLKEM768(uri, client)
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
			expectedARN = fx.arn1024
			encSize = mlkem.CiphertextSize1024
			uri := fx.arn1024
			if keySource == 3 {
				uri = "alias/hpke-1024"
			}
			switch keySource {
			case 0:
				ek1024, err = NewEncapsulatorMLKEM1024(fx.pem1024, "", nil)
			case 1, 3:
				ek1024, err = NewEncapsulatorMLKEM1024(nil, uri, client)
			default:
				ek1024, err = NewEncapsulatorMLKEM1024(fx.pem1024, uri, client)
			}
			if err != nil {
				t.Fatalf("NewEncapsulatorMLKEM1024: %v", err)
			}
			decap1024, err = NewDecapsulatorMLKEM1024(uri, client)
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

		// Flow 3: Deterministic FIPS 203 mlkemtest Encaps_internal + implicit-rejection verification.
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
						t.Fatalf("Decapsulate768 valid KAT failed: %v", err)
					}
					if !bytes.Equal(gotSS, ss) {
						t.Fatalf("Decapsulate768 KAT shared secret mismatch")
					}
				} else {
					mutCT := bytes.Clone(ct)
					mutCT[int(tamperPos)%len(mutCT)] ^= tamperMask
					gotSS, err := decap768.Decapsulate(mutCT)
					if err != nil {
						t.Fatalf("FIPS 203 implicit rejection should return 32-byte pseudorandom key, got err: %v", err)
					}
					if len(gotSS) != mlkem.SharedKeySize || bytes.Equal(gotSS, ss) {
						t.Fatalf("FIPS 203 implicit rejection failed to diverge from original shared secret")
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
						t.Fatalf("Decapsulate1024 valid KAT failed: %v", err)
					}
					if !bytes.Equal(gotSS, ss) {
						t.Fatalf("Decapsulate1024 KAT shared secret mismatch")
					}
				} else {
					mutCT := bytes.Clone(ct)
					mutCT[int(tamperPos)%len(mutCT)] ^= tamperMask
					gotSS, err := decap1024.Decapsulate(mutCT)
					if err != nil {
						t.Fatalf("FIPS 203 implicit rejection (1024) should return 32-byte key, got err: %v", err)
					}
					if len(gotSS) != mlkem.SharedKeySize || bytes.Equal(gotSS, ss) {
						t.Fatalf("FIPS 203 implicit rejection (1024) failed to diverge")
					}
				}
			}
			return
		}

		op := tamperOp % 7

		// Op 5: Invalid encapsulated key length must fail locally with 0 KMS Decapsulate RPCs.
		if op == 5 {
			badLen := int(tamperPos) % (encSize + 256)
			if badLen == encSize {
				badLen = encSize - 1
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
				t.Fatalf("expected 0 KMS Decapsulate RPCs on invalid enc size, got %d", client.decapsulateCalls-before)
			}
			return
		}

		// Op 6: KMS Decapsulate response fault injection.
		if op == 6 {
			faultKind := tamperPos % 3
			client.overrideDecap = func(context.Context, *kms.DecapsulateInput) (*kms.DecapsulateOutput, error) {
				id := expectedARN
				switch faultKind {
				case 0:
					wrong := "arn:aws:kms:us-east-2:123456789012:key/spoofed"
					return &kms.DecapsulateOutput{
						KeyId:                  &wrong,
						EncapsulationAlgorithm: types.EncapsulationAlgorithmSpecMlKem,
						SharedSecret:           make([]byte, mlkem.SharedKeySize),
					}, nil
				case 1:
					return &kms.DecapsulateOutput{
						KeyId:                  &id,
						EncapsulationAlgorithm: types.EncapsulationAlgorithmSpec("INVALID"),
						SharedSecret:           make([]byte, mlkem.SharedKeySize),
					}, nil
				default:
					return &kms.DecapsulateOutput{
						KeyId:                  &id,
						EncapsulationAlgorithm: types.EncapsulationAlgorithmSpecMlKem,
						SharedSecret:           make([]byte, int(tamperMask)%mlkem.SharedKeySize),
					}, nil
				}
			}

			enc, _, err := hpke.NewSender(hpkePub, kdf, aead, info)
			if err != nil {
				t.Fatalf("NewSender: %v", err)
			}
			_, err = hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)
			if faultKind < 2 {
				if !errors.Is(err, kmshpke.ErrIntegrityCheckFailed) {
					t.Fatalf("expected ErrIntegrityCheckFailed, got %v", err)
				}
			} else {
				if !errors.Is(err, kmshpke.ErrInvalidSharedSecretSize) {
					t.Fatalf("expected ErrInvalidSharedSecretSize, got %v", err)
				}
			}
			return
		}

		// ExportOnly AEAD mode: verify secret export agreement & Seal/Open rejection.
		if exportOnly {
			enc, sender, err := hpke.NewSender(hpkePub, kdf, aead, info)
			if err != nil {
				t.Fatalf("NewSender(ExportOnly): %v", err)
			}
			if _, err := sender.Seal(aad, plaintext); err == nil {
				t.Fatalf("expected sender.Seal to fail in ExportOnly mode")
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
					// Hybrid ECDH point tampering in ctT can fail curve point validation directly.
					return
				}
				t.Fatalf("NewRecipient(ExportOnly): %v", err)
			}
			expLen := int(tamperPos%64) + 16
			sExp, err := sender.Export("kmshpke-fuzz-exporter", expLen)
			if err != nil {
				t.Fatalf("sender.Export: %v", err)
			}
			rExp, err := recipient.Export("kmshpke-fuzz-exporter", expLen)
			if err != nil {
				t.Fatalf("recipient.Export: %v", err)
			}
			if op == 0 || op == 2 || op == 4 {
				if !bytes.Equal(sExp, rExp) {
					t.Fatalf("ExportOnly secret mismatch on untampered context")
				}
			} else if bytes.Equal(sExp, rExp) {
				t.Fatalf("ExportOnly secrets unexpectedly matched despite tampered enc/info (op=%d)", op)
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

		// Streaming / Hybrid multi-message Sender / Recipient
		enc, sender, err := hpke.NewSender(hpkePub, kdf, aead, info)
		if err != nil {
			t.Fatalf("NewSender: %v", err)
		}
		sct1, err := sender.Seal(aad, plaintext)
		if err != nil {
			t.Fatalf("sender.Seal(1): %v", err)
		}
		sct2, err := sender.Seal(aad, plaintext)
		if err != nil {
			t.Fatalf("sender.Seal(2): %v", err)
		}

		openInfo := info
		mutEnc := bytes.Clone(enc)
		mutSCT1 := bytes.Clone(sct1)
		openAAD := aad
		switch op {
		case 1:
			mutEnc[int(tamperPos)%len(mutEnc)] ^= tamperMask
		case 2:
			mutSCT1[int(tamperPos)%len(mutSCT1)] ^= tamperMask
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

		got1, err := recipient.Open(openAAD, mutSCT1)
		if op == 0 {
			if err != nil {
				t.Fatalf("untampered recipient.Open(1) failed: %v", err)
			}
			if !bytes.Equal(got1, plaintext) {
				t.Fatalf("streaming msg 1 mismatch")
			}
			got2, err := recipient.Open(aad, sct2)
			if err != nil {
				t.Fatalf("untampered recipient.Open(2) failed: %v", err)
			}
			if !bytes.Equal(got2, plaintext) {
				t.Fatalf("streaming msg 2 mismatch")
			}
		} else if err == nil {
			t.Fatalf("expected tampered streaming recipient.Open (op=%d) to fail", op)
		}
	})
}

func FuzzAWSKMSPublicKeyAndConfigBoundary(f *testing.F) {
	fx := mustBuildAWSFuzzFixtures(f)

	if b, err := os.ReadFile(awskmsPublicKey768); err == nil {
		f.Add(b, fx.arn768, uint8(0), uint8(0), true, fx.der768, true)
	}
	f.Add(fx.pem768, fx.arn768, uint8(0), uint8(0), true, fx.der768, true)
	f.Add(fx.pem1024, fx.arn1024, uint8(1), uint8(0), true, fx.der1024, false)
	f.Add([]byte{}, "   ", uint8(2), uint8(1), false, []byte{0x30, 0x00}, true)

	specs := []types.KeySpec{
		types.KeySpecMlKem768,
		types.KeySpecMlKem1024,
		types.KeySpecMlKem512,
		types.KeySpecMlDsa65,
		types.KeySpecRsa2048,
	}
	usages := []types.KeyUsageType{
		types.KeyUsageTypeEncapsulateDecapsulate,
		types.KeyUsageTypeSignVerify,
		types.KeyUsageTypeEncryptDecrypt,
	}

	f.Fuzz(func(t *testing.T, rawPEM []byte, kmsURI string, specIdx, usageIdx uint8, includeAlg bool, rawDER []byte, use768 bool) {
		if len(rawPEM) > 16384 || len(rawDER) > 16384 || len(kmsURI) > 512 {
			return
		}

		client := fx.newIsolatedClient()
		client.overrideGetPub = func(_ context.Context, in *kms.GetPublicKeyInput) (*kms.GetPublicKeyOutput, error) {
			var algs []types.EncapsulationAlgorithmSpec
			if includeAlg {
				algs = []types.EncapsulationAlgorithmSpec{types.EncapsulationAlgorithmSpecMlKem}
			}
			id := ""
			if in != nil && in.KeyId != nil {
				id = *in.KeyId
			}
			return &kms.GetPublicKeyOutput{
				KeyId:                   &id,
				KeySpec:                 specs[int(specIdx)%len(specs)],
				KeyUsage:                usages[int(usageIdx)%len(usages)],
				EncapsulationAlgorithms: algs,
				PublicKey:               rawDER,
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
