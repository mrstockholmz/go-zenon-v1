package crypto

import (
	"crypto/sha256"
	"errors"
)

var (
	ErrInvalidBIP340Pubkey = errors.New("crypto: invalid BIP-340 x-only public key")
	ErrInvalidBIP340Aux    = errors.New("crypto: invalid BIP-340 auxiliary randomness length")
	ErrBIP340SignFailure   = errors.New("crypto: BIP-340 signing produced degenerate nonce")
)

var (
	bip340TagAux       = sha256.Sum256([]byte("BIP0340/aux"))
	bip340TagNonce     = sha256.Sum256([]byte("BIP0340/nonce"))
	bip340TagChallenge = sha256.Sum256([]byte("BIP0340/challenge"))
)

func bip340TaggedHash(tagHash [32]byte, parts ...[]byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write(tagHash[:])
	_, _ = h.Write(tagHash[:])
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func liftXPoint(pk32 []byte) (feSecp, feSecp, error) {
	if len(pk32) != 32 {
		return feSecpZero, feSecpZero, ErrInvalidBIP340Pubkey
	}
	x, ok := feSecpFromBE32(pk32)
	if !ok {
		return feSecpZero, feSecpZero, ErrInvalidBIP340Pubkey
	}
	// Note: x == 0 yields 0^3 + 7 = 7 (non-residue mod p), rejected by secpLiftXParity.
	y, ok := secpLiftXParity(x, false)
	if !ok {
		return feSecpZero, feSecpZero, ErrInvalidBIP340Pubkey
	}
	return x, y, nil
}

// LiftX lifts a 32-byte BIP-340 x-only public key to the secp256k1 point (X, Y) with even Y.
func LiftX(pk32 []byte) (xBytes, yBytes [32]byte, err error) {
	x, y, err := liftXPoint(pk32)
	if err != nil {
		return xBytes, yBytes, err
	}
	return toBE32(x), toBE32(y), nil
}

// BIP340Pubkey returns the 32-byte x-only BIP-340 public key for a 32-byte secret scalar.
func BIP340Pubkey(priv32 []byte) ([32]byte, error) {
	var out [32]byte
	if len(priv32) != 32 {
		return out, ErrInvalidSecp256k1Scalar
	}
	d, ok := scSecpFromBE32Strict(priv32)
	if !ok {
		return out, ErrInvalidSecp256k1Scalar
	}
	px, _, ok := jacScalarBaseMult(d).toAffine()
	if !ok {
		return out, ErrInvalidSecp256k1Scalar
	}
	return toBE32(px), nil
}

// VerifyBIP340 verifies a 64-byte BIP-340 Schnorr signature against a 32-byte x-only
// public key and raw 32-byte message msg32 using legacy go-zenon / btcec/v2
// verification rules (rejecting challenge hashes >= secp256k1.N).
// Consensus rule: msg32 is hashed directly into BIP0340/challenge with NO extra SHA-256 pre-hash.
func VerifyBIP340(pk32, msg32, sig64 []byte) bool {
	if len(pk32) != 32 || len(msg32) != 32 || len(sig64) != 64 {
		return false
	}
	chalHash := bip340TaggedHash(bip340TagChallenge, sig64[0:32], pk32, msg32)
	return VerifyBIP340WithChallenge(pk32, sig64, chalHash, false)
}

// VerifyBIP340Strict verifies a 64-byte BIP-340 Schnorr signature reducing the
// 256-bit challenge hash modulo secp256k1.N per BIP-340 Step 5 (#163, enforced
// post-DynamicPlasmaSpork).
func VerifyBIP340Strict(pk32, msg32, sig64 []byte) bool {
	if len(pk32) != 32 || len(msg32) != 32 || len(sig64) != 64 {
		return false
	}
	chalHash := bip340TaggedHash(bip340TagChallenge, sig64[0:32], pk32, msg32)
	return VerifyBIP340WithChallenge(pk32, sig64, chalHash, true)
}

// VerifyBIP340WithChallenge verifies a 64-byte BIP-340 signature against an
// explicit 32-byte BIP0340/challenge hash, either rejecting challenge >= N
// (!strictModN, pre-spork btcec/v2 compatibility) or reducing modulo N
// (strictModN, BIP-340 Step 5).
func VerifyBIP340WithChallenge(pk32, sig64 []byte, chalHash [32]byte, strictModN bool) bool {
	if len(pk32) != 32 || len(sig64) != 64 {
		return false
	}
	px, py, err := liftXPoint(pk32)
	if err != nil {
		return false
	}

	r, okR := feSecpFromBE32(sig64[0:32])
	if !okR {
		return false
	}
	sRaw := fromBE32(sig64[32:64])
	if cmp256(sRaw, secpN) >= 0 {
		return false
	}
	s := scSecp(sRaw)

	eRaw := fromBE32(chalHash[:])
	var e scSecp
	if !strictModN {
		if cmp256(eRaw, secpN) >= 0 {
			return false
		}
		e = scSecp(eRaw)
	} else {
		e = scSecpReduce256(eRaw)
	}

	R := fastMulAddPublic(s, scSecpNeg(e), feFromArr(px), feFromArr(py))
	if R.isInf() {
		return false
	}
	// Fast Jacobian X check (R.x == r * R.z^2) rejects invalid signatures without a field inversion.
	z2 := feSqr(R.z)
	if feMul(feFromArr(r), z2) != R.x {
		return false
	}
	zInv := feInvPublic(R.z)
	zInv3 := feMul(feSqr(zInv), zInv)
	ry := feMul(R.y, zInv3)
	if ry.isOdd() {
		return false
	}
	return true
}

// SignBIP340 computes a BIP-340 Schnorr signature over a raw 32-byte message msg32
// using secret key priv32 and 32-byte auxiliary randomness auxRand32.
func SignBIP340(priv32, msg32, auxRand32 []byte) ([64]byte, error) {
	var sig [64]byte
	if len(priv32) != 32 {
		return sig, ErrInvalidSecp256k1Scalar
	}
	if len(msg32) != 32 {
		return sig, ErrInvalidSecp256k1Digest
	}
	if len(auxRand32) != 32 {
		return sig, ErrInvalidBIP340Aux
	}

	dPrime, ok := scSecpFromBE32Strict(priv32)
	if !ok {
		return sig, ErrInvalidSecp256k1Scalar
	}
	px, py, ok := jacScalarBaseMult(dPrime).toAffine()
	if !ok {
		return sig, ErrInvalidSecp256k1Scalar
	}
	dNeg := scSecpNeg(dPrime)
	d := dPrime
	fe256CMov((*[4]uint64)(&d), (*[4]uint64)(&dNeg), py[0]&1)

	dBytes := toBE32(d)
	pxBytes := toBE32(px)

	auxHash := bip340TaggedHash(bip340TagAux, auxRand32)
	var t [32]byte
	for i := 0; i < 32; i++ {
		t[i] = dBytes[i] ^ auxHash[i]
	}

	nonceHash := bip340TaggedHash(bip340TagNonce, t[:], pxBytes[:], msg32)
	kPrime := scSecpReduce256(fromBE32(nonceHash[:]))
	if isZero256(kPrime) {
		return sig, ErrBIP340SignFailure
	}

	rx, ry, ok := jacScalarBaseMult(kPrime).toAffine()
	if !ok {
		return sig, ErrBIP340SignFailure
	}
	kNeg := scSecpNeg(kPrime)
	k := kPrime
	fe256CMov((*[4]uint64)(&k), (*[4]uint64)(&kNeg), ry[0]&1)

	rxBytes := toBE32(rx)
	chalHash := bip340TaggedHash(bip340TagChallenge, rxBytes[:], pxBytes[:], msg32)
	eRaw := fromBE32(chalHash[:])
	if cmp256(eRaw, secpN) >= 0 {
		return sig, ErrBIP340SignFailure
	}
	e := scSecp(eRaw)

	s := scSecpAdd(k, scSecpMul(e, d))
	sBytes := toBE32(s)

	copy(sig[0:32], rxBytes[:])
	copy(sig[32:64], sBytes[:])

	if !VerifyBIP340(pxBytes[:], msg32, sig[:]) {
		return [64]byte{}, ErrBIP340SignFailure
	}
	return sig, nil
}
