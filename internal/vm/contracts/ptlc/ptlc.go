// Package ptlc implements the PtlcContract embedded contract
// (z1qxemdeddedxptlcxxxxxxxxxxxxxxxxx6lqady) per spec/07 §4.
package ptlc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/0x3639/go-zenon-v1/internal/codec/abi"
	"github.com/0x3639/go-zenon-v1/internal/common"
	"github.com/0x3639/go-zenon-v1/internal/crypto"
	"github.com/0x3639/go-zenon-v1/internal/nom"
	"github.com/0x3639/go-zenon-v1/internal/storage"
	"github.com/0x3639/go-zenon-v1/internal/types"
	"github.com/0x3639/go-zenon-v1/internal/vm/abi_common"
	"github.com/0x3639/go-zenon-v1/internal/vm/vmerr"
)

// PtlcContract storage key prefixes inside [0x04] (spec/07 §4).
const (
	PrefixPtlcInfo        byte = 0x01 // [0x01] || id[32] (33B)
	PrefixPtlcReclaimLock byte = 0x02 // [0x02] || id[32] (33B)
)

// Supported PTLC point types (spec/07 §4).
const (
	PointTypeEd25519        uint8 = 0 // 32B lock, 64B sig, reclaim allowed
	PointTypeBIP340         uint8 = 1 // 32B x-only lock, 64B Schnorr sig, reclaim allowed
	PointTypeSecp256k1Point uint8 = 2 // 33B compressed lock, 32B scalar, forbidden as reclaim lock
)

const (
	unlockDomainPrefix  = "zenon-ptlc-unlock:v1"  // 20 bytes
	reclaimDomainPrefix = "zenon-ptlc-reclaim:v1" // 21 bytes
)

// secp256k1 field prime p = 2^256 - 2^32 - 977 and group order n (32-byte BE),
// used to validate BIP-340 signature (r < p, s < n) BEFORE lift_x (spec/07 §4).
var (
	secp256k1PBytes = [32]byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
	}
	secp256k1NBytes = [32]byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
		0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
		0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
	}
)

// Canonical 4-byte FIPS-202 SHA3-256 method selectors for PtlcContract (spec/07 §4).
// Note: PtlcContract exposes 6 methods total and intentionally omits Allow/DenyProxyUnlock.
var (
	SelectorCreate                = [4]byte{0x22, 0xce, 0xc8, 0xee} // Create(int64,uint8,bytes,address)
	SelectorCreateWithReclaimLock = [4]byte{0x58, 0x9d, 0x76, 0x0a} // CreateWithReclaimLock(int64,uint8,bytes,address,uint8,bytes)
	SelectorUnlock                = [4]byte{0xd3, 0x37, 0x91, 0xd3} // Unlock(hash,bytes)
	SelectorProxyUnlock           = [4]byte{0x8b, 0xff, 0xc2, 0x16} // ProxyUnlock(hash,address,bytes)
	SelectorReclaim               = [4]byte{0x7e, 0x00, 0x3c, 0x8d} // Reclaim(hash)
	SelectorReclaimWithSignature  = [4]byte{0x98, 0x5e, 0x59, 0x4e} // ReclaimWithSignature(hash,bytes)
)

const ptlcABISchemaJSON = `[
	{"type":"function","name":"Create","inputs":[
		{"name":"expirationTime","type":"int64"},
		{"name":"pointType","type":"uint8"},
		{"name":"pointLock","type":"bytes"},
		{"name":"destination","type":"address"}
	]},
	{"type":"function","name":"CreateWithReclaimLock","inputs":[
		{"name":"expirationTime","type":"int64"},
		{"name":"pointType","type":"uint8"},
		{"name":"pointLock","type":"bytes"},
		{"name":"destination","type":"address"},
		{"name":"reclaimPointType","type":"uint8"},
		{"name":"reclaimPointLock","type":"bytes"}
	]},
	{"type":"function","name":"Unlock","inputs":[
		{"name":"id","type":"hash"},
		{"name":"signature","type":"bytes"}
	]},
	{"type":"function","name":"ProxyUnlock","inputs":[
		{"name":"id","type":"hash"},
		{"name":"destination","type":"address"},
		{"name":"signature","type":"bytes"}
	]},
	{"type":"function","name":"Reclaim","inputs":[
		{"name":"id","type":"hash"}
	]},
	{"type":"function","name":"ReclaimWithSignature","inputs":[
		{"name":"id","type":"hash"},
		{"name":"signature","type":"bytes"}
	]},
	{"type":"variable","name":"ptlcInfo","inputs":[
		{"name":"timeLocked","type":"address"},
		{"name":"tokenStandard","type":"tokenStandard"},
		{"name":"amount","type":"uint256"},
		{"name":"expirationTime","type":"int64"},
		{"name":"pointType","type":"uint8"},
		{"name":"pointLock","type":"bytes"},
		{"name":"destination","type":"address"}
	]},
	{"type":"variable","name":"ptlcReclaimLock","inputs":[
		{"name":"pointType","type":"uint8"},
		{"name":"pointLock","type":"bytes"}
	]}
]`

var ptlcABIOnce = sync.OnceValue(func() abi.ABI {
	parsed, err := abi.ParseJSON([]byte(ptlcABISchemaJSON))
	if err != nil {
		panic(fmt.Sprintf("ptlc: invalid static ABI schema: %v", err))
	}
	return parsed
})

// ABI returns the immutable parsed ABI for PtlcContract.
func ABI() abi.ABI {
	return ptlcABIOnce()
}

// -----------------------------------------------------------------------------
// Storage Keys, Records & CRUD Helpers (spec/07 §4)
// -----------------------------------------------------------------------------

// PtlcInfoKey builds [0x01] || id[32] (33 bytes).
func PtlcInfoKey(id types.Hash) [1 + types.HashSize]byte {
	var k [1 + types.HashSize]byte
	k[0] = PrefixPtlcInfo
	copy(k[1:], id[:])
	return k
}

// PtlcReclaimLockKey builds [0x02] || id[32] (33 bytes).
func PtlcReclaimLockKey(id types.Hash) [1 + types.HashSize]byte {
	var k [1 + types.HashSize]byte
	k[0] = PrefixPtlcReclaimLock
	copy(k[1:], id[:])
	return k
}

// PtlcInfo represents [0x01] || id -> ptlcInfo(...).
type PtlcInfo struct {
	Id             types.Hash
	TimeLocked     types.Address
	TokenStandard  types.ZenonTokenStandard
	Amount         common.Uint256
	ExpirationTime int64
	PointType      uint8
	PointLock      []byte
	Destination    types.Address
}

// PtlcReclaimLock represents [0x02] || id -> ptlcReclaimLock(uint8 pointType, bytes pointLock).
type PtlcReclaimLock struct {
	Id        types.Hash
	PointType uint8
	PointLock []byte
}

// CreateParam holds decoded arguments for Ptlc.Create.
type CreateParam struct {
	ExpirationTime int64
	PointType      uint8
	PointLock      []byte
	Destination    types.Address
}

// CreateWithReclaimLockParam holds decoded arguments for Ptlc.CreateWithReclaimLock.
type CreateWithReclaimLockParam struct {
	ExpirationTime   int64
	PointType        uint8
	PointLock        []byte
	Destination      types.Address
	ReclaimPointType uint8
	ReclaimPointLock []byte
}

// UnlockParam holds decoded arguments for Ptlc.Unlock and Ptlc.ReclaimWithSignature.
type UnlockParam struct {
	Id        types.Hash
	Signature []byte
}

// ProxyUnlockParam holds decoded arguments for Ptlc.ProxyUnlock.
type ProxyUnlockParam struct {
	Id          types.Hash
	Destination types.Address
	Signature   []byte
}

func getRaw(ctx abi_common.VmContext, key []byte) ([]byte, bool, error) {
	raw, err := ctx.GetStorage(key)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if len(raw) == 0 {
		return nil, false, nil
	}
	return raw, true, nil
}

// GetPtlcInfo loads [0x01] || id, returning vmerr.ErrDataNonExistent if absent.
func GetPtlcInfo(ctx abi_common.VmContext, id types.Hash) (*PtlcInfo, error) {
	k := PtlcInfoKey(id)
	raw, ok, err := getRaw(ctx, k[:])
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, vmerr.ErrDataNonExistent
	}
	info := &PtlcInfo{Id: id}
	if err := ABI().UnpackVariable(info, "ptlcInfo", raw); err != nil {
		return nil, err
	}
	return info, nil
}

// SavePtlcInfo encodes and writes [0x01] || info.Id.
func SavePtlcInfo(ctx abi_common.VmContext, info *PtlcInfo) error {
	packed, err := ABI().PackVariable(
		"ptlcInfo",
		info.TimeLocked,
		info.TokenStandard,
		info.Amount,
		info.ExpirationTime,
		info.PointType,
		info.PointLock,
		info.Destination,
	)
	if err != nil {
		return err
	}
	k := PtlcInfoKey(info.Id)
	return ctx.SetStorage(k[:], packed)
}

// DeletePtlcInfo deletes [0x01] || id.
func DeletePtlcInfo(ctx abi_common.VmContext, id types.Hash) error {
	k := PtlcInfoKey(id)
	return ctx.DeleteStorage(k[:])
}

// GetPtlcReclaimLock loads [0x02] || id, returning (nil, false, nil) if absent.
func GetPtlcReclaimLock(ctx abi_common.VmContext, id types.Hash) (*PtlcReclaimLock, bool, error) {
	k := PtlcReclaimLockKey(id)
	raw, ok, err := getRaw(ctx, k[:])
	if err != nil || !ok {
		return nil, false, err
	}
	rl := &PtlcReclaimLock{Id: id}
	if err := ABI().UnpackVariable(rl, "ptlcReclaimLock", raw); err != nil {
		return nil, false, err
	}
	return rl, true, nil
}

// SavePtlcReclaimLock encodes and writes [0x02] || rl.Id.
func SavePtlcReclaimLock(ctx abi_common.VmContext, rl *PtlcReclaimLock) error {
	packed, err := ABI().PackVariable("ptlcReclaimLock", rl.PointType, rl.PointLock)
	if err != nil {
		return err
	}
	k := PtlcReclaimLockKey(rl.Id)
	return ctx.SetStorage(k[:], packed)
}

// DeletePtlcReclaimLock deletes [0x02] || id.
func DeletePtlcReclaimLock(ctx abi_common.VmContext, id types.Hash) error {
	k := PtlcReclaimLockKey(id)
	return ctx.DeleteStorage(k[:])
}

// -----------------------------------------------------------------------------
// Point, Destination, Preimage & Witness Validation (spec/07 §4)
// -----------------------------------------------------------------------------

// IsPayableDestination reports whether addr is a payable user address:
// addr[0] == 0x00 && addr != ZeroAddress (spec/07 §4).
func IsPayableDestination(addr types.Address) bool {
	return addr[0] == 0x00 && addr != types.ZeroAddress
}

// ValidatePointLock validates pointType and pointLock bytes per spec/07 §4:
//   - 0 (ED25519): 32B Point.SetBytes + [8]P != O torsion rejection -> ErrInvalidPointLock
//   - 1 (BIP340):  32B lift_x -> ErrInvalidPointLock
//   - 2 (Secp256k1Point): forbidden when !allowSecp256k1 (ErrInvalidPointType);
//     33B 0x02/0x03 compressed secp256k1 point -> ErrInvalidPointLock
//   - Any other pointType -> ErrInvalidPointType.
func ValidatePointLock(pointType uint8, pointLock []byte, allowSecp256k1 bool) error {
	switch pointType {
	case PointTypeEd25519:
		if len(pointLock) != 32 {
			return vmerr.ErrInvalidPointLock
		}
		if err := crypto.ValidateEd25519PointLock(pointLock); err != nil {
			return vmerr.ErrInvalidPointLock
		}
		return nil

	case PointTypeBIP340:
		if len(pointLock) != 32 {
			return vmerr.ErrInvalidPointLock
		}
		if _, _, err := crypto.LiftX(pointLock); err != nil {
			return vmerr.ErrInvalidPointLock
		}
		return nil

	case PointTypeSecp256k1Point:
		if !allowSecp256k1 {
			return vmerr.ErrInvalidPointType
		}
		if len(pointLock) != 33 || (pointLock[0] != 0x02 && pointLock[0] != 0x03) {
			return vmerr.ErrInvalidPointLock
		}
		if _, err := crypto.DecompressPubkey(pointLock); err != nil {
			return vmerr.ErrInvalidPointLock
		}
		return nil

	default:
		return vmerr.ErrInvalidPointType
	}
}

func validateCreateDestination(pointType uint8, dest types.Address) error {
	if pointType == PointTypeSecp256k1Point {
		if !IsPayableDestination(dest) {
			return vmerr.ErrInvalidDestination
		}
		return nil
	}
	if dest != types.ZeroAddress && !IsPayableDestination(dest) {
		return vmerr.ErrInvalidDestination
	}
	return nil
}

// UnlockMessageHash computes the exact 32-byte SHA3-256 digest over the 101-byte
// PTLC unlock preimage (spec/07 §4):
//
//	"zenon-ptlc-unlock:v1" || be_u64(chainId) || PtlcContract[20] || [pointType] || id[32] || destination[20]
func UnlockMessageHash(chainID uint64, pointType uint8, id types.Hash, destination types.Address) [32]byte {
	var buf [101]byte
	off := 0
	off += copy(buf[off:], unlockDomainPrefix)
	binary.BigEndian.PutUint64(buf[off:off+8], chainID)
	off += 8
	off += copy(buf[off:], types.PtlcContract[:])
	buf[off] = pointType
	off++
	off += copy(buf[off:], id[:])
	copy(buf[off:], destination[:])
	return crypto.SHA3256(buf[:])
}

// ReclaimMessageHash computes the exact 32-byte SHA3-256 digest over the
// PTLC reclaim preimage (spec/07 §4):
//
//	"zenon-ptlc-reclaim:v1" || be_u64(chainId) || PtlcContract[20] || [reclaimPointType] ||
//	TimeLocked[20] || Destination[20] || TokenStandard[10] || BigIntToBytes(Amount)[32] ||
//	be_u64(uint64(ExpirationTime))[8] || [entry.PointType] || entry.PointLock
func ReclaimMessageHash(chainID uint64, reclaimPointType uint8, entry *PtlcInfo) [32]byte {
	amtBytes := entry.Amount.ToBytes32()
	buf := make([]byte, 0, len(reclaimDomainPrefix)+8+20+1+20+20+10+32+8+1+len(entry.PointLock))
	buf = append(buf, reclaimDomainPrefix...)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], chainID)
	buf = append(buf, u64[:]...)
	buf = append(buf, types.PtlcContract[:]...)
	buf = append(buf, reclaimPointType)
	buf = append(buf, entry.TimeLocked[:]...)
	buf = append(buf, entry.Destination[:]...)
	buf = append(buf, entry.TokenStandard[:]...)
	buf = append(buf, amtBytes[:]...)
	binary.BigEndian.PutUint64(u64[:], uint64(entry.ExpirationTime))
	buf = append(buf, u64[:]...)
	buf = append(buf, entry.PointType)
	buf = append(buf, entry.PointLock...)
	return crypto.SHA3256(buf)
}

// VerifyWitness verifies witness against (pointType, pointLock, msg32) per spec/07 §4:
//   - ED25519: 64B sig, torsion-checked 32B pointLock, ed25519.Verify over msg32.
//   - BIP340:  64B sig (r < p, s < n) validated BEFORE lift_x (ErrInvalidPointSignature
//     before ErrInvalidPointLock), then BIP-340 Schnorr over RAW 32B msg32.
//   - Secp256k1Point: 32B scalar 0 < k < n matching Compress([k]G) == pointLock;
//     wrong length / zero / overflow / mismatch all return ErrInvalidPointScalar.
func VerifyWitness(pointType uint8, pointLock []byte, msg32 [32]byte, witness []byte) error {
	return VerifyWitnessWithMode(pointType, pointLock, msg32, witness, false)
}

// VerifyWitnessWithMode verifies witness against (pointType, pointLock, msg32),
// using BIP-340 mod-N challenge reduction when strictBIP340 is true (#163).
func VerifyWitnessWithMode(pointType uint8, pointLock []byte, msg32 [32]byte, witness []byte, strictBIP340 bool) error {
	switch pointType {
	case PointTypeEd25519:
		if len(witness) != 64 {
			return vmerr.ErrInvalidPointSignature
		}
		if len(pointLock) != 32 {
			return vmerr.ErrInvalidPointLock
		}
		if err := crypto.ValidateEd25519PointLock(pointLock); err != nil {
			return vmerr.ErrInvalidPointLock
		}
		if !crypto.VerifyEd25519(pointLock, msg32[:], witness) {
			return vmerr.ErrInvalidPointSignature
		}
		return nil

	case PointTypeBIP340:
		// Check BIP-340 signature parse (len == 64, r < p, s < n) BEFORE lift_x (spec/07 §4)!
		if len(witness) != 64 {
			return vmerr.ErrInvalidPointSignature
		}
		if bytes.Compare(witness[0:32], secp256k1PBytes[:]) >= 0 {
			return vmerr.ErrInvalidPointSignature
		}
		if bytes.Compare(witness[32:64], secp256k1NBytes[:]) >= 0 {
			return vmerr.ErrInvalidPointSignature
		}
		if len(pointLock) != 32 {
			return vmerr.ErrInvalidPointLock
		}
		if _, _, err := crypto.LiftX(pointLock); err != nil {
			return vmerr.ErrInvalidPointLock
		}
		var valid bool
		if strictBIP340 {
			valid = crypto.VerifyBIP340Strict(pointLock, msg32[:], witness)
		} else {
			valid = crypto.VerifyBIP340(pointLock, msg32[:], witness)
		}
		if !valid {
			return vmerr.ErrInvalidPointSignature
		}
		return nil

	case PointTypeSecp256k1Point:
		if len(witness) != 32 {
			return vmerr.ErrInvalidPointScalar
		}
		if len(pointLock) != 33 || (pointLock[0] != 0x02 && pointLock[0] != 0x03) {
			return vmerr.ErrInvalidPointLock
		}
		if _, err := crypto.DecompressPubkey(pointLock); err != nil {
			return vmerr.ErrInvalidPointLock
		}
		var k [32]byte
		copy(k[:], witness)
		derived, err := crypto.ScalarBaseMultCompressed(k)
		if err != nil {
			return vmerr.ErrInvalidPointScalar
		}
		if !bytes.Equal(derived[:], pointLock) {
			return vmerr.ErrInvalidPointScalar
		}
		return nil

	default:
		return vmerr.ErrInvalidPointType
	}
}

func resolveChainID(ctx abi_common.VmContext, fallback *common.ProtocolParams, sendBlock *nom.AccountBlock) uint64 {
	if ctx != nil {
		if fm := ctx.FrontierMomentum(); fm != nil && fm.ChainIdentifier != 0 {
			return fm.ChainIdentifier
		}
		if p := ctx.Params(); p != nil && p.ChainIdentifier() != 0 {
			return p.ChainIdentifier()
		}
	}
	if fallback != nil && fallback.ChainIdentifier() != 0 {
		return fallback.ChainIdentifier()
	}
	if sendBlock != nil && sendBlock.ChainIdentifier != 0 {
		return sendBlock.ChainIdentifier
	}
	return common.AlphanetParams().ChainIdentifier()
}

// -----------------------------------------------------------------------------
// PtlcContract & All 6 Methods (spec/07 §4)
// -----------------------------------------------------------------------------

// Contract is an immutable instance of PtlcContract exposing all 6 methods.
type Contract struct {
	methods map[[4]byte]abi_common.EmbeddedMethod
}

// NewContract constructs an immutable PtlcContract instance configured with params.
func NewContract(params *common.ProtocolParams) *Contract {
	p := abi_common.ResolveParams(params)
	list := []abi_common.EmbeddedMethod{
		&CreateMethod{},
		&CreateWithReclaimLockMethod{},
		&UnlockMethod{params: p},
		&ProxyUnlockMethod{params: p},
		&ReclaimMethod{},
		&ReclaimWithSignatureMethod{params: p},
	}
	methods := make(map[[4]byte]abi_common.EmbeddedMethod, len(list))
	for _, m := range list {
		methods[m.Selector()] = m
	}
	return &Contract{methods: methods}
}

func (*Contract) Address() types.Address {
	return types.PtlcContract
}

func (c *Contract) GetMethod(selector [4]byte) (abi_common.EmbeddedMethod, bool) {
	m, ok := c.methods[selector]
	return m, ok
}

// CreateMethod implements Ptlc.Create(int64,uint8,bytes,address) (0x22cec8ee).
type CreateMethod struct{}

func (*CreateMethod) Name() string      { return "Create" }
func (*CreateMethod) Selector() [4]byte { return SelectorCreate }
func (*CreateMethod) ABI() *abi.Method {
	m := ABI().Methods["Create"]
	return &m
}

func (*CreateMethod) validateSend(block *nom.AccountBlock, repack bool) (*CreateParam, error) {
	if block == nil {
		return nil, vmerr.ErrInvalidArguments
	}
	param := &CreateParam{}
	if err := ABI().UnpackMethod(param, "Create", block.Data); err != nil {
		return nil, vmerr.ErrUnpackError
	}
	if err := ValidatePointLock(param.PointType, param.PointLock, true); err != nil {
		return nil, err
	}
	if err := validateCreateDestination(param.PointType, param.Destination); err != nil {
		return nil, err
	}
	if block.Amount.IsZero() {
		return nil, vmerr.ErrInvalidTokenOrAmount
	}
	if repack {
		packed, err := ABI().PackMethod(
			"Create",
			param.ExpirationTime,
			param.PointType,
			param.PointLock,
			param.Destination,
		)
		if err != nil {
			return nil, err
		}
		block.Data = packed
	}
	return param, nil
}

func (m *CreateMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	_, err := m.validateSend(block, true)
	return err
}

func (m *CreateMethod) ReceiveBlock(ctx abi_common.VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	param, err := m.validateSend(sendBlock, false)
	if err != nil {
		return nil, err
	}
	frontier := ctx.FrontierMomentum()
	if frontier == nil {
		return nil, vmerr.ErrInvalidArguments
	}
	now := int64(frontier.TimestampUnix)
	if now >= param.ExpirationTime {
		return nil, vmerr.ErrInvalidExpirationTime
	}

	info := &PtlcInfo{
		Id:             sendBlock.Hash,
		TimeLocked:     sendBlock.Address,
		TokenStandard:  sendBlock.TokenStandard,
		Amount:         sendBlock.Amount,
		ExpirationTime: param.ExpirationTime,
		PointType:      param.PointType,
		PointLock:      append([]byte(nil), param.PointLock...),
		Destination:    param.Destination,
	}
	if err := SavePtlcInfo(ctx, info); err != nil {
		return nil, err
	}
	return nil, nil
}

// CreateWithReclaimLockMethod implements Ptlc.CreateWithReclaimLock(...) (0x589d760a).
type CreateWithReclaimLockMethod struct{}

func (*CreateWithReclaimLockMethod) Name() string      { return "CreateWithReclaimLock" }
func (*CreateWithReclaimLockMethod) Selector() [4]byte { return SelectorCreateWithReclaimLock }
func (*CreateWithReclaimLockMethod) ABI() *abi.Method {
	m := ABI().Methods["CreateWithReclaimLock"]
	return &m
}

func (*CreateWithReclaimLockMethod) validateSend(block *nom.AccountBlock, repack bool) (*CreateWithReclaimLockParam, error) {
	if block == nil {
		return nil, vmerr.ErrInvalidArguments
	}
	param := &CreateWithReclaimLockParam{}
	if err := ABI().UnpackMethod(param, "CreateWithReclaimLock", block.Data); err != nil {
		return nil, vmerr.ErrUnpackError
	}
	if err := ValidatePointLock(param.PointType, param.PointLock, true); err != nil {
		return nil, err
	}
	if err := validateCreateDestination(param.PointType, param.Destination); err != nil {
		return nil, err
	}
	// Secp256k1Point is FORBIDDEN as a reclaim lock (allowSecp256k1 = false -> ErrInvalidPointType).
	if err := ValidatePointLock(param.ReclaimPointType, param.ReclaimPointLock, false); err != nil {
		return nil, err
	}
	if block.Amount.IsZero() {
		return nil, vmerr.ErrInvalidTokenOrAmount
	}
	if repack {
		packed, err := ABI().PackMethod(
			"CreateWithReclaimLock",
			param.ExpirationTime,
			param.PointType,
			param.PointLock,
			param.Destination,
			param.ReclaimPointType,
			param.ReclaimPointLock,
		)
		if err != nil {
			return nil, err
		}
		block.Data = packed
	}
	return param, nil
}

func (m *CreateWithReclaimLockMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	_, err := m.validateSend(block, true)
	return err
}

func (m *CreateWithReclaimLockMethod) ReceiveBlock(ctx abi_common.VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	param, err := m.validateSend(sendBlock, false)
	if err != nil {
		return nil, err
	}
	frontier := ctx.FrontierMomentum()
	if frontier == nil {
		return nil, vmerr.ErrInvalidArguments
	}
	now := int64(frontier.TimestampUnix)
	if now >= param.ExpirationTime {
		return nil, vmerr.ErrInvalidExpirationTime
	}

	info := &PtlcInfo{
		Id:             sendBlock.Hash,
		TimeLocked:     sendBlock.Address,
		TokenStandard:  sendBlock.TokenStandard,
		Amount:         sendBlock.Amount,
		ExpirationTime: param.ExpirationTime,
		PointType:      param.PointType,
		PointLock:      append([]byte(nil), param.PointLock...),
		Destination:    param.Destination,
	}
	if err := SavePtlcInfo(ctx, info); err != nil {
		return nil, err
	}
	rl := &PtlcReclaimLock{
		Id:        sendBlock.Hash,
		PointType: param.ReclaimPointType,
		PointLock: append([]byte(nil), param.ReclaimPointLock...),
	}
	if err := SavePtlcReclaimLock(ctx, rl); err != nil {
		return nil, err
	}
	return nil, nil
}

// receiveUnlock executes the shared Unlock / ProxyUnlock receive path (spec/07 §4).
func receiveUnlock(
	ctx abi_common.VmContext,
	fallbackParams *common.ProtocolParams,
	sendBlock *nom.AccountBlock,
	id types.Hash,
	dest types.Address,
	signature []byte,
) ([]*nom.AccountBlock, error) {
	frontier := ctx.FrontierMomentum()
	if frontier == nil {
		return nil, vmerr.ErrInvalidArguments
	}

	entry, err := GetPtlcInfo(ctx, id)
	if err != nil {
		return nil, err
	}
	if !IsPayableDestination(dest) {
		return nil, vmerr.ErrInvalidDestination
	}
	if entry.Destination != types.ZeroAddress && dest != entry.Destination {
		return nil, vmerr.ErrPermissionDenied
	}
	now := int64(frontier.TimestampUnix)
	if now >= entry.ExpirationTime {
		return nil, vmerr.ErrExpired
	}

	chainID := resolveChainID(ctx, fallbackParams, sendBlock)
	msg32 := UnlockMessageHash(chainID, entry.PointType, id, dest)
	if err := VerifyWitnessWithMode(entry.PointType, entry.PointLock, msg32, signature, abi_common.IsConsensusHardeningEnforced(ctx)); err != nil {
		return nil, err
	}

	if err := DeletePtlcInfo(ctx, id); err != nil {
		return nil, err
	}
	// Delete [0x02] || id ONLY if present so absent reclaim locks do not emit spurious tombstones.
	if _, hasReclaim, err := GetPtlcReclaimLock(ctx, id); err != nil {
		return nil, err
	} else if hasReclaim {
		if err := DeletePtlcReclaimLock(ctx, id); err != nil {
			return nil, err
		}
	}

	blk := ctx.EmitContractSend(dest, entry.TokenStandard, entry.Amount, nil)
	return []*nom.AccountBlock{blk}, nil
}

// UnlockMethod implements Ptlc.Unlock(hash,bytes) (0xd33791d3).
type UnlockMethod struct {
	params *common.ProtocolParams
}

func (*UnlockMethod) Name() string      { return "Unlock" }
func (*UnlockMethod) Selector() [4]byte { return SelectorUnlock }
func (*UnlockMethod) ABI() *abi.Method {
	m := ABI().Methods["Unlock"]
	return &m
}

func (*UnlockMethod) validateSend(block *nom.AccountBlock, repack bool) (*UnlockParam, error) {
	if block == nil {
		return nil, vmerr.ErrInvalidArguments
	}
	param := &UnlockParam{}
	if err := ABI().UnpackMethod(param, "Unlock", block.Data); err != nil {
		return nil, vmerr.ErrUnpackError
	}
	if !block.Amount.IsZero() {
		return nil, vmerr.ErrInvalidTokenOrAmount
	}
	if len(param.Signature) != 32 && len(param.Signature) != 64 {
		return nil, vmerr.ErrInvalidPointSignature
	}
	if repack {
		packed, err := ABI().PackMethod("Unlock", param.Id, param.Signature)
		if err != nil {
			return nil, err
		}
		block.Data = packed
	}
	return param, nil
}

func (m *UnlockMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	_, err := m.validateSend(block, true)
	return err
}

func (m *UnlockMethod) ReceiveBlock(ctx abi_common.VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	param, err := m.validateSend(sendBlock, false)
	if err != nil {
		return nil, err
	}
	return receiveUnlock(ctx, m.params, sendBlock, param.Id, sendBlock.Address, param.Signature)
}

// ProxyUnlockMethod implements Ptlc.ProxyUnlock(hash,address,bytes) (0x8bffc216).
type ProxyUnlockMethod struct {
	params *common.ProtocolParams
}

func (*ProxyUnlockMethod) Name() string      { return "ProxyUnlock" }
func (*ProxyUnlockMethod) Selector() [4]byte { return SelectorProxyUnlock }
func (*ProxyUnlockMethod) ABI() *abi.Method {
	m := ABI().Methods["ProxyUnlock"]
	return &m
}

func (*ProxyUnlockMethod) validateSend(block *nom.AccountBlock, repack bool) (*ProxyUnlockParam, error) {
	if block == nil {
		return nil, vmerr.ErrInvalidArguments
	}
	param := &ProxyUnlockParam{}
	if err := ABI().UnpackMethod(param, "ProxyUnlock", block.Data); err != nil {
		return nil, vmerr.ErrUnpackError
	}
	if !block.Amount.IsZero() {
		return nil, vmerr.ErrInvalidTokenOrAmount
	}
	if !IsPayableDestination(param.Destination) {
		return nil, vmerr.ErrInvalidDestination
	}
	if len(param.Signature) != 32 && len(param.Signature) != 64 {
		return nil, vmerr.ErrInvalidPointSignature
	}
	if repack {
		packed, err := ABI().PackMethod("ProxyUnlock", param.Id, param.Destination, param.Signature)
		if err != nil {
			return nil, err
		}
		block.Data = packed
	}
	return param, nil
}

func (m *ProxyUnlockMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	_, err := m.validateSend(block, true)
	return err
}

func (m *ProxyUnlockMethod) ReceiveBlock(ctx abi_common.VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	param, err := m.validateSend(sendBlock, false)
	if err != nil {
		return nil, err
	}
	return receiveUnlock(ctx, m.params, sendBlock, param.Id, param.Destination, param.Signature)
}

// ReclaimMethod implements Ptlc.Reclaim(hash) (0x7e003c8d).
type ReclaimMethod struct{}

func (*ReclaimMethod) Name() string      { return "Reclaim" }
func (*ReclaimMethod) Selector() [4]byte { return SelectorReclaim }
func (*ReclaimMethod) ABI() *abi.Method {
	m := ABI().Methods["Reclaim"]
	return &m
}

func (*ReclaimMethod) validateSend(block *nom.AccountBlock, repack bool) (types.Hash, error) {
	if block == nil {
		return types.ZeroHash, vmerr.ErrInvalidArguments
	}
	var id types.Hash
	if err := ABI().UnpackMethod(&id, "Reclaim", block.Data); err != nil {
		return types.ZeroHash, vmerr.ErrUnpackError
	}
	if !block.Amount.IsZero() {
		return types.ZeroHash, vmerr.ErrInvalidTokenOrAmount
	}
	if repack {
		packed, err := ABI().PackMethod("Reclaim", id)
		if err != nil {
			return types.ZeroHash, err
		}
		block.Data = packed
	}
	return id, nil
}

func (m *ReclaimMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	_, err := m.validateSend(block, true)
	return err
}

func (m *ReclaimMethod) ReceiveBlock(ctx abi_common.VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	id, err := m.validateSend(sendBlock, false)
	if err != nil {
		return nil, err
	}
	frontier := ctx.FrontierMomentum()
	if frontier == nil {
		return nil, vmerr.ErrInvalidArguments
	}

	entry, err := GetPtlcInfo(ctx, id)
	if err != nil {
		return nil, err
	}
	if entry.TimeLocked != sendBlock.Address {
		return nil, vmerr.ErrPermissionDenied
	}
	if _, hasReclaim, err := GetPtlcReclaimLock(ctx, id); err != nil {
		return nil, err
	} else if hasReclaim {
		return nil, vmerr.ErrReclaimSignatureRequired
	}
	now := int64(frontier.TimestampUnix)
	if now < entry.ExpirationTime {
		return nil, vmerr.ReclaimNotDue
	}

	if err := DeletePtlcInfo(ctx, id); err != nil {
		return nil, err
	}
	blk := ctx.EmitContractSend(entry.TimeLocked, entry.TokenStandard, entry.Amount, nil)
	return []*nom.AccountBlock{blk}, nil
}

// ReclaimWithSignatureMethod implements Ptlc.ReclaimWithSignature(hash,bytes) (0x985e594e).
type ReclaimWithSignatureMethod struct {
	params *common.ProtocolParams
}

func (*ReclaimWithSignatureMethod) Name() string      { return "ReclaimWithSignature" }
func (*ReclaimWithSignatureMethod) Selector() [4]byte { return SelectorReclaimWithSignature }
func (*ReclaimWithSignatureMethod) ABI() *abi.Method {
	m := ABI().Methods["ReclaimWithSignature"]
	return &m
}

func (*ReclaimWithSignatureMethod) validateSend(block *nom.AccountBlock, repack bool) (*UnlockParam, error) {
	if block == nil {
		return nil, vmerr.ErrInvalidArguments
	}
	param := &UnlockParam{}
	if err := ABI().UnpackMethod(param, "ReclaimWithSignature", block.Data); err != nil {
		return nil, vmerr.ErrUnpackError
	}
	if !block.Amount.IsZero() {
		return nil, vmerr.ErrInvalidTokenOrAmount
	}
	if len(param.Signature) != 64 {
		return nil, vmerr.ErrInvalidPointSignature
	}
	if repack {
		packed, err := ABI().PackMethod("ReclaimWithSignature", param.Id, param.Signature)
		if err != nil {
			return nil, err
		}
		block.Data = packed
	}
	return param, nil
}

func (m *ReclaimWithSignatureMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	_, err := m.validateSend(block, true)
	return err
}

func (m *ReclaimWithSignatureMethod) ReceiveBlock(ctx abi_common.VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	param, err := m.validateSend(sendBlock, false)
	if err != nil {
		return nil, err
	}
	frontier := ctx.FrontierMomentum()
	if frontier == nil {
		return nil, vmerr.ErrInvalidArguments
	}

	entry, err := GetPtlcInfo(ctx, param.Id)
	if err != nil {
		return nil, err
	}
	if entry.TimeLocked != sendBlock.Address {
		return nil, vmerr.ErrPermissionDenied
	}
	reclaimLock, hasReclaim, err := GetPtlcReclaimLock(ctx, param.Id)
	if err != nil {
		return nil, err
	}
	if !hasReclaim {
		return nil, vmerr.ErrNoReclaimLock
	}
	now := int64(frontier.TimestampUnix)
	if now < entry.ExpirationTime {
		return nil, vmerr.ReclaimNotDue
	}
	if reclaimLock.PointType == PointTypeSecp256k1Point {
		return nil, vmerr.ErrInvalidPointType
	}

	chainID := resolveChainID(ctx, m.params, sendBlock)
	msg32 := ReclaimMessageHash(chainID, reclaimLock.PointType, entry)
	if err := VerifyWitnessWithMode(reclaimLock.PointType, reclaimLock.PointLock, msg32, param.Signature, abi_common.IsConsensusHardeningEnforced(ctx)); err != nil {
		return nil, err
	}

	if err := DeletePtlcInfo(ctx, param.Id); err != nil {
		return nil, err
	}
	if err := DeletePtlcReclaimLock(ctx, param.Id); err != nil {
		return nil, err
	}
	blk := ctx.EmitContractSend(entry.TimeLocked, entry.TokenStandard, entry.Amount, nil)
	return []*nom.AccountBlock{blk}, nil
}
