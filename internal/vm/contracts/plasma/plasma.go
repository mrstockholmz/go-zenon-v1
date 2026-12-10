// Package plasma implements the PlasmaContract embedded contract
// (z1qxemdeddedxplasmaxxxxxxxxxxxxxxxxsctrp) per spec/06 §2.
package plasma

import (
	"errors"
	"fmt"
	"sync"

	"github.com/0x3639/go-zenon-v1/internal/codec/abi"
	"github.com/0x3639/go-zenon-v1/internal/common"
	"github.com/0x3639/go-zenon-v1/internal/nom"
	"github.com/0x3639/go-zenon-v1/internal/pow"
	"github.com/0x3639/go-zenon-v1/internal/storage"
	"github.com/0x3639/go-zenon-v1/internal/types"
	"github.com/0x3639/go-zenon-v1/internal/vm/abi_common"
	"github.com/0x3639/go-zenon-v1/internal/vm/vmerr"
)

// PlasmaContract storage key prefixes inside [0x04] (spec/06 §2.1).
const (
	PrefixFusionInfo      byte = 0x01 // [0x01] || owner[20] || id[32] (53B)
	PrefixFusedAmount     byte = 0x02 // [0x02] || beneficiary[20] (21B, deleted when 0)
	PrefixPlasmaVariables byte = 0x03 // [0x03] (1B singleton)
)

// Canonical 4-byte FIPS-202 SHA3-256 method selectors for PlasmaContract (spec/06 §2.1).
var (
	SelectorFuse         = [4]byte{0x5a, 0xc9, 0x42, 0xe8} // Fuse(address)
	SelectorCancelFuse   = [4]byte{0xf9, 0xca, 0x9d, 0xc3} // CancelFuse(hash)
	SelectorSetVariables = [4]byte{0x15, 0xdb, 0x38, 0x94} // SetVariables(uint64,uint64,uint64,uint8,uint8)
)

var (
	errPlasmaOverflow  = errors.New("plasma: fused amount uint256 overflow")
	errPlasmaUnderflow = errors.New("plasma: fused amount uint256 underflow")
)

const plasmaABISchemaJSON = `[
	{"type":"function","name":"Fuse","inputs":[
		{"name":"address","type":"address"}
	]},
	{"type":"function","name":"CancelFuse","inputs":[
		{"name":"id","type":"hash"}
	]},
	{"type":"function","name":"SetVariables","inputs":[
		{"name":"maxBasePlasmaInMomentum","type":"uint64"},
		{"name":"fusedPlasmaTarget","type":"uint64"},
		{"name":"powPlasmaTarget","type":"uint64"},
		{"name":"maxPriceChangePercent","type":"uint8"},
		{"name":"priceChangeDenominator","type":"uint8"}
	]},
	{"type":"variable","name":"fusionInfo","inputs":[
		{"name":"amount","type":"uint256"},
		{"name":"expirationHeight","type":"uint64"},
		{"name":"beneficiary","type":"address"}
	]},
	{"type":"variable","name":"fusedAmount","inputs":[
		{"name":"amount","type":"uint256"}
	]},
	{"type":"variable","name":"plasmaVariables","inputs":[
		{"name":"maxBasePlasmaInMomentum","type":"uint64"},
		{"name":"fusedPlasmaTarget","type":"uint64"},
		{"name":"powPlasmaTarget","type":"uint64"},
		{"name":"maxPriceChangePercent","type":"uint8"},
		{"name":"priceChangeDenominator","type":"uint8"}
	]}
]`

var plasmaABIOnce = sync.OnceValue(func() abi.ABI {
	parsed, err := abi.ParseJSON([]byte(plasmaABISchemaJSON))
	if err != nil {
		panic(fmt.Sprintf("plasma: invalid static ABI schema: %v", err))
	}
	return parsed
})

// ABI returns the immutable parsed ABI for PlasmaContract.
func ABI() abi.ABI {
	return plasmaABIOnce()
}

// -----------------------------------------------------------------------------
// Storage Key Builders & CRUD Helpers (spec/06 §2.1)
// -----------------------------------------------------------------------------

// FusionInfoKey builds [0x01] || owner[20] || id[32] (53 bytes).
func FusionInfoKey(owner types.Address, id types.Hash) [1 + types.AddressSize + types.HashSize]byte {
	var k [1 + types.AddressSize + types.HashSize]byte
	k[0] = PrefixFusionInfo
	copy(k[1:1+types.AddressSize], owner[:])
	copy(k[1+types.AddressSize:], id[:])
	return k
}

// FusionInfoOwnerPrefix builds [0x01] || owner[20] (21 bytes).
func FusionInfoOwnerPrefix(owner types.Address) [1 + types.AddressSize]byte {
	var k [1 + types.AddressSize]byte
	k[0] = PrefixFusionInfo
	copy(k[1:], owner[:])
	return k
}

// FusedAmountKey builds [0x02] || beneficiary[20] (21 bytes).
func FusedAmountKey(beneficiary types.Address) [1 + types.AddressSize]byte {
	var k [1 + types.AddressSize]byte
	k[0] = PrefixFusedAmount
	copy(k[1:], beneficiary[:])
	return k
}

// PlasmaVariablesKey returns the 1-byte singleton key [0x03].
func PlasmaVariablesKey() [1]byte {
	return [1]byte{PrefixPlasmaVariables}
}

// FusionInfo represents [0x01] || owner || id ->
// fusionInfo(uint256 amount, uint64 expirationHeight, address beneficiary).
type FusionInfo struct {
	Owner            types.Address
	Id               types.Hash
	Amount           common.Uint256
	ExpirationHeight uint64
	Beneficiary      types.Address
}

// FusedAmount represents [0x02] || beneficiary -> fusedAmount(uint256 amount).
type FusedAmount struct {
	Beneficiary types.Address
	Amount      common.Uint256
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

// GetFusionInfo loads [0x01] || owner || id, returning vmerr.ErrDataNonExistent if absent.
func GetFusionInfo(ctx abi_common.VmContext, owner types.Address, id types.Hash) (*FusionInfo, error) {
	k := FusionInfoKey(owner, id)
	raw, ok, err := getRaw(ctx, k[:])
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, vmerr.ErrDataNonExistent
	}
	info := &FusionInfo{Owner: owner, Id: id}
	if err := ABI().UnpackVariable(info, "fusionInfo", raw); err != nil {
		return nil, err
	}
	return info, nil
}

// SaveFusionInfo encodes and writes [0x01] || info.Owner || info.Id.
func SaveFusionInfo(ctx abi_common.VmContext, info *FusionInfo) error {
	packed, err := ABI().PackVariable("fusionInfo", info.Amount, info.ExpirationHeight, info.Beneficiary)
	if err != nil {
		return err
	}
	k := FusionInfoKey(info.Owner, info.Id)
	return ctx.SetStorage(k[:], packed)
}

// DeleteFusionInfo deletes [0x01] || owner || id.
func DeleteFusionInfo(ctx abi_common.VmContext, owner types.Address, id types.Hash) error {
	k := FusionInfoKey(owner, id)
	return ctx.DeleteStorage(k[:])
}

// GetFusedAmount loads [0x02] || beneficiary, returning 0 when absent.
func GetFusedAmount(ctx abi_common.VmContext, beneficiary types.Address) (common.Uint256, error) {
	k := FusedAmountKey(beneficiary)
	raw, ok, err := getRaw(ctx, k[:])
	if err != nil || !ok {
		return common.ZeroUint256(), err
	}
	var fa FusedAmount
	if err := ABI().UnpackVariable(&fa, "fusedAmount", raw); err != nil {
		return common.ZeroUint256(), err
	}
	return fa.Amount, nil
}

// SaveFusedAmount encodes and writes [0x02] || beneficiary (32-byte BE ABI uint256),
// or deletes [0x02] || beneficiary when amount == 0 (spec/06 §2.1, §2.2).
func SaveFusedAmount(ctx abi_common.VmContext, beneficiary types.Address, amount common.Uint256) error {
	k := FusedAmountKey(beneficiary)
	if amount.IsZero() {
		return ctx.DeleteStorage(k[:])
	}
	packed, err := ABI().PackVariable("fusedAmount", amount)
	if err != nil {
		return err
	}
	return ctx.SetStorage(k[:], packed)
}

// GetPlasmaVariables loads [0x03] plasmaVariables, returning the configured
// ProtocolParams defaults (4_200_000, 1_050_000, 1_050_000, 10, 20 on Alphanet)
// when absent (spec/06 §2.1).
func GetPlasmaVariables(ctx abi_common.VmContext) (pow.PlasmaVariables, error) {
	k := PlasmaVariablesKey()
	raw, ok, err := getRaw(ctx, k[:])
	if err != nil {
		return pow.PlasmaVariables{}, err
	}
	if !ok {
		return pow.DefaultPlasmaVariablesFromParams(ctx.Params()), nil
	}
	var vars pow.PlasmaVariables
	if err := ABI().UnpackVariable(&vars, "plasmaVariables", raw); err != nil {
		return pow.PlasmaVariables{}, err
	}
	return vars, nil
}

// SavePlasmaVariables encodes and writes [0x03] plasmaVariables (160B ABI).
func SavePlasmaVariables(ctx abi_common.VmContext, vars pow.PlasmaVariables) error {
	packed, err := ABI().PackVariable(
		"plasmaVariables",
		vars.MaxBasePlasmaInMomentum,
		vars.FusedPlasmaTarget,
		vars.PowPlasmaTarget,
		vars.MaxPriceChangePercent,
		vars.PriceChangeDenominator,
	)
	if err != nil {
		return err
	}
	k := PlasmaVariablesKey()
	return ctx.SetStorage(k[:], packed)
}

// -----------------------------------------------------------------------------
// PlasmaContract & Methods (spec/06 §2.1–§2.2)
// -----------------------------------------------------------------------------

// Contract is an immutable spork-variant instance of PlasmaContract.
type Contract struct {
	methods map[[4]byte]abi_common.EmbeddedMethod
}

// NewContract constructs an immutable PlasmaContract instance configured with
// params. SetVariables is exposed only when dynamicPlasmaActive is true
// (spec/05 §1.2, spec/06 §2.1).
func NewContract(params *common.ProtocolParams, dynamicPlasmaActive bool) *Contract {
	p := abi_common.ResolveParams(params)
	fuse := &FuseMethod{params: p}
	cancel := &CancelFuseMethod{}
	methods := map[[4]byte]abi_common.EmbeddedMethod{
		fuse.Selector():   fuse,
		cancel.Selector(): cancel,
	}
	if dynamicPlasmaActive {
		setVars := &SetVariablesMethod{params: p}
		methods[setVars.Selector()] = setVars
	}
	return &Contract{methods: methods}
}

func (*Contract) Address() types.Address {
	return types.PlasmaContract
}

func (c *Contract) GetMethod(selector [4]byte) (abi_common.EmbeddedMethod, bool) {
	m, ok := c.methods[selector]
	return m, ok
}

// FuseMethod implements Plasma.Fuse(address beneficiary) (0x5ac942e8).
type FuseMethod struct {
	params *common.ProtocolParams
}

func (*FuseMethod) Name() string      { return "Fuse" }
func (*FuseMethod) Selector() [4]byte { return SelectorFuse }
func (*FuseMethod) ABI() *abi.Method {
	m := ABI().Methods["Fuse"]
	return &m
}

func (m *FuseMethod) validateSend(block *nom.AccountBlock, params *common.ProtocolParams, repack bool) (types.Address, error) {
	if block == nil {
		return types.ZeroAddress, vmerr.ErrInvalidArguments
	}
	var beneficiary types.Address
	if err := ABI().UnpackMethod(&beneficiary, "Fuse", block.Data); err != nil {
		return types.ZeroAddress, vmerr.ErrUnpackError
	}
	cfg := abi_common.ResolveParams(params).Config()
	if block.TokenStandard != types.QsrTokenStandard || block.Amount.Cmp(cfg.FuseMinAmount) < 0 {
		return types.ZeroAddress, vmerr.ErrInvalidTokenOrAmount
	}
	_, rem, err := block.Amount.DivMod(cfg.CostPerFusionUnit)
	if err != nil || !rem.IsZero() {
		return types.ZeroAddress, vmerr.ErrInvalidTokenOrAmount
	}
	if repack {
		packed, err := ABI().PackMethod("Fuse", beneficiary)
		if err != nil {
			return types.ZeroAddress, err
		}
		block.Data = packed
	}
	return beneficiary, nil
}

func (m *FuseMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	_, err := m.validateSend(block, m.params, true)
	return err
}

func (m *FuseMethod) ReceiveBlock(ctx abi_common.VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	params := m.params
	if ctx.Params() != nil {
		params = ctx.Params()
	}
	beneficiary, err := m.validateSend(sendBlock, params, false)
	if err != nil {
		return nil, err
	}
	frontier := ctx.FrontierMomentum()
	if frontier == nil {
		return nil, vmerr.ErrInvalidArguments
	}
	expOffset := abi_common.ResolveParams(params).Config().FuseExpirationMomentums

	info := &FusionInfo{
		Owner:            sendBlock.Address,
		Id:               sendBlock.Hash,
		Amount:           sendBlock.Amount,
		ExpirationHeight: frontier.Height + expOffset,
		Beneficiary:      beneficiary,
	}
	if err := SaveFusionInfo(ctx, info); err != nil {
		return nil, err
	}

	curFused, err := GetFusedAmount(ctx, beneficiary)
	if err != nil {
		return nil, err
	}
	nextFused, overflow := curFused.Add(sendBlock.Amount)
	if overflow {
		return nil, errPlasmaOverflow
	}
	if err := SaveFusedAmount(ctx, beneficiary, nextFused); err != nil {
		return nil, err
	}
	return nil, nil
}

// CancelFuseMethod implements Plasma.CancelFuse(hash id) (0xf9ca9dc3).
type CancelFuseMethod struct{}

func (*CancelFuseMethod) Name() string      { return "CancelFuse" }
func (*CancelFuseMethod) Selector() [4]byte { return SelectorCancelFuse }
func (*CancelFuseMethod) ABI() *abi.Method {
	m := ABI().Methods["CancelFuse"]
	return &m
}

func (*CancelFuseMethod) validateSend(block *nom.AccountBlock, repack bool) (types.Hash, error) {
	if block == nil {
		return types.ZeroHash, vmerr.ErrInvalidArguments
	}
	var id types.Hash
	if err := ABI().UnpackMethod(&id, "CancelFuse", block.Data); err != nil {
		return types.ZeroHash, vmerr.ErrUnpackError
	}
	if !block.Amount.IsZero() {
		return types.ZeroHash, vmerr.ErrInvalidTokenOrAmount
	}
	if repack {
		packed, err := ABI().PackMethod("CancelFuse", id)
		if err != nil {
			return types.ZeroHash, err
		}
		block.Data = packed
	}
	return id, nil
}

func (m *CancelFuseMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	_, err := m.validateSend(block, true)
	return err
}

func (m *CancelFuseMethod) ReceiveBlock(ctx abi_common.VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	id, err := m.validateSend(sendBlock, false)
	if err != nil {
		return nil, err
	}
	frontier := ctx.FrontierMomentum()
	if frontier == nil {
		return nil, vmerr.ErrInvalidArguments
	}
	info, err := GetFusionInfo(ctx, sendBlock.Address, id)
	if err != nil {
		return nil, err
	}
	if frontier.Height < info.ExpirationHeight {
		return nil, vmerr.RevokeNotDue
	}

	curFused, err := GetFusedAmount(ctx, info.Beneficiary)
	if err != nil {
		return nil, err
	}
	// Pre-spork matches go-zenon CancelFuseMethod.ReceiveBlock + math.U256 ABI pack;
	// post-spork rejects fused-amount underflow (#160).
	nextFused, underflow := curFused.Sub(info.Amount)
	if abi_common.IsConsensusHardeningEnforced(ctx) && underflow {
		return nil, vmerr.ErrInsufficientBalance
	}
	// Deletes [0x02] || beneficiary when nextFused == 0 so ChainCache writes [] zero-marker.
	if err := SaveFusedAmount(ctx, info.Beneficiary, nextFused); err != nil {
		return nil, err
	}
	if err := DeleteFusionInfo(ctx, sendBlock.Address, id); err != nil {
		return nil, err
	}
	blk := ctx.EmitContractSend(sendBlock.Address, types.QsrTokenStandard, info.Amount, nil)
	return []*nom.AccountBlock{blk}, nil
}

// SetVariablesMethod implements post-DynamicPlasmaSpork
// Plasma.SetVariables(uint64,uint64,uint64,uint8,uint8) (0x15db3894).
type SetVariablesMethod struct {
	params *common.ProtocolParams
}

func (*SetVariablesMethod) Name() string      { return "SetVariables" }
func (*SetVariablesMethod) Selector() [4]byte { return SelectorSetVariables }
func (*SetVariablesMethod) ABI() *abi.Method {
	m := ABI().Methods["SetVariables"]
	return &m
}

// validateSend enforces the exact 9-step SetVariables send check order (spec/06 §2.2):
//  1. sender in {*SporkAddress, CommunitySporkAddress} (ErrPermissionDenied)
//  2. ABI unpack (ErrUnpackError)
//  3. Amount == 0 (ErrInvalidTokenOrAmount)
//  4. maxBase in [210_000, 2_100_000_000] (ErrForbiddenParam)
//  5. fusedTarget <= maxBase && powTarget <= maxBase - fusedTarget (ErrForbiddenParam)
//  6. fusedTarget >= 1 && powTarget >= 1 (ErrForbiddenParam)
//  7. maxPct in [1, 100] (ErrForbiddenParam)
//  8. denom in [1, 100] (ErrForbiddenParam)
//  9. canonical repack
func (m *SetVariablesMethod) validateSend(block *nom.AccountBlock, params *common.ProtocolParams, repack bool) (pow.PlasmaVariables, error) {
	if block == nil {
		return pow.PlasmaVariables{}, vmerr.ErrInvalidArguments
	}
	if err := abi_common.CheckSporkAuthoritySend(params, block.Address); err != nil {
		return pow.PlasmaVariables{}, err
	}
	var vars pow.PlasmaVariables
	if err := ABI().UnpackMethod(&vars, "SetVariables", block.Data); err != nil {
		return pow.PlasmaVariables{}, vmerr.ErrUnpackError
	}
	if !block.Amount.IsZero() {
		return pow.PlasmaVariables{}, vmerr.ErrInvalidTokenOrAmount
	}
	cfg := abi_common.ResolveParams(params).Config()
	if vars.MaxBasePlasmaInMomentum < cfg.MinMaxBasePlasmaInMomentum ||
		vars.MaxBasePlasmaInMomentum > cfg.MaxMaxBasePlasmaInMomentum {
		return pow.PlasmaVariables{}, vmerr.ErrForbiddenParam
	}
	if vars.FusedPlasmaTarget > vars.MaxBasePlasmaInMomentum ||
		vars.PowPlasmaTarget > vars.MaxBasePlasmaInMomentum-vars.FusedPlasmaTarget {
		return pow.PlasmaVariables{}, vmerr.ErrForbiddenParam
	}
	if vars.FusedPlasmaTarget < 1 || vars.PowPlasmaTarget < 1 {
		return pow.PlasmaVariables{}, vmerr.ErrForbiddenParam
	}
	if vars.MaxPriceChangePercent < 1 || vars.MaxPriceChangePercent > 100 {
		return pow.PlasmaVariables{}, vmerr.ErrForbiddenParam
	}
	if vars.PriceChangeDenominator < 1 || vars.PriceChangeDenominator > 100 {
		return pow.PlasmaVariables{}, vmerr.ErrForbiddenParam
	}
	if repack {
		packed, err := ABI().PackMethod(
			"SetVariables",
			vars.MaxBasePlasmaInMomentum,
			vars.FusedPlasmaTarget,
			vars.PowPlasmaTarget,
			vars.MaxPriceChangePercent,
			vars.PriceChangeDenominator,
		)
		if err != nil {
			return pow.PlasmaVariables{}, err
		}
		block.Data = packed
	}
	return vars, nil
}

func (m *SetVariablesMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	_, err := m.validateSend(block, m.params, true)
	return err
}

func (m *SetVariablesMethod) ReceiveBlock(ctx abi_common.VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	params := m.params
	if ctx.Params() != nil {
		params = ctx.Params()
	}
	vars, err := m.validateSend(sendBlock, params, false)
	if err != nil {
		return nil, err
	}
	if err := abi_common.CheckSporkAuthorityReceive(params, ctx.FrontierMomentum(), sendBlock.Address); err != nil {
		return nil, err
	}
	if err := SavePlasmaVariables(ctx, vars); err != nil {
		return nil, err
	}
	return nil, nil
}
