package liquidity

import (
	"errors"
	"math/big"

	"github.com/0x3639/go-zenon-v1/internal/codec/abi"
	"github.com/0x3639/go-zenon-v1/internal/common"
	"github.com/0x3639/go-zenon-v1/internal/nom"
	"github.com/0x3639/go-zenon-v1/internal/types"
	"github.com/0x3639/go-zenon-v1/internal/vm/abi_common"
	"github.com/0x3639/go-zenon-v1/internal/vm/vmerr"
)

func validateUpdateSend(block *nom.AccountBlock, repack bool) error {
	if block == nil {
		return vmerr.ErrInvalidArguments
	}
	if err := ABI().UnpackEmptyMethod("Update", block.Data); err != nil {
		return vmerr.ErrUnpackError
	}
	if !block.Amount.IsZero() {
		return vmerr.ErrInvalidTokenOrAmount
	}
	if repack {
		block.Data = abi_common.PackUpdate()
	}
	return nil
}

// -----------------------------------------------------------------------------
// Legacy Update() (pre-BridgeAndLiquiditySpork) — preserves 11th-epoch skip &
// ZeroTokenStandard outer ContractSend quirk (spec/07 §6).
// -----------------------------------------------------------------------------

// LegacyUpdateMethod implements pre-BridgeAndLiquiditySpork Liquidity.Update()
// (0x20093ea6).
type LegacyUpdateMethod struct {
	params *common.ProtocolParams
}

func (*LegacyUpdateMethod) Name() string      { return "Update" }
func (*LegacyUpdateMethod) Selector() [4]byte { return SelectorUpdate }
func (*LegacyUpdateMethod) ABI() *abi.Method {
	m := ABI().Methods["Update"]
	return &m
}

func (m *LegacyUpdateMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	return validateUpdateSend(block, true)
}

func (m *LegacyUpdateMethod) ReceiveBlock(ctx abi_common.VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	if err := validateUpdateSend(sendBlock, false); err != nil {
		return nil, err
	}
	if err := abi_common.CheckAndPerformUpdate(ctx, 0); err != nil {
		return nil, err
	}
	lastEpoch, err := abi_common.GetLastEpochUpdate(ctx)
	if err != nil {
		return nil, err
	}

	params := m.params
	if ctx.Params() != nil {
		params = ctx.Params()
	}
	resolved := abi_common.ResolveParams(params)

	var result []*nom.AccountBlock
	for {
		if err := abi_common.CheckAndPerformUpdateEpochRecord(ctx, lastEpoch); err != nil {
			if errors.Is(err, vmerr.ErrEpochUpdateTooRecent) {
				break
			}
			return nil, err
		}
		// CONSENSUS QUIRK (spec/07 §6): check len(result) >= 20 AFTER
		// CheckAndPerformUpdateEpochRecord already incremented & persisted [0x83],
		// permanently skipping the 11th due epoch!
		if len(result) >= 20 {
			break
		}
		epoch := uint64(lastEpoch.LastEpoch)
		znnAmt, qsrAmt := resolved.LiquidityRewardForEpoch(epoch)
		mintZnn, err := abi_common.PackTokenMint(types.ZnnTokenStandard, znnAmt, types.LiquidityContract)
		if err != nil {
			return nil, err
		}
		result = append(result, ctx.EmitContractSend(
			types.TokenContract,
			types.ZeroTokenStandard,
			common.ZeroUint256(),
			mintZnn,
		))
		mintQsr, err := abi_common.PackTokenMint(types.QsrTokenStandard, qsrAmt, types.LiquidityContract)
		if err != nil {
			return nil, err
		}
		result = append(result, ctx.EmitContractSend(
			types.TokenContract,
			types.ZeroTokenStandard,
			common.ZeroUint256(),
			mintQsr,
		))
	}
	return result, nil
}

// -----------------------------------------------------------------------------
// Post-Spork Update() (BridgeAndLiquiditySpork active) — UpdateRewardEmbeddedLiquidityMethod
// -----------------------------------------------------------------------------

// UpdateMethod implements post-BridgeAndLiquiditySpork Liquidity.Update()
// (0x20093ea6), settling at most 1 epoch per call (spec/07 §6).
type UpdateMethod struct {
	params *common.ProtocolParams
}

func (*UpdateMethod) Name() string      { return "Update" }
func (*UpdateMethod) Selector() [4]byte { return SelectorUpdate }
func (*UpdateMethod) ABI() *abi.Method {
	m := ABI().Methods["Update"]
	return &m
}

func (m *UpdateMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	return validateUpdateSend(block, true)
}

func (m *UpdateMethod) ReceiveBlock(ctx abi_common.VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	if err := validateUpdateSend(sendBlock, false); err != nil {
		return nil, err
	}
	if err := abi_common.CheckAndPerformUpdate(ctx, 0); err != nil {
		return nil, err
	}

	params := m.params
	if ctx.Params() != nil {
		params = ctx.Params()
	}
	resolved := abi_common.ResolveParams(params)
	bpsDenom := resolved.Config().BasisPointsDenominator

	ticker, err := abi_common.EpochTickerFromContext(ctx)
	if err != nil {
		return nil, err
	}
	lastEpoch, err := abi_common.GetLastEpochUpdate(ctx)
	if err != nil {
		return nil, err
	}
	// Post-spork settles AT MOST 1 epoch per Update() call!
	if err := abi_common.CheckAndPerformUpdateEpochRecord(ctx, lastEpoch); err != nil {
		if errors.Is(err, vmerr.ErrEpochUpdateTooRecent) {
			return nil, nil
		}
		return nil, err
	}

	epoch := uint64(lastEpoch.LastEpoch)
	epochStart, epochEnd := ticker.ToTimeUnix(epoch)
	totalZnn, totalQsr := resolved.LiquidityRewardForEpoch(epoch)

	li, err := GetLiquidityInfo(ctx)
	if err != nil {
		return nil, err
	}

	// If halted, mint 100% of epoch ZNN & QSR emission directly to LiquidityContract
	// unconditionally (matching go-zenon liquidity.go:728-752).
	if li.IsHalted {
		mintZnn, err := abi_common.PackTokenMint(types.ZnnTokenStandard, totalZnn, types.LiquidityContract)
		if err != nil {
			return nil, err
		}
		mintQsr, err := abi_common.PackTokenMint(types.QsrTokenStandard, totalQsr, types.LiquidityContract)
		if err != nil {
			return nil, err
		}
		return []*nom.AccountBlock{
			ctx.EmitContractSend(types.TokenContract, types.ZeroTokenStandard, common.ZeroUint256(), mintZnn),
			ctx.EmitContractSend(types.TokenContract, types.ZeroTokenStandard, common.ZeroUint256(), mintQsr),
		}, nil
	}

	var blocks []*nom.AccountBlock

	// If contract holds BOTH >= ZnnReward and >= QsrReward, add and burn them.
	balZnn, err := ctx.Balance(types.ZnnTokenStandard)
	if err != nil {
		return nil, err
	}
	balQsr, err := ctx.Balance(types.QsrTokenStandard)
	if err != nil {
		return nil, err
	}
	if balZnn.Cmp(li.ZnnReward) >= 0 && balQsr.Cmp(li.QsrReward) >= 0 {
		var ov1, ov2 bool
		totalZnn, ov1 = totalZnn.Add(li.ZnnReward)
		totalQsr, ov2 = totalQsr.Add(li.QsrReward)
		if ov1 || ov2 {
			return nil, errUint256Overflow
		}
		if !li.ZnnReward.IsZero() {
			blocks = append(blocks, ctx.EmitContractSend(
				types.TokenContract,
				types.ZnnTokenStandard,
				li.ZnnReward,
				abi_common.PackTokenBurn(),
			))
		}
		if !li.QsrReward.IsZero() {
			blocks = append(blocks, ctx.EmitContractSend(
				types.TokenContract,
				types.QsrTokenStandard,
				li.QsrReward,
				abi_common.PackTokenBurn(),
			))
		}
	}

	// Compute per-tuple ZNN and QSR reward pools.
	// Match stake entries to configured tuples by exact byte-for-byte string
	// equality against the stored as-sent TokenStandard string (P5-20).
	type tuplePool struct {
		ztsStr  string
		znnPool common.Uint256
		qsrPool common.Uint256
	}
	pools := make([]tuplePool, 0, len(li.TokenTuples))
	configuredZTS := make(map[string]struct{}, len(li.TokenTuples))
	denom256 := common.FromUint64(bpsDenom)

	for _, t := range li.TokenTuples {
		zp, err := totalZnn.MulDiv(common.FromUint64(uint64(t.ZnnPercentage)), denom256)
		if err != nil {
			return nil, err
		}
		qp, err := totalQsr.MulDiv(common.FromUint64(uint64(t.QsrPercentage)), denom256)
		if err != nil {
			return nil, err
		}
		pools = append(pools, tuplePool{ztsStr: t.TokenStandard, znnPool: zp, qsrPool: qp})
		configuredZTS[t.TokenStandard] = struct{}{}
	}

	entries, err := ListLiquidityStakeEntries(ctx)
	if err != nil {
		return nil, err
	}

	type weightedEntry struct {
		entry  *LiquidityStakeEntry
		weight *big.Int
	}
	byZTS := make(map[string][]weightedEntry)
	sumWByZTS := make(map[string]*big.Int)

	for _, e := range entries {
		s := epochStart
		if e.StartTime > s {
			s = e.StartTime
		}
		end := epochEnd
		if e.RevokeTime != 0 && e.RevokeTime < end {
			end = e.RevokeTime
		}
		w := new(big.Int)
		if end > s {
			dur := new(big.Int).SetUint64(uint64(end - s))
			w.Mul(dur, e.WeightedAmount.ToBigInt())
		}
		ztsKey := e.TokenStandard.String()
		byZTS[ztsKey] = append(byZTS[ztsKey], weightedEntry{entry: e, weight: w})
		if sumWByZTS[ztsKey] == nil {
			sumWByZTS[ztsKey] = new(big.Int)
		}
		sumWByZTS[ztsKey].Add(sumWByZTS[ztsKey], w)
	}

	isDP := ctx.IsSporkActive(abi_common.DynamicPlasmaSporkID(ctx, m.params))
	distributedZnn := new(big.Int)
	distributedQsr := new(big.Int)

	for _, tp := range pools {
		list := byZTS[tp.ztsStr]
		sumW := sumWByZTS[tp.ztsStr]
		if sumW == nil || sumW.Sign() == 0 {
			if isDP {
				for _, we := range list {
					if we.entry.RevokeTime != 0 && we.entry.RevokeTime < epochEnd {
						if err := DeleteLiquidityStakeEntry(ctx, we.entry.StakeAddress, we.entry.Id); err != nil {
							return nil, err
						}
					}
				}
			}
			continue
		}

		zPoolBig := tp.znnPool.ToBigInt()
		qPoolBig := tp.qsrPool.ToBigInt()
		for _, we := range list {
			zShareBig := new(big.Int).Mul(zPoolBig, we.weight)
			zShareBig.Quo(zShareBig, sumW)
			qShareBig := new(big.Int).Mul(qPoolBig, we.weight)
			qShareBig.Quo(qShareBig, sumW)

			distributedZnn.Add(distributedZnn, zShareBig)
			distributedQsr.Add(distributedQsr, qShareBig)

			zShare, err := common.FromBigInt(zShareBig)
			if err != nil {
				return nil, err
			}
			qShare, err := common.FromBigInt(qShareBig)
			if err != nil {
				return nil, err
			}
			// Always invoke AddReward for every entry of a non-zero-weight tuple,
			// even when both shares floor to 0 (P5-19).
			if err := abi_common.AddReward(ctx, epoch, we.entry.StakeAddress, zShare, qShare); err != nil {
				return nil, err
			}
			if we.entry.RevokeTime != 0 && we.entry.RevokeTime < epochEnd {
				if err := DeleteLiquidityStakeEntry(ctx, we.entry.StakeAddress, we.entry.Id); err != nil {
					return nil, err
				}
			}
		}
	}

	// Post-DP: also prune expired revoked entries belonging to removed token tuples.
	if isDP {
		for _, e := range entries {
			if _, ok := configuredZTS[e.TokenStandard.String()]; ok {
				continue
			}
			if e.RevokeTime != 0 && e.RevokeTime < epochEnd {
				if err := DeleteLiquidityStakeEntry(ctx, e.StakeAddress, e.Id); err != nil {
					return nil, err
				}
			}
		}
	}

	// Conservation check: totalFunds <= totalAmount (ErrInvalidRewards).
	totalZnnBig := totalZnn.ToBigInt()
	totalQsrBig := totalQsr.ToBigInt()
	if distributedZnn.Cmp(totalZnnBig) > 0 || distributedQsr.Cmp(totalQsrBig) > 0 {
		return nil, vmerr.ErrInvalidRewards
	}

	remZnn, err := common.FromBigInt(new(big.Int).Sub(totalZnnBig, distributedZnn))
	if err != nil {
		return nil, err
	}
	remQsr, err := common.FromBigInt(new(big.Int).Sub(totalQsrBig, distributedQsr))
	if err != nil {
		return nil, err
	}

	remBlocks, err := emitLiquidityRemainderMints(ctx, remZnn, remQsr)
	if err != nil {
		return nil, err
	}
	blocks = append(blocks, remBlocks...)
	return blocks, nil
}

func emitLiquidityRemainderMints(ctx abi_common.VmContext, znn, qsr common.Uint256) ([]*nom.AccountBlock, error) {
	var blocks []*nom.AccountBlock
	if !znn.IsZero() {
		mintData, err := abi_common.PackTokenMint(types.ZnnTokenStandard, znn, types.LiquidityContract)
		if err != nil {
			return nil, err
		}
		blocks = append(blocks, ctx.EmitContractSend(
			types.TokenContract,
			types.ZeroTokenStandard,
			common.ZeroUint256(),
			mintData,
		))
	}
	if !qsr.IsZero() {
		mintData, err := abi_common.PackTokenMint(types.QsrTokenStandard, qsr, types.LiquidityContract)
		if err != nil {
			return nil, err
		}
		blocks = append(blocks, ctx.EmitContractSend(
			types.TokenContract,
			types.ZeroTokenStandard,
			common.ZeroUint256(),
			mintData,
		))
	}
	return blocks, nil
}
