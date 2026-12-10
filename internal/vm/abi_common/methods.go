package abi_common

import (
	"errors"

	"github.com/0x3639/go-zenon-v1/internal/codec/abi"
	"github.com/0x3639/go-zenon-v1/internal/common"
	"github.com/0x3639/go-zenon-v1/internal/nom"
	"github.com/0x3639/go-zenon-v1/internal/types"
	"github.com/0x3639/go-zenon-v1/internal/vm/vmerr"
)

var errUint256Overflow = errors.New("abi_common: uint256 arithmetic overflow")

// CheckAndPerformUpdate enforces lastUpdate.Height + minHeightGap <= frontier.Height
// (returning vmerr.ErrUpdateTooRecent otherwise) and records frontier.Height at [0x81].
// If minHeightGap is 0, defaults to UpdateMinMomentumHeightDiff (300) (spec/06 §1.3).
func CheckAndPerformUpdate(ctx VmContext, minHeightGap uint64) error {
	if minHeightGap == 0 {
		minHeightGap = UpdateMinMomentumHeightDiff
		if params := ctx.Params(); params != nil && params.Config().UpdateMinMomentumHeightDiff > 0 {
			minHeightGap = params.Config().UpdateMinMomentumHeightDiff
		}
	}
	frontier := ctx.FrontierMomentum()
	if frontier == nil {
		return vmerr.ErrUpdateTooRecent
	}
	lu, err := GetLastUpdate(ctx)
	if err != nil {
		return err
	}
	if frontier.Height < lu.Height || frontier.Height-lu.Height < minHeightGap {
		return vmerr.ErrUpdateTooRecent
	}
	return SaveLastUpdate(ctx, frontier.Height)
}

// CheckAndPerformUpdateEpoch loads [0x83], verifies the next epoch's end time
// plus grace period (3600s) has elapsed at the frontier momentum, increments
// LastEpoch (-1 -> 0 on the first epoch), persists [0x83], and returns the
// newly settled epoch index (spec/06 §1.3).
func CheckAndPerformUpdateEpoch(ctx VmContext) (uint64, error) {
	le, err := GetLastEpochUpdate(ctx)
	if err != nil {
		return 0, err
	}
	if err := CheckAndPerformUpdateEpochRecord(ctx, le); err != nil {
		return 0, err
	}
	return uint64(le.LastEpoch), nil
}

// CheckAndPerformUpdateEpochRecord checks whether epoch (lastEpoch.LastEpoch + 1)
// is eligible for settlement (frontier.TimestampUnix >= endTime + 3600),
// increments lastEpoch.LastEpoch in place, and writes [0x83] (spec/06 §1.3).
func CheckAndPerformUpdateEpochRecord(ctx VmContext, lastEpoch *LastEpochUpdate) error {
	if lastEpoch == nil || lastEpoch.LastEpoch < -1 {
		return vmerr.ErrInvalidArguments
	}
	frontier := ctx.FrontierMomentum()
	if frontier == nil {
		return vmerr.ErrEpochUpdateTooRecent
	}
	ticker, err := EpochTickerFromContext(ctx)
	if err != nil {
		return err
	}
	grace := EpochUpdateGracePeriodSec
	if params := ctx.Params(); params != nil && params.Config().EpochUpdateGracePeriodSec > 0 {
		grace = params.Config().EpochUpdateGracePeriodSec
	}
	nextEpoch := uint64(lastEpoch.LastEpoch + 1)
	_, endUnix := ticker.ToTimeUnix(nextEpoch)
	if int64(frontier.TimestampUnix) < endUnix+grace {
		return vmerr.ErrEpochUpdateTooRecent
	}
	lastEpoch.LastEpoch++
	return SaveLastEpochUpdate(ctx, lastEpoch.LastEpoch)
}

// AddReward adds (znn, qsr) to [0x80] || addr and [0x84] || addr || le_u64(epoch).
// CONSENSUS QUIRK (spec/06 §1.3): BOTH [0x80] and [0x84] are ALWAYS written,
// even when znn == 0 && qsr == 0, because the writes enter AccountBlock.ChangesHash.
func AddReward(ctx VmContext, epoch uint64, addr types.Address, znn, qsr common.Uint256) error {
	dep, err := GetRewardDeposit(ctx, addr)
	if err != nil {
		return err
	}
	hist, err := GetRewardDepositHistory(ctx, addr, epoch)
	if err != nil {
		return err
	}
	hardened := IsConsensusHardeningEnforced(ctx)
	// Pre-spork matches go-zenon addReward + math.U256 ABI pack (mod 2^256 wrap);
	// post-spork checks all four sums before writing either record (#160).
	nextDepZnn, ovDepZnn := dep.Znn.Add(znn)
	nextDepQsr, ovDepQsr := dep.Qsr.Add(qsr)
	nextHistZnn, ovHistZnn := hist.Znn.Add(znn)
	nextHistQsr, ovHistQsr := hist.Qsr.Add(qsr)
	if hardened && (ovDepZnn || ovDepQsr || ovHistZnn || ovHistQsr) {
		return vmerr.ErrInvalidTokenOrAmount
	}
	dep.Znn = nextDepZnn
	dep.Qsr = nextDepQsr
	if err := SaveRewardDeposit(ctx, dep); err != nil {
		return err
	}
	hist.Znn = nextHistZnn
	hist.Qsr = nextHistQsr
	return SaveRewardDepositHistory(ctx, hist)
}

// CheckAndConsumeQsr verifies [0x82] || owner holds at least cost QSR
// (returning vmerr.ErrNotEnoughDepositedQsr otherwise), subtracts cost, and
// DELETES [0x82] || owner when the remaining balance reaches 0 (spec/06 §1.3).
func CheckAndConsumeQsr(ctx VmContext, owner types.Address, cost common.Uint256) error {
	dep, err := GetQsrDeposit(ctx, owner)
	if err != nil {
		return err
	}
	rem, underflow := dep.Qsr.Sub(cost)
	if underflow {
		return vmerr.ErrNotEnoughDepositedQsr
	}
	if rem.IsZero() {
		return DeleteQsrDeposit(ctx, owner)
	}
	return SaveQsrDeposit(ctx, owner, rem)
}

// CheckSecurityInitialized verifies that at least MinGuardians (5) guardians
// are configured in [0x88] SecurityInfo (spec/07 §5.2).
func CheckSecurityInitialized(ctx VmContext) (*SecurityInfo, error) {
	si, err := GetSecurityInfo(ctx)
	if err != nil {
		return nil, err
	}
	minGuardians := 5
	if params := ctx.Params(); params != nil && params.Config().MinGuardians > 0 {
		minGuardians = params.Config().MinGuardians
	}
	if len(si.Guardians) < minGuardians {
		return nil, vmerr.ErrSecurityNotInitialized
	}
	return si, nil
}

// TimeChallenge implements the two-step governance time-challenge gate over
// [0x87] || SHA3_256(methodName) (spec/07 §5.2):
//   - If no active challenge matches paramsHash, records (paramsHash, frontierHeight)
//     and returns (started=true, err=nil); caller should return nil without executing.
//   - If paramsHash matches and ChallengeStartHeight + delay >= frontierHeight,
//     returns (false, vmerr.ErrTimeChallengeNotDue).
//   - If ChallengeStartHeight + delay < frontierHeight (strict '<'), clears ParamsHash,
//     saves [0x87], and returns (started=false, err=nil); caller proceeds to execute.
func TimeChallenge(ctx VmContext, methodName string, paramsHash types.Hash, delay uint64) (started bool, err error) {
	frontier := ctx.FrontierMomentum()
	if frontier == nil {
		return false, vmerr.ErrTimeChallengeNotDue
	}
	info, err := GetTimeChallengeInfo(ctx, methodName)
	if err != nil {
		return false, err
	}
	if info == nil || info.ParamsHash != paramsHash {
		next := &TimeChallengeInfo{
			MethodName:           methodName,
			ParamsHash:           paramsHash,
			ChallengeStartHeight: frontier.Height,
		}
		if err := SaveTimeChallengeInfo(ctx, next); err != nil {
			return false, err
		}
		return true, nil
	}
	if IsConsensusHardeningEnforced(ctx) {
		if frontier.Height <= info.ChallengeStartHeight || frontier.Height-info.ChallengeStartHeight <= delay {
			return false, vmerr.ErrTimeChallengeNotDue
		}
	} else if info.ChallengeStartHeight+delay >= frontier.Height {
		return false, vmerr.ErrTimeChallengeNotDue
	}
	info.ParamsHash = types.ZeroHash
	if err := SaveTimeChallengeInfo(ctx, info); err != nil {
		return false, err
	}
	return false, nil
}

// -----------------------------------------------------------------------------
// Reusable Embedded Methods: CollectReward, DepositQsr, WithdrawQsr (spec/06 §1.3)
// -----------------------------------------------------------------------------

// CollectRewardMethod implements the shared CollectReward() (0xaf43d3f0) method
// used by Pillar, Sentinel, Stake, and Liquidity contracts (spec/06 §1.3).
type CollectRewardMethod struct{}

func (CollectRewardMethod) Name() string      { return "CollectReward" }
func (CollectRewardMethod) Selector() [4]byte { return SelectorCollectReward }
func (CollectRewardMethod) ABI() *abi.Method {
	m := CommonABI().Methods["CollectReward"]
	return &m
}

func (CollectRewardMethod) validateSend(block *nom.AccountBlock, repack bool) error {
	if block == nil {
		return vmerr.ErrInvalidArguments
	}
	if err := CommonABI().UnpackEmptyMethod("CollectReward", block.Data); err != nil {
		return vmerr.ErrUnpackError
	}
	if !block.Amount.IsZero() {
		return vmerr.ErrInvalidTokenOrAmount
	}
	if repack {
		block.Data = PackCollectReward()
	}
	return nil
}

func (m CollectRewardMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	return m.validateSend(block, true)
}

// ReceiveBlock claims [0x80] || sender, deletes it, and emits up to 2
// ContractSend blocks to TokenContract calling Mint — with TokenStandard set to
// ZnnTokenStandard and Amount == 0 on BOTH outer blocks (spec/06 §1.3).
func (m CollectRewardMethod) ReceiveBlock(ctx VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	if err := m.validateSend(sendBlock, false); err != nil {
		return nil, err
	}
	dep, err := GetRewardDeposit(ctx, sendBlock.Address)
	if err != nil {
		return nil, err
	}
	if dep.Znn.IsZero() && dep.Qsr.IsZero() {
		return nil, vmerr.ErrNothingToWithdraw
	}
	if err := DeleteRewardDeposit(ctx, sendBlock.Address); err != nil {
		return nil, err
	}

	var blocks []*nom.AccountBlock
	if !dep.Znn.IsZero() {
		mintData, err := PackTokenMint(types.ZnnTokenStandard, dep.Znn, sendBlock.Address)
		if err != nil {
			return nil, err
		}
		blocks = append(blocks, ctx.EmitContractSend(
			types.TokenContract,
			types.ZnnTokenStandard,
			common.ZeroUint256(),
			mintData,
		))
	}
	if !dep.Qsr.IsZero() {
		mintData, err := PackTokenMint(types.QsrTokenStandard, dep.Qsr, sendBlock.Address)
		if err != nil {
			return nil, err
		}
		blocks = append(blocks, ctx.EmitContractSend(
			types.TokenContract,
			types.ZnnTokenStandard,
			common.ZeroUint256(),
			mintData,
		))
	}
	return blocks, nil
}

// DepositQsrMethod implements the shared DepositQsr() (0xd49577f4) method
// used by Pillar and Sentinel contracts (spec/06 §1.3).
type DepositQsrMethod struct{}

func (DepositQsrMethod) Name() string      { return "DepositQsr" }
func (DepositQsrMethod) Selector() [4]byte { return SelectorDepositQsr }
func (DepositQsrMethod) ABI() *abi.Method {
	m := CommonABI().Methods["DepositQsr"]
	return &m
}

func (DepositQsrMethod) validateSend(block *nom.AccountBlock, repack bool) error {
	if block == nil {
		return vmerr.ErrInvalidArguments
	}
	if err := CommonABI().UnpackEmptyMethod("DepositQsr", block.Data); err != nil {
		return vmerr.ErrUnpackError
	}
	if block.TokenStandard != types.QsrTokenStandard || block.Amount.IsZero() {
		return vmerr.ErrInvalidTokenOrAmount
	}
	if repack {
		block.Data = PackDepositQsr()
	}
	return nil
}

func (m DepositQsrMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	return m.validateSend(block, true)
}

func (m DepositQsrMethod) ReceiveBlock(ctx VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	if err := m.validateSend(sendBlock, false); err != nil {
		return nil, err
	}
	dep, err := GetQsrDeposit(ctx, sendBlock.Address)
	if err != nil {
		return nil, err
	}
	next, ov := dep.Qsr.Add(sendBlock.Amount)
	if IsConsensusHardeningEnforced(ctx) && ov {
		return nil, vmerr.ErrInvalidTokenOrAmount
	}
	if err := SaveQsrDeposit(ctx, sendBlock.Address, next); err != nil {
		return nil, err
	}
	return nil, nil
}

// WithdrawQsrMethod implements the shared WithdrawQsr() (0xb3d658fd) method
// used by Pillar and Sentinel contracts (spec/06 §1.3).
type WithdrawQsrMethod struct{}

func (WithdrawQsrMethod) Name() string      { return "WithdrawQsr" }
func (WithdrawQsrMethod) Selector() [4]byte { return SelectorWithdrawQsr }
func (WithdrawQsrMethod) ABI() *abi.Method {
	m := CommonABI().Methods["WithdrawQsr"]
	return &m
}

func (WithdrawQsrMethod) validateSend(block *nom.AccountBlock, repack bool) error {
	if block == nil {
		return vmerr.ErrInvalidArguments
	}
	if err := CommonABI().UnpackEmptyMethod("WithdrawQsr", block.Data); err != nil {
		return vmerr.ErrUnpackError
	}
	if !block.Amount.IsZero() {
		return vmerr.ErrInvalidTokenOrAmount
	}
	if repack {
		block.Data = PackWithdrawQsr()
	}
	return nil
}

func (m WithdrawQsrMethod) ValidateSendBlock(block *nom.AccountBlock) error {
	return m.validateSend(block, true)
}

func (m WithdrawQsrMethod) ReceiveBlock(ctx VmContext, sendBlock *nom.AccountBlock) ([]*nom.AccountBlock, error) {
	if err := m.validateSend(sendBlock, false); err != nil {
		return nil, err
	}
	dep, err := GetQsrDeposit(ctx, sendBlock.Address)
	if err != nil {
		return nil, err
	}
	if dep.Qsr.IsZero() {
		return nil, vmerr.ErrNothingToWithdraw
	}
	if err := DeleteQsrDeposit(ctx, sendBlock.Address); err != nil {
		return nil, err
	}
	blk := ctx.EmitContractSend(sendBlock.Address, types.QsrTokenStandard, dep.Qsr, nil)
	return []*nom.AccountBlock{blk}, nil
}
