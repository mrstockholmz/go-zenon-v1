package rpc

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strings"
	"sync"

	"github.com/0x3639/go-zenon-v1/internal/chain"
	"github.com/0x3639/go-zenon-v1/internal/common"
	"github.com/0x3639/go-zenon-v1/internal/nom"
	"github.com/0x3639/go-zenon-v1/internal/pow"
	"github.com/0x3639/go-zenon-v1/internal/types"
	"github.com/0x3639/go-zenon-v1/internal/vm/abi_common"
	"github.com/0x3639/go-zenon-v1/internal/vm/contracts/pillar"
	"github.com/0x3639/go-zenon-v1/internal/vm/contracts/plasma"
	"github.com/0x3639/go-zenon-v1/internal/vm/contracts/sentinel"
	"github.com/0x3639/go-zenon-v1/internal/vm/contracts/spork"
	"github.com/0x3639/go-zenon-v1/internal/vm/contracts/stake"
	"github.com/0x3639/go-zenon-v1/internal/vm/contracts/token"
	"github.com/0x3639/go-zenon-v1/internal/vm/vmerr"
)

// -----------------------------------------------------------------------------
// Shared Embedded Contract JSON Schemas (Rewards, QSR Deposits, TimeChallenges)
// -----------------------------------------------------------------------------

type rpcUncollectedReward struct {
	Address   string     `json:"address"`
	ZnnAmount AmountJSON `json:"znnAmount"`
	QsrAmount AmountJSON `json:"qsrAmount"`
}

type rpcRewardHistoryEntry struct {
	Epoch     uint64     `json:"epoch"`
	ZnnAmount AmountJSON `json:"znnAmount"`
	QsrAmount AmountJSON `json:"qsrAmount"`
}

type rpcRewardHistoryList struct {
	Count int64                   `json:"count"`
	List  []rpcRewardHistoryEntry `json:"list"`
}

func queryDepositedQsr(b *Backend, contractAddr types.Address, addr types.Address) (AmountJSON, error) {
	ms, rel, err := requireMomentumStore(b)
	if err != nil {
		return AmountJSON(common.ZeroUint256()), err
	}
	defer rel()
	vctx, err := b.contractVmContext(ms, contractAddr)
	if err != nil {
		return AmountJSON(common.ZeroUint256()), err
	}
	dep, err := abi_common.GetQsrDeposit(vctx, addr)
	if err != nil {
		return AmountJSON(common.ZeroUint256()), err
	}
	return AmountJSON(dep.Qsr), nil
}

func queryUncollectedReward(b *Backend, contractAddr types.Address, addr types.Address) (rpcUncollectedReward, error) {
	ms, rel, err := requireMomentumStore(b)
	if err != nil {
		return rpcUncollectedReward{}, err
	}
	defer rel()
	vctx, err := b.contractVmContext(ms, contractAddr)
	if err != nil {
		return rpcUncollectedReward{}, err
	}
	dep, err := abi_common.GetRewardDeposit(vctx, addr)
	if err != nil {
		return rpcUncollectedReward{}, err
	}
	return rpcUncollectedReward{
		Address:   addr.String(),
		ZnnAmount: AmountJSON(dep.Znn),
		QsrAmount: AmountJSON(dep.Qsr),
	}, nil
}

// queryRewardHistoryByPage serves the four getFrontierRewardByPage endpoints
// with exact go-zenon getFrontierRewardByPage semantics (#92):
//   - Count is lastEpochUpdate.LastEpoch + 1 (0 before any epoch update).
//   - Starting at epoch = LastEpoch - int64(pageIndex)*int64(pageSize), walks
//     down at most pageSize epochs >= 0 via exact-key point lookups (zero-filling
//     epochs with no stored reward record).
func queryRewardHistoryByPage(ctx context.Context, b *Backend, contractAddr types.Address, addr types.Address, pageIndex, pageSize uint32) (rpcRewardHistoryList, error) {
	if ctx != nil && ctx.Err() != nil {
		return rpcRewardHistoryList{}, ctx.Err()
	}
	ms, rel, err := requireMomentumStore(b)
	if err != nil {
		return rpcRewardHistoryList{}, err
	}
	defer rel()
	vctx, err := b.contractVmContext(ms, contractAddr)
	if err != nil {
		return rpcRewardHistoryList{}, err
	}

	le, err := abi_common.GetLastEpochUpdate(vctx)
	if err != nil {
		return rpcRewardHistoryList{}, err
	}
	epoch := int64(-1)
	if le.LastEpoch >= 0 {
		epoch = le.LastEpoch - int64(pageIndex)*int64(pageSize)
	}
	n := 0
	if epoch >= 0 {
		n = int(pageSize)
		if epoch < int64(pageSize) {
			n = int(epoch) + 1
		}
	}
	out := rpcRewardHistoryList{
		Count: le.LastEpoch + 1,
		List:  make([]rpcRewardHistoryEntry, 0, n),
	}
	for remaining := pageSize; remaining > 0 && epoch >= 0; remaining-- {
		if ctx != nil && ctx.Err() != nil {
			return rpcRewardHistoryList{}, ctx.Err()
		}
		e := uint64(epoch)
		rec, err := abi_common.GetRewardDepositHistory(vctx, addr, e)
		if err != nil {
			return rpcRewardHistoryList{}, err
		}
		out.List = append(out.List, rpcRewardHistoryEntry{
			Epoch:     e,
			ZnnAmount: AmountJSON(rec.Znn),
			QsrAmount: AmountJSON(rec.Qsr),
		})
		epoch--
	}
	return out, nil
}

// pillarEpochHistoryPage serves one page of embedded.pillar.getPillarEpochHistory
// with go-zenon's PillarApi.GetPillarEpochHistory semantics:
//
//   - Count is the number of epochs the pillar contract has processed
//     (lastEpochUpdate.LastEpoch + 1, so 0 before the first epoch), not the
//     number of records stored for name. It is computed as in go-zenon, so it
//     wraps to math.MinInt64 for a LastEpoch of math.MaxInt64.
//   - The page starts at epoch LastEpoch - pageIndex*pageSize and returns one
//     entry per epoch, newest first, stopping after pageSize entries or after
//     epoch 0. The product is computed in int64, as go-zenon dev does;
//     go-zenon master's uint32 product wraps for a large pageIndex and returns
//     the newest epochs instead of an empty page.
//   - An epoch with no record for name yields an entry with zero percentages,
//     zero block counts and weight "0".
//
// A missing lastEpochUpdate reads as LastEpoch -1 and gives count 0 and an
// empty page. The pillar contract never stores any other negative LastEpoch.
// A malformed negative marker gives count LastEpoch + 1 and an empty page,
// with no epoch reads. go-zenon returns the same for every negative marker
// except one below math.MinInt64 + pageIndex*pageSize, where its int64
// subtraction wraps and it walks zero-filled epochs near math.MaxInt64.
//
// go-zenon scans every record of each epoch and keeps the one whose name
// matches. Here each epoch is a single point lookup of
// [0x05] || le_u64(epoch) || name, which returns the same record as long as
// the chain state is well formed. The two differ only on corrupt state:
// go-zenon unpacks every pillar's record in the epoch and fails if any of
// them is corrupt, while this lookup reads and unpacks only name's record.
// A request therefore costs one lastEpochUpdate read plus at most pageSize
// exact-key reads, however many pillars and epochs are stored. The caller
// checks ctx before acquiring the view; ctx is checked again before every
// epoch read so that a canceled or timed-out request stops early.
func pillarEpochHistoryPage(ctx context.Context, vctx abi_common.VmContext, name string, pageIndex, pageSize uint32) (rpcPillarEpochHistoryList, error) {
	le, err := abi_common.GetLastEpochUpdate(vctx)
	if err != nil {
		return rpcPillarEpochHistoryList{}, err
	}
	epoch := int64(-1)
	if le.LastEpoch >= 0 {
		// pageIndex*pageSize is at most (2^32-1)*1024 < 2^42, so this cannot
		// overflow for a non-negative LastEpoch.
		epoch = le.LastEpoch - int64(pageIndex)*int64(pageSize)
	}
	// Entries on this page: min(pageSize, epoch+1), written so that epoch+1
	// cannot overflow when epoch is math.MaxInt64.
	n := 0
	if epoch >= 0 {
		n = int(pageSize)
		if epoch < int64(pageSize) {
			n = int(epoch) + 1
		}
	}
	out := rpcPillarEpochHistoryList{
		Count: le.LastEpoch + 1,
		List:  make([]rpcPillarEpochHistory, 0, n),
	}
	// epoch only decreases and the loop stops once it is negative, so epoch--
	// never wraps and epoch 0 is the last one read.
	for remaining := pageSize; remaining > 0 && epoch >= 0; remaining-- {
		if ctx != nil && ctx.Err() != nil {
			return rpcPillarEpochHistoryList{}, ctx.Err()
		}
		e := uint64(epoch)
		entry := rpcPillarEpochHistory{
			Name:   name,
			Epoch:  e,
			Weight: AmountJSON(common.ZeroUint256()),
		}
		h, err := pillar.GetPillarEpochHistory(vctx, e, name)
		switch {
		case err == nil:
			entry.GiveBlockRewardPercentage = h.GiveBlockRewardPercentage
			entry.GiveDelegateRewardPercentage = h.GiveDelegateRewardPercentage
			entry.ProducedBlockNum = h.ProducedBlockNum
			entry.ExpectedBlockNum = h.ExpectedBlockNum
			entry.Weight = AmountJSON(h.Weight)
		case errors.Is(err, vmerr.ErrDataNonExistent):
			// No record for name in this epoch: keep the zero entry.
		default:
			return rpcPillarEpochHistoryList{}, err
		}
		out.List = append(out.List, entry)
		epoch--
	}
	return out, nil
}

func computeRevokeWindow(regTime, nowUnix, lockTime, revokeThresh int64) (isRevocable bool, cooldown int64) {
	if lockTime <= 0 || nowUnix < regTime {
		return false, revokeThresh
	}
	mod := (nowUnix - regTime) % lockTime
	if mod >= revokeThresh {
		return true, lockTime - mod
	}
	return false, revokeThresh - mod
}

func registerEmbeddedCoreAPIs(d *Dispatcher, b *Backend, enabled map[string]bool) {
	if enabled["embedded.pillar"] {
		registerEmbeddedPillarAPI(d, b)
	}
	if enabled["embedded.plasma"] {
		registerEmbeddedPlasmaAPI(d, b)
	}
	if enabled["embedded.sentinel"] {
		registerEmbeddedSentinelAPI(d, b)
	}
	if enabled["embedded.stake"] {
		registerEmbeddedStakeAPI(d, b)
	}
	if enabled["embedded.token"] {
		registerEmbeddedTokenAPI(d, b)
	}
	if enabled["embedded.spork"] {
		registerEmbeddedSporkAPI(d, b)
	}
}

// -----------------------------------------------------------------------------
// 4. embedded.pillar (11 Methods)
// -----------------------------------------------------------------------------

type rpcPillarStats struct {
	ProducedMomentums uint64 `json:"producedMomentums"`
	ExpectedMomentums uint64 `json:"expectedMomentums"`
}

type rpcPillarInfo struct {
	Name                         string         `json:"name"`
	Rank                         int            `json:"rank"`
	Type                         uint8          `json:"type"`
	OwnerAddress                 string         `json:"ownerAddress"`
	ProducerAddress              string         `json:"producerAddress"`
	WithdrawAddress              string         `json:"withdrawAddress"`
	IsRevocable                  bool           `json:"isRevocable"`
	RevokeCooldown               int64          `json:"revokeCooldown"`
	RevokeTimestamp              int64          `json:"revokeTimestamp"`
	GiveMomentumRewardPercentage uint8          `json:"giveMomentumRewardPercentage"`
	GiveDelegateRewardPercentage uint8          `json:"giveDelegateRewardPercentage"`
	CurrentStats                 rpcPillarStats `json:"currentStats"`
	Weight                       AmountJSON     `json:"weight"`
}

type rpcPillarInfoList struct {
	Count uint32          `json:"count"`
	List  []rpcPillarInfo `json:"list"`
}

type rpcDelegatedPillar struct {
	Name   string     `json:"name"`
	Status uint8      `json:"status"`
	Weight AmountJSON `json:"weight"`
}

type rpcPillarEpochHistory struct {
	Name                         string     `json:"name"`
	Epoch                        uint64     `json:"epoch"`
	GiveBlockRewardPercentage    uint8      `json:"giveBlockRewardPercentage"`
	GiveDelegateRewardPercentage uint8      `json:"giveDelegateRewardPercentage"`
	ProducedBlockNum             int32      `json:"producedBlockNum"`
	ExpectedBlockNum             int32      `json:"expectedBlockNum"`
	Weight                       AmountJSON `json:"weight"`
}

type rpcPillarEpochHistoryList struct {
	Count int64                   `json:"count"`
	List  []rpcPillarEpochHistory `json:"list"`
}

type pillarRankingFlight struct {
	done chan struct{}
	list []rpcPillarInfo
	err  error
}

// pillarRankingCache deduplicates and caches ranked pillar info per canonical
// frontier (height, hash) so concurrent embedded.pillar.{getAll,getByName,getByOwner}
// calls share a single computation with O(1) steady-state latency and RSS (P7-05, P7-06).
type pillarRankingCache struct {
	mu       sync.Mutex
	cachedHH types.HashHeight
	cached   []rpcPillarInfo
	inFlight map[types.HashHeight]*pillarRankingFlight
}

func newPillarRankingCache() *pillarRankingCache {
	return &pillarRankingCache{
		inFlight: make(map[types.HashHeight]*pillarRankingFlight, 4),
	}
}

func (c *pillarRankingCache) get(b *Backend, ms *chain.MomentumStore) ([]rpcPillarInfo, error) {
	if ms == nil {
		return nil, &RPCError{Code: ErrCodeDefault, Message: "momentum store unavailable"}
	}
	hh, err := ms.Identifier()
	if err != nil {
		return nil, err
	}
	if hh.Height == 0 || hh.Hash == types.ZeroHash || (b != nil && b.AccountPool != nil && b.AccountPool.HasUncommittedBlocks(types.PillarContract)) {
		return computeAllPillarsRanked(b, ms)
	}

	c.mu.Lock()
	if c.cachedHH == hh && c.cached != nil {
		out := c.cached
		c.mu.Unlock()
		return out, nil
	}
	if fl, ok := c.inFlight[hh]; ok {
		c.mu.Unlock()
		<-fl.done
		return fl.list, fl.err
	}
	fl := &pillarRankingFlight{done: make(chan struct{})}
	c.inFlight[hh] = fl
	c.mu.Unlock()

	list, compErr := computeAllPillarsRanked(b, ms)

	c.mu.Lock()
	delete(c.inFlight, hh)
	if compErr == nil {
		c.cachedHH = hh
		c.cached = list
	}
	fl.list = list
	fl.err = compErr
	close(fl.done)
	c.mu.Unlock()
	return list, compErr
}

func computeAllPillarsRanked(b *Backend, ms *chain.MomentumStore) ([]rpcPillarInfo, error) {
	vctx, err := b.contractVmContext(ms, types.PillarContract)
	if err != nil {
		return nil, err
	}
	cfg := b.params().Config()
	var nowUnix int64
	if f := vctx.FrontierMomentum(); f != nil {
		nowUnix = int64(f.TimestampUnix)
	}

	// P7-05: route pillar weights through Consensus.GetPillarWeights() when
	// consensus is attached (last completed election tick), falling back to
	// ComputePillarDelegations only in standalone test backends without Consensus.
	weights := make(map[string]common.Uint256)
	if b.Consensus != nil {
		if wMap, wErr := b.Consensus.GetPillarWeights(ms); wErr == nil && wMap != nil {
			weights = wMap
		}
	} else if dels, dErr := ms.ComputePillarDelegations(); dErr == nil {
		for _, d := range dels {
			weights[d.Name] = d.Weight
		}
	}

	// Current epoch participation stats when Consensus provider is attached.
	prodStats := make(map[string]rpcPillarStats)
	if b.Consensus != nil && vctx.FrontierMomentum() != nil {
		et := abi_common.NewEpochTickerFromParams(b.params())
		curEpoch := et.ToTickUnix(int64(vctx.FrontierMomentum().TimestampUnix))
		if es, eErr := b.Consensus.EpochStats(ms, curEpoch); eErr == nil && es != nil {
			for name, ps := range es.Pillars {
				if ps != nil {
					prodStats[name] = rpcPillarStats{
						ProducedMomentums: uint64(ps.ProducedBlockNum),
						ExpectedMomentums: uint64(ps.ExpectedBlockNum),
					}
				}
			}
		}
	}

	it, err := vctx.NewStorageIter([]byte{pillar.PrefixPillarInfo})
	if err != nil {
		return nil, err
	}
	defer it.Close()

	var raw []*pillar.PillarInfo
	for it.First(); it.Valid(); it.Next() {
		var pi pillar.PillarInfo
		if err := pillar.ABI().UnpackVariable(&pi, "pillarInfo", it.Value()); err != nil {
			continue
		}
		if pi.IsActive() {
			raw = append(raw, &pi)
		}
	}
	if err := it.Error(); err != nil {
		return nil, err
	}

	slices.SortFunc(raw, func(a, b *pillar.PillarInfo) int {
		wa := weights[a.Name]
		wb := weights[b.Name]
		if cmp := wb.Cmp(wa); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Name, b.Name)
	})

	out := make([]rpcPillarInfo, 0, len(raw))
	for idx, pi := range raw {
		isRev, cd := computeRevokeWindow(pi.RegistrationTime, nowUnix, cfg.PillarEpochLockTimeSec, cfg.PillarRevokeThresholdSec)
		out = append(out, rpcPillarInfo{
			Name:                         pi.Name,
			Rank:                         idx,
			Type:                         pi.PillarType,
			OwnerAddress:                 pi.StakeAddress.String(),
			ProducerAddress:              pi.BlockProducingAddress.String(),
			WithdrawAddress:              pi.RewardWithdrawAddress.String(),
			IsRevocable:                  isRev,
			RevokeCooldown:               cd,
			RevokeTimestamp:              pi.RevokeTime,
			GiveMomentumRewardPercentage: pi.GiveBlockRewardPercentage,
			GiveDelegateRewardPercentage: pi.GiveDelegateRewardPercentage,
			CurrentStats:                 prodStats[pi.Name],
			Weight:                       AmountJSON(weights[pi.Name]),
		})
	}
	return out, nil
}

func registerEmbeddedPillarAPI(d *Dispatcher, b *Backend) {
	d.RegisterModule("embedded.pillar")
	rankCache := newPillarRankingCache()

	d.RegisterMethod("embedded.pillar.getDepositedQsr", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 1, 1)
		if err != nil {
			return nil, err
		}
		addr, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		return queryDepositedQsr(b, types.PillarContract, addr)
	})

	d.RegisterMethod("embedded.pillar.getUncollectedReward", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 1, 1)
		if err != nil {
			return nil, err
		}
		addr, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		return queryUncollectedReward(b, types.PillarContract, addr)
	})

	d.RegisterMethod("embedded.pillar.getFrontierRewardByPage", func(ctx context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 3, 3)
		if err != nil {
			return nil, err
		}
		addr, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		pIdx, pSize, err := decodePageParams(params, 1, MaxPageSize)
		if err != nil {
			return nil, err
		}
		return queryRewardHistoryByPage(ctx, b, types.PillarContract, addr, pIdx, pSize)
	})

	d.RegisterMethod("embedded.pillar.getQsrRegistrationCost", func(_ context.Context, raw json.RawMessage) (any, error) {
		if _, err := decodeParams(raw, 0, 0); err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := b.contractVmContext(ms, types.PillarContract)
		if err != nil {
			return nil, err
		}
		cost, err := pillar.GetPillarQsrCost(vctx, b.params())
		if err != nil {
			return nil, err
		}
		return AmountJSON(cost), nil
	})

	d.RegisterMethod("embedded.pillar.getAll", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 2, 2)
		if err != nil {
			return nil, err
		}
		pIdx, pSize, err := decodePageParams(params, 0, MaxPageSize)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		all, err := rankCache.get(b, ms)
		if err != nil {
			return nil, err
		}
		page, _ := paginateSlice(all, pIdx, pSize)
		return rpcPillarInfoList{
			Count: uint32(len(all)),
			List:  page,
		}, nil
	})

	d.RegisterMethod("embedded.pillar.getByOwner", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 1, 1)
		if err != nil {
			return nil, err
		}
		owner, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		all, err := rankCache.get(b, ms)
		if err != nil {
			return nil, err
		}
		if len(all) > int(MaxPageSize) {
			all = all[:MaxPageSize]
		}
		ownerStr := owner.String()
		out := make([]rpcPillarInfo, 0)
		for _, p := range all {
			if p.OwnerAddress == ownerStr {
				out = append(out, p)
			}
		}
		return out, nil
	})

	d.RegisterMethod("embedded.pillar.getByName", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 1, 1)
		if err != nil {
			return nil, err
		}
		name, err := decodeArg[string](params, 0)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		all, err := rankCache.get(b, ms)
		if err != nil {
			return nil, err
		}
		if len(all) > int(MaxPageSize) {
			all = all[:MaxPageSize]
		}
		for i := range all {
			if all[i].Name == name {
				cp := all[i]
				return &cp, nil
			}
		}
		return nil, nil
	})

	d.RegisterMethod("embedded.pillar.checkNameAvailability", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 1, 1)
		if err != nil {
			return nil, err
		}
		name, err := decodeArg[string](params, 0)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := b.contractVmContext(ms, types.PillarContract)
		if err != nil {
			return nil, err
		}
		existing, err := pillar.GetPillarInfo(vctx, name)
		if errors.Is(err, vmerr.ErrDataNonExistent) {
			return true, nil
		}
		if err != nil {
			return nil, err
		}
		return existing == nil, nil
	})

	d.RegisterMethod("embedded.pillar.getDelegatedPillar", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 1, 1)
		if err != nil {
			return nil, err
		}
		addr, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := b.contractVmContext(ms, types.PillarContract)
		if err != nil {
			return nil, err
		}
		name, err := pillar.GetDelegationInfo(vctx, addr)
		if errors.Is(err, vmerr.ErrDataNonExistent) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if name == "" {
			return nil, nil
		}
		status := uint8(2)
		if pi, err := pillar.GetPillarInfo(vctx, name); err == nil && pi != nil && pi.IsActive() {
			status = 1
		}
		bal, err := ms.GetZnnBalance(addr)
		if err != nil {
			return nil, err
		}
		return &rpcDelegatedPillar{
			Name:   name,
			Status: status,
			Weight: AmountJSON(bal),
		}, nil
	})

	d.RegisterMethod("embedded.pillar.getPillarEpochHistory", func(ctx context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 3, 3)
		if err != nil {
			return nil, err
		}
		name, err := decodeArg[string](params, 0)
		if err != nil {
			return nil, err
		}
		// go-zenon dev checks pageSize before the name length, so a request
		// that breaks both bounds reports the pageSize error.
		pIdx, pSize, err := decodePageParams(params, 1, MaxPageSize)
		if err != nil {
			return nil, err
		}
		if len(name) > MaxPillarNameLen {
			return nil, &RPCError{Code: ErrCodeDefault, Message: "pillar name exceeds 40 bytes"}
		}
		// A request canceled before it starts fails without acquiring the
		// view, even when the page would be empty (pageSize 0, a page past
		// epoch 0 or no lastEpochUpdate) and the walk would never run.
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := b.contractVmContext(ms, types.PillarContract)
		if err != nil {
			return nil, err
		}
		return pillarEpochHistoryPage(ctx, vctx, name, pIdx, pSize)
	})

	// getPillarsHistoryByEpoch scans every pillar's record for the epoch, so
	// ctx is checked before the view is acquired and before each record.
	d.RegisterMethod("embedded.pillar.getPillarsHistoryByEpoch", func(ctx context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 3, 3)
		if err != nil {
			return nil, err
		}
		epoch, err := decodeArg[uint64](params, 0)
		if err != nil {
			return nil, err
		}
		pIdx, pSize, err := decodePageParams(params, 1, MaxPageSize)
		if err != nil {
			return nil, err
		}
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := b.contractVmContext(ms, types.PillarContract)
		if err != nil {
			return nil, err
		}

		var prefix [1 + 8]byte
		prefix[0] = pillar.PrefixPillarEpochHistory
		binary.LittleEndian.PutUint64(prefix[1:9], epoch)

		it, err := vctx.NewStorageIter(prefix[:])
		if err != nil {
			return nil, err
		}
		defer it.Close()

		var all []rpcPillarEpochHistory
		for it.First(); it.Valid(); it.Next() {
			if ctx != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			key := it.Key()
			subIdx := findSubkeyPrefixBytes(key, prefix[:])
			if subIdx < 0 {
				continue
			}
			entryName := string(key[subIdx+len(prefix):])
			var h pillar.PillarEpochHistory
			if err := pillar.ABI().UnpackVariable(&h, "pillarEpochHistory", it.Value()); err != nil {
				continue
			}
			all = append(all, rpcPillarEpochHistory{
				Name:                         entryName,
				Epoch:                        epoch,
				GiveBlockRewardPercentage:    h.GiveBlockRewardPercentage,
				GiveDelegateRewardPercentage: h.GiveDelegateRewardPercentage,
				ProducedBlockNum:             h.ProducedBlockNum,
				ExpectedBlockNum:             h.ExpectedBlockNum,
				Weight:                       AmountJSON(h.Weight),
			})
		}
		if err := it.Error(); err != nil {
			return nil, err
		}
		page, _ := paginateSlice(all, pIdx, pSize)
		return rpcPillarEpochHistoryList{
			Count: int64(len(all)),
			List:  page,
		}, nil
	})
}

// -----------------------------------------------------------------------------
// 5. embedded.plasma (4 Methods — PascalCase getVariables!)
// -----------------------------------------------------------------------------

type rpcPlasmaInfo struct {
	CurrentPlasma uint64     `json:"currentPlasma"`
	MaxPlasma     uint64     `json:"maxPlasma"`
	QsrAmount     AmountJSON `json:"qsrAmount"`
}

type rpcFusionEntry struct {
	QsrAmount        AmountJSON `json:"qsrAmount"`
	Beneficiary      string     `json:"beneficiary"`
	ExpirationHeight uint64     `json:"expirationHeight"`
	ID               string     `json:"id"`
	IsRevocable      bool       `json:"isRevocable"`
}

type rpcFusionEntryList struct {
	QsrAmount AmountJSON       `json:"qsrAmount"`
	Count     int              `json:"count"`
	List      []rpcFusionEntry `json:"list"`
}

type rpcGetRequiredPoWParam struct {
	Address   string   `json:"address"`
	BlockType uint64   `json:"blockType"`
	ToAddress *string  `json:"toAddress"`
	Data      B64Bytes `json:"data"`
}

type rpcGetRequiredPoWResponse struct {
	AvailablePlasma     uint64 `json:"availablePlasma"`
	BasePlasma          uint64 `json:"basePlasma"`
	RequiredDifficulty  uint64 `json:"requiredDifficulty"`
	RequiredFusedPlasma uint64 `json:"requiredFusedPlasma"`
}

// queryUsedChainPlasmaDelta computes the uncommitted fused plasma spent by
// addr since the current committed MomentumStore frontier (curChainPlasma -
// baselineChainPlasma, clamped at 0 when cur <= baseline), mirroring
// internal/vm/supervisor/vm.go so lifetime confirmed ChainPlasma never
// permanently exhausts currentPlasma / availablePlasma.
func queryUsedChainPlasmaDelta(b *Backend, ms *chain.MomentumStore, addr types.Address) (common.Uint256, error) {
	baseline, err := ms.GetAccountStore(addr).ChainPlasma()
	if err != nil {
		return common.ZeroUint256(), err
	}
	if b.AccountPool == nil {
		return common.ZeroUint256(), nil
	}
	as, rel := b.AccountPool.GetFrontierAccountStore(addr)
	if as == nil {
		return common.ZeroUint256(), nil
	}
	cur, err := as.ChainPlasma()
	rel()
	if err != nil {
		return common.ZeroUint256(), err
	}
	if cur.Cmp(baseline) <= 0 {
		return common.ZeroUint256(), nil
	}
	delta, _ := cur.Sub(baseline)
	return delta, nil
}

func uint256ToUint64Sat(u common.Uint256) uint64 {
	if u[1] != 0 || u[2] != 0 || u[3] != 0 {
		return math.MaxUint64
	}
	return u[0]
}

// ceilMulDivSat computes ceil(a * b / d) with exact Uint256 intermediates,
// saturating at math.MaxUint64 so extreme Dynamic Plasma prices never wrap.
func ceilMulDivSat(a, b, d uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	if d == 0 {
		return math.MaxUint64
	}
	prod, overflow := common.FromUint64(a).Mul(common.FromUint64(b))
	if overflow {
		return math.MaxUint64
	}
	q, rem, err := prod.DivMod(common.FromUint64(d))
	if err != nil {
		return math.MaxUint64
	}
	if !rem.IsZero() {
		var addOv bool
		q, addOv = q.Add(common.FromUint64(1))
		if addOv {
			return math.MaxUint64
		}
	}
	return uint256ToUint64Sat(q)
}

// floorMulDivSat computes floor(a * b / d) with exact Uint256 intermediates,
// saturating at math.MaxUint64.
func floorMulDivSat(a, b, d uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	if d == 0 {
		return math.MaxUint64
	}
	prod, overflow := common.FromUint64(a).Mul(common.FromUint64(b))
	if overflow {
		return math.MaxUint64
	}
	q, _, err := prod.DivMod(common.FromUint64(d))
	if err != nil {
		return math.MaxUint64
	}
	return uint256ToUint64Sat(q)
}

func registerEmbeddedPlasmaAPI(d *Dispatcher, b *Backend) {
	d.RegisterModule("embedded.plasma")

	d.RegisterMethod("embedded.plasma.get", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 1, 1)
		if err != nil {
			return nil, err
		}
		addr, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := newRPCVmContext(ms, types.PlasmaContract, b.params(), b.Consensus)
		if err != nil {
			return nil, err
		}
		isDP := ms.IsSporkActive(types.DynamicPlasmaSpork)
		fusedQsr, err := plasma.GetFusedAmount(vctx, addr)
		if err != nil {
			return nil, err
		}
		usedSinceFrontier, err := queryUsedChainPlasmaDelta(b, ms, addr)
		if err != nil {
			return nil, err
		}
		maxP := pow.FusionPlasmaForQsr(fusedQsr, isDP)
		curP := pow.AvailableFusionPlasma(fusedQsr, usedSinceFrontier, isDP)
		return rpcPlasmaInfo{
			CurrentPlasma: curP,
			MaxPlasma:     maxP,
			QsrAmount:     AmountJSON(fusedQsr),
		}, nil
	})

	d.RegisterMethod("embedded.plasma.getEntriesByAddress", func(ctx context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 3, 3)
		if err != nil {
			return nil, err
		}
		addr, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		pIdx, pSize, err := decodePageParams(params, 1, MaxPageSize)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := b.contractVmContext(ms, types.PlasmaContract)
		if err != nil {
			return nil, err
		}
		var frontierH uint64
		if f := vctx.FrontierMomentum(); f != nil {
			frontierH = f.Height
		}

		prefix := plasma.FusionInfoOwnerPrefix(addr)
		it, err := vctx.NewStorageIter(prefix[:])
		if err != nil {
			return nil, err
		}
		defer it.Close()

		var all []rpcFusionEntry
		totalQsr := common.ZeroUint256()
		for it.First(); it.Valid(); it.Next() {
			if ctx != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			key := it.Key()
			if len(key) < types.HashSize {
				continue
			}
			var id types.Hash
			copy(id[:], key[len(key)-types.HashSize:])
			var fi plasma.FusionInfo
			if err := plasma.ABI().UnpackVariable(&fi, "fusionInfo", it.Value()); err != nil {
				continue
			}
			totalQsr, _ = totalQsr.Add(fi.Amount)
			all = append(all, rpcFusionEntry{
				QsrAmount:        AmountJSON(fi.Amount),
				Beneficiary:      fi.Beneficiary.String(),
				ExpirationHeight: fi.ExpirationHeight,
				ID:               id.String(),
				IsRevocable:      frontierH >= fi.ExpirationHeight,
			})
		}
		if err := it.Error(); err != nil {
			return nil, err
		}
		// P7-11 & P7-30: sort by (ExpirationHeight asc, Beneficiary.String() ASCII asc, Id asc)
		// BEFORE paginating.
		slices.SortFunc(all, func(a, b rpcFusionEntry) int {
			if a.ExpirationHeight < b.ExpirationHeight {
				return -1
			}
			if a.ExpirationHeight > b.ExpirationHeight {
				return 1
			}
			if cmp := strings.Compare(a.Beneficiary, b.Beneficiary); cmp != 0 {
				return cmp
			}
			return strings.Compare(a.ID, b.ID)
		})
		page, _ := paginateSlice(all, pIdx, pSize)
		return rpcFusionEntryList{
			QsrAmount: AmountJSON(totalQsr),
			Count:     len(all),
			List:      page,
		}, nil
	})

	d.RegisterMethod("embedded.plasma.getRequiredPoWForAccountBlock", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 1, 1)
		if err != nil {
			return nil, err
		}
		req, err := decodeArg[rpcGetRequiredPoWParam](params, 0)
		if err != nil {
			return nil, err
		}
		var addr types.Address
		if req.Address != "" {
			if addr, err = types.ParseAddress(req.Address); err != nil {
				return nil, &RPCError{Code: ErrCodeInvalidParams, Message: fmt.Sprintf("invalid argument 0: invalid address: %v", err)}
			}
		}
		// P7-34: distinguish absent/null toAddress (*string == nil) from empty/invalid strings.
		//   - absent or null -> -32000 "toAddress is nil" ONLY for BlockTypeUserSend (2);
		//     every other blockType succeeds with ZeroAddress.
		//   - "" or invalid Bech32 -> -32602 for EVERY blockType.
		//   - valid Bech32 (including ZeroAddress) -> succeeds for EVERY blockType.
		var toAddr types.Address
		if req.ToAddress == nil {
			if req.BlockType == nom.BlockTypeUserSend {
				return nil, &RPCError{Code: ErrCodeDefault, Message: "toAddress is nil"}
			}
		} else {
			toAddr, err = types.ParseAddress(*req.ToAddress)
			if err != nil {
				return nil, &RPCError{Code: ErrCodeInvalidParams, Message: fmt.Sprintf("invalid argument 0: invalid toAddress: %v", err)}
			}
		}

		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := newRPCVmContext(ms, types.PlasmaContract, b.params(), b.Consensus)
		if err != nil {
			return nil, err
		}

		probe := &nom.AccountBlock{
			Address:   addr,
			ToAddress: toAddr,
			BlockType: req.BlockType,
			Data:      []byte(req.Data),
		}
		basePlasma, err := pow.GetBasePlasmaForAccountBlock(probe, ms.SporkMask())
		if err != nil {
			return nil, toRPCError(err)
		}
		cfg := b.params().Config()
		sporkEnforced := ms.IsSporkActive(types.Hash(cfg.DynamicPlasmaSporkID))
		f := vctx.FrontierMomentum()
		dynamicPlasmaActive := sporkEnforced && f != nil && f.Version >= cfg.MomentumVersionV2

		fusedQsr, err := plasma.GetFusedAmount(vctx, addr)
		if err != nil {
			return nil, err
		}
		usedSinceFrontier, err := queryUsedChainPlasmaDelta(b, ms, addr)
		if err != nil {
			return nil, err
		}
		availPlasma := pow.AvailableFusionPlasma(fusedQsr, usedSinceFrontier, sporkEnforced)

		reqFused := basePlasma
		if dynamicPlasmaActive {
			reqFusedBig := new(big.Int).Mul(new(big.Int).SetUint64(basePlasma), new(big.Int).SetUint64(f.NextFusionPrice))
			reqFusedBig.Add(reqFusedBig, new(big.Int).SetUint64(pow.PriceScaleFactor-1))
			reqFusedBig.Div(reqFusedBig, new(big.Int).SetUint64(pow.PriceScaleFactor))
			if !reqFusedBig.IsUint64() {
				return nil, toRPCError(vmerr.ErrForbiddenParam)
			}
			reqFused = reqFusedBig.Uint64()
		}

		var reqDiff uint64
		if availPlasma < reqFused {
			var reqWorkPlasma uint64
			if dynamicPlasmaActive {
				var effectivePlasma uint64
				if f.NextFusionPrice > 0 {
					effBig := new(big.Int).Mul(new(big.Int).SetUint64(availPlasma), new(big.Int).SetUint64(pow.PriceScaleFactor))
					effBig.Div(effBig, new(big.Int).SetUint64(f.NextFusionPrice))
					if effBig.IsUint64() {
						effectivePlasma = effBig.Uint64()
					} else {
						effectivePlasma = math.MaxUint64
					}
				}
				var remBase uint64
				if basePlasma > effectivePlasma {
					remBase = basePlasma - effectivePlasma
				}
				workBig := new(big.Int).Mul(new(big.Int).SetUint64(remBase), new(big.Int).SetUint64(f.NextWorkPrice))
				workBig.Add(workBig, new(big.Int).SetUint64(pow.PriceScaleFactor-1))
				workBig.Div(workBig, new(big.Int).SetUint64(pow.PriceScaleFactor))
				if !workBig.IsUint64() {
					return nil, toRPCError(vmerr.ErrForbiddenParam)
				}
				reqWorkPlasma = workBig.Uint64()
			} else {
				reqWorkPlasma = basePlasma - availPlasma
			}
			if reqWorkPlasma > pow.MaxPoWPlasmaForAccountBlock(sporkEnforced) {
				return nil, toRPCError(vmerr.ErrForbiddenParam)
			}
			reqDiff = reqWorkPlasma * pow.PoWDifficultyPerPlasma
		}
		return rpcGetRequiredPoWResponse{
			AvailablePlasma:     availPlasma,
			BasePlasma:          basePlasma,
			RequiredDifficulty:  reqDiff,
			RequiredFusedPlasma: reqFused,
		}, nil
	})

	// Mandatory PascalCase JSON keys (spec/08 §3.1–§3.2)!
	d.RegisterMethod("embedded.plasma.getVariables", func(_ context.Context, raw json.RawMessage) (any, error) {
		if _, err := decodeParams(raw, 0, 0); err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := b.contractVmContext(ms, types.PlasmaContract)
		if err != nil {
			return nil, err
		}
		vars, err := plasma.GetPlasmaVariables(vctx)
		if err != nil {
			return nil, err
		}
		return RPCPlasmaVariables{
			MaxBasePlasmaInMomentum: vars.MaxBasePlasmaInMomentum,
			FusedPlasmaTarget:       vars.FusedPlasmaTarget,
			PowPlasmaTarget:         vars.PowPlasmaTarget,
			MaxPriceChangePercent:   uint64(vars.MaxPriceChangePercent),
			PriceChangeDenominator:  uint64(vars.PriceChangeDenominator),
		}, nil
	})
}

// -----------------------------------------------------------------------------
// 6. embedded.sentinel (5 Methods)
// -----------------------------------------------------------------------------

type rpcSentinelInfo struct {
	Owner                 string `json:"owner"`
	RegistrationTimestamp int64  `json:"registrationTimestamp"`
	IsRevocable           bool   `json:"isRevocable"`
	RevokeCooldown        int64  `json:"revokeCooldown"`
	Active                bool   `json:"active"`
}

type rpcSentinelInfoList struct {
	Count int               `json:"count"`
	List  []rpcSentinelInfo `json:"list"`
}

func toRPCSentinel(si *sentinel.SentinelInfo, nowUnix int64, params *common.ProtocolParams) rpcSentinelInfo {
	cfg := params.Config()
	isRev, cd := computeRevokeWindow(si.RegistrationTimestamp, nowUnix, cfg.SentinelLockTimeSec, cfg.SentinelRevokeThresholdSec)
	return rpcSentinelInfo{
		Owner:                 si.Owner.String(),
		RegistrationTimestamp: si.RegistrationTimestamp,
		IsRevocable:           isRev,
		RevokeCooldown:        cd,
		Active:                si.RevokeTimestamp == 0,
	}
}

func registerEmbeddedSentinelAPI(d *Dispatcher, b *Backend) {
	d.RegisterModule("embedded.sentinel")

	d.RegisterMethod("embedded.sentinel.getByOwner", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 1, 1)
		if err != nil {
			return nil, err
		}
		owner, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := b.contractVmContext(ms, types.SentinelContract)
		if err != nil {
			return nil, err
		}
		si, err := sentinel.GetSentinelInfo(vctx, owner)
		if errors.Is(err, vmerr.ErrDataNonExistent) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if si == nil {
			return nil, nil
		}
		var nowUnix int64
		if f := vctx.FrontierMomentum(); f != nil {
			nowUnix = int64(f.TimestampUnix)
		}
		out := toRPCSentinel(si, nowUnix, b.params())
		return &out, nil
	})

	d.RegisterMethod("embedded.sentinel.getAllActive", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 2, 2)
		if err != nil {
			return nil, err
		}
		pIdx, pSize, err := decodePageParams(params, 0, MaxPageSize)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := b.contractVmContext(ms, types.SentinelContract)
		if err != nil {
			return nil, err
		}
		sentinels, err := sentinel.ListSentinels(vctx)
		if err != nil {
			return nil, err
		}
		var nowUnix int64
		if f := vctx.FrontierMomentum(); f != nil {
			nowUnix = int64(f.TimestampUnix)
		}
		var active []rpcSentinelInfo
		for _, si := range sentinels {
			if si != nil && si.RevokeTimestamp == 0 {
				active = append(active, toRPCSentinel(si, nowUnix, b.params()))
			}
		}
		page, _ := paginateSlice(active, pIdx, pSize)
		return rpcSentinelInfoList{
			Count: len(active),
			List:  page,
		}, nil
	})

	d.RegisterMethod("embedded.sentinel.getDepositedQsr", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 1, 1)
		if err != nil {
			return nil, err
		}
		addr, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		return queryDepositedQsr(b, types.SentinelContract, addr)
	})

	d.RegisterMethod("embedded.sentinel.getUncollectedReward", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 1, 1)
		if err != nil {
			return nil, err
		}
		addr, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		return queryUncollectedReward(b, types.SentinelContract, addr)
	})

	d.RegisterMethod("embedded.sentinel.getFrontierRewardByPage", func(ctx context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 3, 3)
		if err != nil {
			return nil, err
		}
		addr, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		pIdx, pSize, err := decodePageParams(params, 1, MaxPageSize)
		if err != nil {
			return nil, err
		}
		return queryRewardHistoryByPage(ctx, b, types.SentinelContract, addr, pIdx, pSize)
	})
}

// -----------------------------------------------------------------------------
// 7. embedded.stake (3 Methods)
// -----------------------------------------------------------------------------

type rpcStakeEntry struct {
	Amount              AmountJSON `json:"amount"`
	WeightedAmount      AmountJSON `json:"weightedAmount"`
	StartTimestamp      int64      `json:"startTimestamp"`
	ExpirationTimestamp int64      `json:"expirationTimestamp"`
	Address             string     `json:"address"`
	ID                  string     `json:"id"`
}

type rpcStakeEntryList struct {
	TotalAmount         AmountJSON      `json:"totalAmount"`
	TotalWeightedAmount AmountJSON      `json:"totalWeightedAmount"`
	Count               int             `json:"count"`
	List                []rpcStakeEntry `json:"list"`
}

func registerEmbeddedStakeAPI(d *Dispatcher, b *Backend) {
	d.RegisterModule("embedded.stake")

	d.RegisterMethod("embedded.stake.getUncollectedReward", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 1, 1)
		if err != nil {
			return nil, err
		}
		addr, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		return queryUncollectedReward(b, types.StakeContract, addr)
	})

	d.RegisterMethod("embedded.stake.getFrontierRewardByPage", func(ctx context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 3, 3)
		if err != nil {
			return nil, err
		}
		addr, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		pIdx, pSize, err := decodePageParams(params, 1, MaxPageSize)
		if err != nil {
			return nil, err
		}
		return queryRewardHistoryByPage(ctx, b, types.StakeContract, addr, pIdx, pSize)
	})

	d.RegisterMethod("embedded.stake.getEntriesByAddress", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 3, 3)
		if err != nil {
			return nil, err
		}
		addr, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		pIdx, pSize, err := decodePageParams(params, 1, MaxPageSize)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := b.contractVmContext(ms, types.StakeContract)
		if err != nil {
			return nil, err
		}
		entries, err := stake.ListStakeEntriesByAddress(vctx, addr)
		if err != nil {
			return nil, err
		}
		totalAmt := common.ZeroUint256()
		totalWeighted := common.ZeroUint256()
		var filtered []rpcStakeEntry
		for _, e := range entries {
			if e == nil || e.StakeAddress != addr || e.RevokeTime != 0 {
				continue
			}
			totalAmt, _ = totalAmt.Add(e.Amount)
			totalWeighted, _ = totalWeighted.Add(e.WeightedAmount)
			filtered = append(filtered, rpcStakeEntry{
				Amount:              AmountJSON(e.Amount),
				WeightedAmount:      AmountJSON(e.WeightedAmount),
				StartTimestamp:      e.StartTime,
				ExpirationTimestamp: e.ExpirationTime,
				Address:             e.StakeAddress.String(),
				ID:                  e.Id.String(),
			})
		}
		slices.SortFunc(filtered, func(a, b rpcStakeEntry) int {
			if a.ExpirationTimestamp < b.ExpirationTimestamp {
				return -1
			}
			if a.ExpirationTimestamp > b.ExpirationTimestamp {
				return 1
			}
			return strings.Compare(a.ID, b.ID)
		})
		page, _ := paginateSlice(filtered, pIdx, pSize)
		return rpcStakeEntryList{
			TotalAmount:         AmountJSON(totalAmt),
			TotalWeightedAmount: AmountJSON(totalWeighted),
			Count:               len(filtered),
			List:                page,
		}, nil
	})
}

// -----------------------------------------------------------------------------
// 8. embedded.token (3 Methods)
// -----------------------------------------------------------------------------

type rpcTokenList struct {
	Count int         `json:"count"`
	List  []*RPCToken `json:"list"`
}

func listAllTokens(b *Backend, ms *chain.MomentumStore) ([]*RPCToken, error) {
	vctx, err := b.contractVmContext(ms, types.TokenContract)
	if err != nil {
		return nil, err
	}
	it, err := vctx.NewStorageIter([]byte{token.PrefixTokenInfo})
	if err != nil {
		return nil, err
	}
	defer it.Close()

	var all []*RPCToken
	for it.First(); it.Valid(); it.Next() {
		key := it.Key()
		if len(key) < types.ZTSSize {
			continue
		}
		var zts types.ZenonTokenStandard
		copy(zts[:], key[len(key)-types.ZTSSize:])
		var ti token.TokenInfo
		if err := token.ABI().UnpackVariable(&ti, "tokenInfo", it.Value()); err != nil {
			continue
		}
		ti.TokenStandard = zts
		all = append(all, toRPCToken(&ti))
	}
	if err := it.Error(); err != nil {
		return nil, err
	}
	return all, nil
}

func registerEmbeddedTokenAPI(d *Dispatcher, b *Backend) {
	d.RegisterModule("embedded.token")

	d.RegisterMethod("embedded.token.getAll", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 2, 2)
		if err != nil {
			return nil, err
		}
		pIdx, pSize, err := decodePageParams(params, 0, MaxPageSize)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		all, err := listAllTokens(b, ms)
		if err != nil {
			return nil, err
		}
		page, _ := paginateSlice(all, pIdx, pSize)
		return rpcTokenList{Count: len(all), List: page}, nil
	})

	d.RegisterMethod("embedded.token.getByOwner", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 3, 3)
		if err != nil {
			return nil, err
		}
		owner, err := decodeAddressArg(params, 0)
		if err != nil {
			return nil, err
		}
		pIdx, pSize, err := decodePageParams(params, 1, MaxPageSize)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		all, err := listAllTokens(b, ms)
		if err != nil {
			return nil, err
		}
		ownerStr := owner.String()
		var filtered []*RPCToken
		for _, tok := range all {
			if tok.Owner == ownerStr {
				filtered = append(filtered, tok)
			}
		}
		page, _ := paginateSlice(filtered, pIdx, pSize)
		return rpcTokenList{Count: len(filtered), List: page}, nil
	})

	d.RegisterMethod("embedded.token.getByZts", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 1, 1)
		if err != nil {
			return nil, err
		}
		zts, err := decodeZTSArg(params, 0)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := b.contractVmContext(ms, types.TokenContract)
		if err != nil {
			return nil, err
		}
		ti, err := token.GetTokenInfo(vctx, zts)
		if errors.Is(err, vmerr.ErrDataNonExistent) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if ti == nil {
			return nil, nil
		}
		return toRPCToken(ti), nil
	})
}

// -----------------------------------------------------------------------------
// 9. embedded.spork (1 Method)
// -----------------------------------------------------------------------------

type rpcSporkInfo struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Description       string `json:"description"`
	Activated         bool   `json:"activated"`
	EnforcementHeight uint64 `json:"enforcementHeight"`
}

type rpcSporkList struct {
	Count uint32         `json:"count"`
	List  []rpcSporkInfo `json:"list"`
}

func registerEmbeddedSporkAPI(d *Dispatcher, b *Backend) {
	d.RegisterModule("embedded.spork")

	d.RegisterMethod("embedded.spork.getAll", func(_ context.Context, raw json.RawMessage) (any, error) {
		params, err := decodeParams(raw, 2, 2)
		if err != nil {
			return nil, err
		}
		pIdx, pSize, err := decodePageParams(params, 0, MaxPageSize)
		if err != nil {
			return nil, err
		}
		ms, rel, err := requireMomentumStore(b)
		if err != nil {
			return nil, err
		}
		defer rel()
		vctx, err := b.contractVmContext(ms, types.SporkContract)
		if err != nil {
			return nil, err
		}
		it, err := vctx.NewStorageIter([]byte{spork.PrefixSporkInfo})
		if err != nil {
			return nil, err
		}
		defer it.Close()

		var all []rpcSporkInfo
		for it.First(); it.Valid(); it.Next() {
			var si spork.SporkInfo
			if err := spork.ABI().UnpackVariable(&si, "sporkInfo", it.Value()); err != nil {
				continue
			}
			all = append(all, rpcSporkInfo{
				ID:                si.Id.String(),
				Name:              si.Name,
				Description:       si.Description,
				Activated:         si.Activated,
				EnforcementHeight: si.EnforcementHeight,
			})
		}
		if err := it.Error(); err != nil {
			return nil, err
		}
		page, _ := paginateSlice(all, pIdx, pSize)
		return rpcSporkList{
			Count: uint32(len(all)),
			List:  page,
		}, nil
	})
}

// -----------------------------------------------------------------------------
// Storage iterator key-prefix helpers
// -----------------------------------------------------------------------------

// findSubkeyPrefixOffset returns the starting index of the contract storage
// subkey (after [0x03]||addr[20]||[0x04] = 22 bytes, or after [0x04] = 1 byte)
// verifying the first subkey byte matches tag and remaining length >= minLen.
func findSubkeyPrefixOffset(fullKey []byte, tag byte, minLen int) int {
	const fullHdr = 1 + types.AddressSize + 1 // [0x03]||addr[20]||[0x04]
	if len(fullKey) >= fullHdr+minLen &&
		fullKey[0] == chain.PrefixMomentumAccountStore &&
		fullKey[1+types.AddressSize] == chain.PrefixAccountContractStorage &&
		fullKey[fullHdr] == tag {
		return fullHdr
	}
	if len(fullKey) >= 1+minLen &&
		fullKey[0] == chain.PrefixAccountContractStorage &&
		fullKey[1] == tag {
		return 1
	}
	if len(fullKey) >= minLen && fullKey[0] == tag {
		return 0
	}
	return -1
}

func findSubkeyPrefixBytes(fullKey []byte, prefix []byte) int {
	if len(prefix) == 0 {
		return 0
	}
	off := findSubkeyPrefixOffset(fullKey, prefix[0], len(prefix))
	if off < 0 || off+len(prefix) > len(fullKey) {
		return -1
	}
	for i := range prefix {
		if fullKey[off+i] != prefix[i] {
			return -1
		}
	}
	return off
}
