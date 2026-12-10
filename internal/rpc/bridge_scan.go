package rpc

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"sync/atomic"

	"github.com/0x3639/go-zenon-v1/internal/chain"
	"github.com/0x3639/go-zenon-v1/internal/types"
	"github.com/0x3639/go-zenon-v1/internal/vm/abi_common"
	"github.com/0x3639/go-zenon-v1/internal/vm/contracts/bridge"
	"github.com/0x3639/go-zenon-v1/internal/vm/vmerr"
)

// Bounded, cancellable embedded.bridge list scans (LUP-194).
//
// Every scan here streams the bridge storage prefix, polls the request
// context before opening it, before each entry and again once a pass over
// it has finished, and retains a number of decoded entries that does not
// depend on the page index, instead of materializing the whole history
// before paginating. The lists whose response order is storage order keep
// only the page. The lists sorted by a decoded field select their page with
// selectSortedPage, which keeps at most max(bridgeListWindowCap(), pageSize)
// entries at once. Counts, page contents and page order are identical to
// building the full sorted list and applying paginateSlice to it.

// defaultBridgeListWindowCap is how many decoded entries selectSortedPage
// keeps at once while walking towards a deep page (and so the largest page
// end it selects in a single pass). It is at least MaxPageSize.
const defaultBridgeListWindowCap = 4096

// bridgeListWindowOverride, when positive, replaces
// defaultBridgeListWindowCap. Test-only.
var bridgeListWindowOverride atomic.Int64

func bridgeListWindowCap() uint64 {
	if v := bridgeListWindowOverride.Load(); v > 0 {
		return uint64(v)
	}
	return defaultBridgeListWindowCap
}

// bridgeListSelectHook is an optional test-only callback invoked once per
// selectSortedPage call, when it returns, with the number of storage passes
// it made and the most entries its heap retained at once.
var bridgeListSelectHook atomic.Pointer[func(passes, peak int)]

// errBridgeListScanUnstable fails a multi-pass selection whose passes did
// not see the same entries. The scans re-walk one pinned MVCC snapshot, so
// it is unreachable short of a storage bug; it exists so such a bug cannot
// turn into an endless loop.
var errBridgeListScanUnstable = errors.New("bridge list scan: storage changed between passes")

// listCtxErr is ctx.Err(), or nil for a nil ctx.
func listCtxErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

// bridgeListDecodeHook is an optional test-only callback invoked once per
// wrap or unwrap request ABI decode performed by the embedded.bridge list
// scans, with the storage prefix of the entry (bridge.PrefixWrapRequest or
// bridge.PrefixUnwrapRequest) and its id (wrap request id, or unwrap source
// transaction hash).
var bridgeListDecodeHook atomic.Pointer[func(prefix byte, id types.Hash)]

func decodeWrapForList(id types.Hash, value []byte) (*bridge.WrapTokenRequest, error) {
	if hook := bridgeListDecodeHook.Load(); hook != nil {
		(*hook)(bridge.PrefixWrapRequest, id)
	}
	return bridge.DecodeWrapTokenRequest(id, value)
}

func decodeUnwrapForList(txHash types.Hash, logIndex uint32, value []byte) (*bridge.UnwrapTokenRequest, error) {
	if hook := bridgeListDecodeHook.Load(); hook != nil {
		(*hook)(bridge.PrefixUnwrapRequest, txHash)
	}
	return bridge.DecodeUnwrapTokenRequest(txHash, logIndex, value)
}

// pageWindow is the [start, end) range of list positions paginateSlice
// returns for page pageIndex of size pageSize, computed before the list
// length is known. Positions at or past the end of the list never occur, so
// the clamping paginateSlice applies is implied, and a pageSize of 0 yields
// an empty window. The uint64 product of two uint32 values cannot wrap.
type pageWindow struct{ start, end uint64 }

func newPageWindow(pageIndex, pageSize uint32) pageWindow {
	start := uint64(pageIndex) * uint64(pageSize)
	return pageWindow{start: start, end: start + uint64(pageSize)}
}

func (w pageWindow) contains(position int) bool {
	p := uint64(position)
	return p >= w.start && p < w.end
}

func (w pageWindow) empty() bool { return w.end <= w.start }

// containsBytes returns a raw-value prefilter passing only the packed values
// that contain needle. The bridge ABI decoder copies string fields
// (string(output[begin:begin+length])) and address fields
// (output[index+12:index+32]) verbatim out of one contiguous region of the
// packed value, so a value that does not contain needle can never decode to
// a request whose such field equals needle: skipping it undecoded cannot
// change which requests match. needle must be non-empty.
func containsBytes(needle []byte) func([]byte) bool {
	return func(value []byte) bool {
		return bytes.Contains(value, needle)
	}
}

// boundedHeap keeps the limit smallest items offered to it under cmp, in a
// max-heap (items[0] is the largest kept item). cmp must be a strict total
// order over the offered items (no two compare equal), so the kept set does
// not depend on the order the items are offered in.
type boundedHeap[T any] struct {
	cmp   func(a, b T) int
	limit uint64
	items []T
}

// reset empties the heap, dropping its references to the kept items, and
// sets how many items it keeps from now on.
func (h *boundedHeap[T]) reset(limit uint64) {
	clear(h.items)
	h.items = h.items[:0]
	h.limit = limit
}

func (h *boundedHeap[T]) offer(x T) {
	if uint64(len(h.items)) < h.limit {
		h.items = append(h.items, x)
		h.siftUp(len(h.items) - 1)
		return
	}
	if len(h.items) > 0 && h.cmp(x, h.items[0]) < 0 {
		h.items[0] = x
		h.siftDown(0)
	}
}

func (h *boundedHeap[T]) siftUp(i int) {
	for i > 0 {
		parent := (i - 1) / 2
		if h.cmp(h.items[i], h.items[parent]) <= 0 {
			return
		}
		h.items[i], h.items[parent] = h.items[parent], h.items[i]
		i = parent
	}
}

func (h *boundedHeap[T]) siftDown(i int) {
	n := len(h.items)
	for {
		largest := i
		if l := 2*i + 1; l < n && h.cmp(h.items[l], h.items[largest]) > 0 {
			largest = l
		}
		if r := 2*i + 2; r < n && h.cmp(h.items[r], h.items[largest]) > 0 {
			largest = r
		}
		if largest == i {
			return
		}
		h.items[i], h.items[largest] = h.items[largest], h.items[i]
		i = largest
	}
}

// sorted sorts the kept items in cmp order, in place, and returns them. The
// heap must be reset before it is offered anything else.
func (h *boundedHeap[T]) sorted() []T {
	slices.SortFunc(h.items, h.cmp)
	return h.items
}

// selectSortedPage returns the items on window of the stream scan yields,
// in cmp order, plus the stream length: exactly what sorting the whole
// stream and applying paginateSlice to it returns. scan must yield the same
// items on every call (each call re-walks one pinned storage snapshot), and
// cmp must be a strict total order over them.
//
// The heap never holds more than max(bridgeListWindowCap(), page size)
// items, whatever window.start is; across passes it also carries one
// boundary item.
//
//   - The first pass counts the stream. When the page ends within the first
//     bridgeListWindowCap() positions it keeps the window.end smallest items,
//     whose tail is the page: one pass.
//   - A page at or past the end of the stream is [] as soon as the first
//     pass has counted it, with no further pass.
//   - A deeper page is reached by walking the sorted stream in windows of at
//     most bridgeListWindowCap() positions: each pass keeps the smallest
//     items strictly greater (under cmp) than the last item of the previous
//     window. cmp being a strict total order, the windows partition the
//     sorted stream with no item skipped or repeated. Once the windows cover
//     every position before the page, a last pass keeps the page itself. A
//     deep page costs ceil(window.start/bridgeListWindowCap())+1 passes; the
//     request context bounds them.
//
// ctx is polled after every pass as well as during it, so a request
// cancelled while the last entry is being decoded fails before anything is
// sorted or returned.
func selectSortedPage[T any](
	ctx context.Context,
	window pageWindow,
	cmp func(a, b T) int,
	scan func(yield func(T)) error,
) ([]T, int, error) {
	limit := bridgeListWindowCap()
	passes, peak := 0, 0
	if hook := bridgeListSelectHook.Load(); hook != nil {
		defer func() { (*hook)(passes, peak) }()
	}

	h := &boundedHeap[T]{cmp: cmp}
	var floor T // last item of the previous window, once hasFloor
	hasFloor := false
	total := 0
	pass := func(counting bool) error {
		passes++
		err := scan(func(x T) {
			if counting {
				total++
			}
			if hasFloor && cmp(x, floor) <= 0 {
				return
			}
			h.offer(x)
			peak = max(peak, len(h.items))
		})
		if err != nil {
			return err
		}
		return listCtxErr(ctx)
	}

	switch {
	case window.empty():
		h.reset(0)
	case window.end <= limit:
		h.reset(window.end)
	default:
		h.reset(min(window.start, limit))
	}
	if err := pass(true); err != nil {
		return nil, 0, err
	}
	if window.empty() || window.start >= uint64(total) {
		return []T{}, total, nil
	}
	if window.end <= limit {
		// h holds the min(window.end, total) smallest items.
		return slices.Clone(h.sorted()[window.start:]), total, nil
	}

	// Deep page: window.start < total and window.end > limit.
	covered := uint64(0) // sorted positions [0, covered) are behind floor
	for {
		kept := h.sorted()
		if len(kept) > 0 {
			covered += uint64(len(kept))
			floor, hasFloor = kept[len(kept)-1], true
		}
		if covered >= window.start {
			break
		}
		if len(kept) == 0 {
			return nil, 0, errBridgeListScanUnstable
		}
		h.reset(min(window.start-covered, limit))
		if err := pass(false); err != nil {
			return nil, 0, err
		}
	}
	h.reset(min(window.end, uint64(total)) - window.start)
	if err := pass(false); err != nil {
		return nil, 0, err
	}
	return h.sorted(), total, nil
}

// scanWrapRequestPage walks the wrap requests in storage key order — the
// order bridge.ListWrapTokenRequests returns, newest creation height first —
// and returns the ones on page pageIndex of size pageSize among those match
// accepts, plus how many match accepts.
//
// A nil match accepts every request: then only the requests on the page are
// ABI-decoded and the rest are counted by key. Otherwise every request is
// decoded to test it, except that entries a non-nil candidate rejects are
// skipped undecoded; candidate must pass every value whose request match
// accepts. A request that is decoded and fails to decode fails the scan, as
// it fails bridge.ListWrapTokenRequests, and so does any empty value, decoded
// or not (bridge.ScanWrapTokenRequests rejects it). At most one page of
// requests is retained.
func scanWrapRequestPage(
	ctx context.Context,
	b *Backend,
	ms *chain.MomentumStore,
	vctx abi_common.VmContext,
	candidate func([]byte) bool,
	match func(*bridge.WrapTokenRequest) bool,
	pageIndex, pageSize uint32,
) ([]rpcWrapTokenRequest, int, error) {
	window := newPageWindow(pageIndex, pageSize)
	var rawPage []*bridge.WrapTokenRequest
	count := 0
	err := bridge.ScanWrapTokenRequests(ctx, vctx, func(id types.Hash, value []byte) error {
		if candidate != nil && !candidate(value) {
			return nil
		}
		onPage := window.contains(count)
		if match == nil && !onPage {
			count++
			return nil
		}
		req, err := decodeWrapForList(id, value)
		if err != nil {
			return err
		}
		if match != nil && !match(req) {
			return nil
		}
		if onPage {
			rawPage = append(rawPage, req)
		}
		count++
		return nil
	})
	if err == nil {
		err = listCtxErr(ctx)
	}
	if err != nil {
		return nil, 0, err
	}
	page, err := enrichWrapRequests(b, ms, vctx, rawPage)
	if err != nil {
		return nil, 0, err
	}
	return page, count, nil
}

// unsignedWrapEntry is a decoded unsigned wrap request and its position in
// storage key order.
type unsignedWrapEntry struct {
	req *bridge.WrapTokenRequest
	seq int
}

// compareUnsignedWrapEntries is the embedded.bridge.getAllUnsignedWrapTokenRequests
// response order (go-zenon selectUnsignedWrapRequests backwards over storage keys):
// ascending CreationMomentumHeight, then descending id (since storage keys are
// [0x01]||(MaxInt64-h)||id ascending and go-zenon walks them backwards!).
func compareUnsignedWrapEntries(a, b unsignedWrapEntry) int {
	if c := cmp.Compare(a.req.CreationMomentumHeight, b.req.CreationMomentumHeight); c != 0 {
		return c
	}
	if c := bytes.Compare(b.req.Id[:], a.req.Id[:]); c != 0 {
		return c
	}
	return cmp.Compare(b.seq, a.seq)
}

// scanUnsignedWrapRequestPage returns page pageIndex of size pageSize of the
// wrap requests with an empty signature, oldest first, plus their count.
func scanUnsignedWrapRequestPage(ctx context.Context, b *Backend, ms *chain.MomentumStore, vctx abi_common.VmContext, pageIndex, pageSize uint32) ([]rpcWrapTokenRequest, int, error) {
	scan := func(yield func(unsignedWrapEntry)) error {
		seq := 0
		return bridge.ScanWrapTokenRequests(ctx, vctx, func(id types.Hash, value []byte) error {
			req, err := decodeWrapForList(id, value)
			if err != nil {
				return err
			}
			pos := seq
			seq++
			if req.Signature == "" {
				yield(unsignedWrapEntry{req: req, seq: pos})
			}
			return nil
		})
	}
	entries, count, err := selectSortedPage(ctx, newPageWindow(pageIndex, pageSize), compareUnsignedWrapEntries, scan)
	if err != nil {
		return nil, 0, err
	}
	rawPage := make([]*bridge.WrapTokenRequest, len(entries))
	for i, e := range entries {
		rawPage[i] = e.req
	}
	page, err := enrichWrapRequests(b, ms, vctx, rawPage)
	if err != nil {
		return nil, 0, err
	}
	return page, count, nil
}

type unwrapPairCacheKey struct {
	networkClass uint32
	chainID      uint32
	tokenAddress string
}

// unwrapListEntry is a decoded unwrap request paired with its active token pair
// and its position in storage key order.
type unwrapListEntry struct {
	req  *bridge.UnwrapTokenRequest
	pair *bridge.TokenPair
	seq  int
}

// compareUnwrapListEntries is the embedded.bridge.getAllUnwrapTokenRequests*
// response order: descending RegistrationMomentumHeight, then ascending
// transaction hash, then ascending log index.
func compareUnwrapListEntries(a, b unwrapListEntry) int {
	if c := cmp.Compare(b.req.RegistrationMomentumHeight, a.req.RegistrationMomentumHeight); c != 0 {
		return c
	}
	if c := bytes.Compare(a.req.TransactionHash[:], b.req.TransactionHash[:]); c != 0 {
		return c
	}
	if c := cmp.Compare(a.req.LogIndex, b.req.LogIndex); c != 0 {
		return c
	}
	return cmp.Compare(a.seq, b.seq)
}

// scanUnwrapRequestPage returns page pageIndex of size pageSize of the unwrap
// requests match accepts whose network and token pair still exist (#95), newest
// registration first, plus how many active matching requests exist. Corrupt
// entries propagate an error (matching go-zenon).
func scanUnwrapRequestPage(
	ctx context.Context,
	b *Backend,
	ms *chain.MomentumStore,
	vctx abi_common.VmContext,
	candidate func([]byte) bool,
	match func(*bridge.UnwrapTokenRequest) bool,
	pageIndex, pageSize uint32,
) ([]rpcUnwrapTokenRequest, int, error) {
	pairs := make(map[unwrapPairCacheKey]*bridge.TokenPair)
	seenPairs := make(map[unwrapPairCacheKey]bool)

	scan := func(yield func(unwrapListEntry)) error {
		seq := 0
		return bridge.ScanUnwrapTokenRequests(ctx, vctx, func(txHash types.Hash, logIndex uint32, value []byte) error {
			pos := seq
			seq++
			if candidate != nil && !candidate(value) {
				return nil
			}
			req, err := decodeUnwrapForList(txHash, logIndex, value)
			if err != nil {
				return err
			}
			if match != nil && !match(req) {
				return nil
			}
			pk := unwrapPairCacheKey{
				networkClass: req.NetworkClass,
				chainID:      req.ChainId,
				tokenAddress: req.TokenAddress,
			}
			pair := pairs[pk]
			if !seenPairs[pk] {
				p, pErr := checkActiveBridgePair(vctx, req.NetworkClass, req.ChainId, req.TokenAddress)
				if errors.Is(pErr, vmerr.ErrUnknownNetwork) || errors.Is(pErr, vmerr.ErrTokenNotFound) {
					p, pErr = nil, nil
				}
				if pErr != nil {
					return pErr
				}
				seenPairs[pk] = true
				pairs[pk] = p
				pair = p
			}
			if pair == nil {
				return nil
			}
			yield(unwrapListEntry{req: req, pair: pair, seq: pos})
			return nil
		})
	}
	entries, count, err := selectSortedPage(ctx, newPageWindow(pageIndex, pageSize), compareUnwrapListEntries, scan)
	if err != nil {
		return nil, 0, err
	}
	if len(entries) == 0 {
		return []rpcUnwrapTokenRequest{}, count, nil
	}
	var frontierH uint64
	if f := vctx.FrontierMomentum(); f != nil {
		frontierH = f.Height
	}
	tokCtx, err := resolveBridgeTokenContext(b, ms, vctx)
	if err != nil {
		return nil, 0, err
	}
	tokCache := make(map[types.ZenonTokenStandard]*RPCToken, 4)
	tokSeen := make(map[types.ZenonTokenStandard]bool, 4)
	page := make([]rpcUnwrapTokenRequest, 0, len(entries))
	for _, e := range entries {
		tok, err := lookupBridgeTokenCached(tokCtx, tokCache, tokSeen, e.req.TokenStandard)
		if err != nil {
			return nil, 0, err
		}
		rem := countdownFrom(e.req.RegistrationMomentumHeight, e.pair.RedeemDelay, frontierH)
		page = append(page, toRPCUnwrapRequest(e.req, tok, rem))
	}
	return page, count, nil
}
