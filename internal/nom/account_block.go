package nom

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/0x3639/go-zenon-v1/internal/codec/jsonx"
	"github.com/0x3639/go-zenon-v1/internal/codec/proto"
	"github.com/0x3639/go-zenon-v1/internal/codec/rlp"
	"github.com/0x3639/go-zenon-v1/internal/common"
	"github.com/0x3639/go-zenon-v1/internal/crypto"
	"github.com/0x3639/go-zenon-v1/internal/types"
)

// AccountBlock block type constants (spec/03 §3.1.2, spec/05 §3.1).
const (
	BlockTypeGenesisReceive  uint64 = 1
	BlockTypeUserSend        uint64 = 2
	BlockTypeUserReceive     uint64 = 3
	BlockTypeContractSend    uint64 = 4
	BlockTypeContractReceive uint64 = 5

	// MaxDescendantDepth is the maximum allowed nesting depth of DescendantBlocks (spec/02 §7, spec/03 §3.1.2).
	MaxDescendantDepth = 10_000

	accountBlockHashPreimageSize = 306
)

// AccountBlock codec sentinel errors.
var (
	ErrNilAccountBlock        = errors.New("nom: nil account block")
	ErrMaxDescendantDepth     = errors.New("nom: descendant block depth exceeds 10000")
	ErrInvalidAccountBlock    = errors.New("nom: invalid account block encoding")
	ErrInvalidAccountBlockRLP = errors.New("nom: invalid account block RLP list")
)

// AccountBlock represents a transaction on an account chain.
type AccountBlock struct {
	Version              uint64
	ChainIdentifier      uint64
	BlockType            uint64
	Hash                 types.Hash
	PreviousHash         types.Hash
	Height               uint64
	MomentumAcknowledged types.HashHeight
	Address              types.Address
	ToAddress            types.Address
	Amount               common.Uint256
	TokenStandard        types.ZenonTokenStandard
	FromBlockHash        types.Hash
	DescendantBlocks     []*AccountBlock
	Data                 []byte
	FusedPlasma          uint64
	Difficulty           uint64
	Nonce                Nonce
	BasePlasma           uint64
	TotalPlasma          uint64
	ChangesHash          types.Hash
	PublicKey            []byte
	Signature            []byte
}

// IsSendBlockType reports whether blockType is UserSend (2) or ContractSend (4).
func IsSendBlockType(blockType uint64) bool {
	return blockType == BlockTypeUserSend || blockType == BlockTypeContractSend
}

// IsReceiveBlockType reports whether blockType is GenesisReceive (1), UserReceive (3), or ContractReceive (5).
func IsReceiveBlockType(blockType uint64) bool {
	return blockType == BlockTypeGenesisReceive || blockType == BlockTypeUserReceive || blockType == BlockTypeContractReceive
}

// IsSendBlock reports whether ab is a send block (UserSend or ContractSend).
func (ab *AccountBlock) IsSendBlock() bool {
	return ab != nil && IsSendBlockType(ab.BlockType)
}

// IsReceiveBlock reports whether ab is a receive block (GenesisReceive, UserReceive, or ContractReceive).
func (ab *AccountBlock) IsReceiveBlock() bool {
	return ab != nil && IsReceiveBlockType(ab.BlockType)
}

// Header returns the AccountHeader (Address, Height, Hash) for ab.
func (ab *AccountBlock) Header() types.AccountHeader {
	if ab == nil {
		return types.AccountHeader{}
	}
	return types.AccountHeader{
		Address: ab.Address,
		HashHeight: types.HashHeight{
			Hash:   ab.Hash,
			Height: ab.Height,
		},
	}
}

// Identifier returns the (Hash, Height) identifier of ab.
func (ab *AccountBlock) Identifier() types.HashHeight {
	if ab == nil {
		return types.ZeroHashHeight
	}
	return types.HashHeight{Hash: ab.Hash, Height: ab.Height}
}

// Previous returns the (PreviousHash, Height-1) identifier of ab's parent (clamped at 0 if Height == 0).
func (ab *AccountBlock) Previous() types.HashHeight {
	if ab == nil {
		return types.ZeroHashHeight
	}
	if ab.Height == 0 {
		return types.HashHeight{Hash: ab.PreviousHash, Height: 0}
	}
	return types.HashHeight{Hash: ab.PreviousHash, Height: ab.Height - 1}
}

// ComputeHash computes the canonical FIPS-202 SHA3-256 hash over the exact
// 306-byte fixed preimage (spec/03 §2.3) directly on the stack with 0 allocs/op.
// When DescendantBlocks is empty, the descendant digest is SHA3-256("") = a7ffc6f8...,
// NOT ZeroHash. BasePlasma, TotalPlasma, ChangesHash, PublicKey, and Signature are excluded.
func (ab *AccountBlock) ComputeHash() types.Hash {
	if ab == nil {
		return types.ZeroHash
	}
	var descSponge crypto.KeccakSponge
	for _, d := range ab.DescendantBlocks {
		if d != nil {
			_, _ = descSponge.Write(d.Hash[:])
		} else {
			_, _ = descSponge.Write(types.ZeroHash[:])
		}
	}
	descHash := descSponge.CloneSum()

	var dataSponge crypto.KeccakSponge
	_, _ = dataSponge.Write(ab.Data)
	dataHash := dataSponge.CloneSum()

	amt32 := ab.Amount.ToBytes32()
	maBytes := ab.MomentumAcknowledged.Bytes()

	var preimage [accountBlockHashPreimageSize]byte
	binary.BigEndian.PutUint64(preimage[0:8], ab.Version)
	binary.BigEndian.PutUint64(preimage[8:16], ab.ChainIdentifier)
	binary.BigEndian.PutUint64(preimage[16:24], ab.BlockType)
	copy(preimage[24:56], ab.PreviousHash[:])
	binary.BigEndian.PutUint64(preimage[56:64], ab.Height)
	copy(preimage[64:104], maBytes[:])
	copy(preimage[104:124], ab.Address[:])
	copy(preimage[124:144], ab.ToAddress[:])
	copy(preimage[144:176], amt32[:])
	copy(preimage[176:186], ab.TokenStandard[:])
	copy(preimage[186:218], ab.FromBlockHash[:])
	copy(preimage[218:250], descHash[:])
	copy(preimage[250:282], dataHash[:])
	binary.BigEndian.PutUint64(preimage[282:290], ab.FusedPlasma)
	binary.BigEndian.PutUint64(preimage[290:298], ab.Difficulty)
	copy(preimage[298:306], ab.Nonce.Data[:])

	var s crypto.KeccakSponge
	_, _ = s.Write(preimage[:])
	return types.Hash(s.CloneSum())
}

func cloneBytesPreserveNil(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// cloneRLPBytes copies RLP byte-string payloads into a fresh non-nil slice
// (preserving canonical RLP decode semantics where 0x80 decodes to []byte{}).
func cloneRLPBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// Copy returns a deep copy of ab using an iterative explicit heap stack (zero
// recursion, safe up to arbitrary depth including MaxDescendantDepth = 10,000).
func (ab *AccountBlock) Copy() *AccountBlock {
	if ab == nil {
		return nil
	}
	type copyPair struct {
		src *AccountBlock
		dst *AccountBlock
	}
	cloneShallow := func(src *AccountBlock) *AccountBlock {
		c := *src
		c.Data = cloneBytesPreserveNil(src.Data)
		c.PublicKey = cloneBytesPreserveNil(src.PublicKey)
		c.Signature = cloneBytesPreserveNil(src.Signature)
		if src.DescendantBlocks != nil {
			c.DescendantBlocks = make([]*AccountBlock, len(src.DescendantBlocks))
		} else {
			c.DescendantBlocks = nil
		}
		return &c
	}

	root := cloneShallow(ab)
	stack := []copyPair{{src: ab, dst: root}}
	for len(stack) > 0 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for i, child := range top.src.DescendantBlocks {
			if child == nil {
				continue
			}
			childCopy := cloneShallow(child)
			top.dst.DescendantBlocks[i] = childCopy
			if len(child.DescendantBlocks) > 0 {
				stack = append(stack, copyPair{src: child, dst: childCopy})
			}
		}
	}
	return root
}

// EqualBytes compares all 22 serialized fields of ab and other iteratively
// (zero recursion, safe at depth 10,000).
func (ab *AccountBlock) EqualBytes(other *AccountBlock) bool {
	type eqPair struct {
		a *AccountBlock
		b *AccountBlock
	}
	stack := []eqPair{{a: ab, b: other}}
	for len(stack) > 0 {
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if p.a == p.b {
			continue
		}
		if p.a == nil || p.b == nil {
			return false
		}
		a, b := p.a, p.b
		if a.Version != b.Version ||
			a.ChainIdentifier != b.ChainIdentifier ||
			a.BlockType != b.BlockType ||
			a.Hash != b.Hash ||
			a.PreviousHash != b.PreviousHash ||
			a.Height != b.Height ||
			a.MomentumAcknowledged != b.MomentumAcknowledged ||
			a.Address != b.Address ||
			a.ToAddress != b.ToAddress ||
			a.Amount != b.Amount ||
			a.TokenStandard != b.TokenStandard ||
			a.FromBlockHash != b.FromBlockHash ||
			!bytes.Equal(a.Data, b.Data) ||
			a.FusedPlasma != b.FusedPlasma ||
			a.Difficulty != b.Difficulty ||
			a.Nonce != b.Nonce ||
			a.BasePlasma != b.BasePlasma ||
			a.TotalPlasma != b.TotalPlasma ||
			a.ChangesHash != b.ChangesHash ||
			!bytes.Equal(a.PublicKey, b.PublicKey) ||
			!bytes.Equal(a.Signature, b.Signature) ||
			len(a.DescendantBlocks) != len(b.DescendantBlocks) {
			return false
		}
		for i := range a.DescendantBlocks {
			stack = append(stack, eqPair{a: a.DescendantBlocks[i], b: b.DescendantBlocks[i]})
		}
	}
	return true
}

// bfsNode stores a flattened tree node for iterative bottom-up serialization.
type bfsNode struct {
	blk        *AccountBlock
	depth      int
	firstChild int
	numChild   int
}

func flattenAccountBlockBFS(root *AccountBlock) ([]bfsNode, error) {
	if root == nil {
		return nil, ErrNilAccountBlock
	}
	nodes := []bfsNode{{blk: root, depth: 0}}
	for q := 0; q < len(nodes); q++ {
		cur := nodes[q]
		if len(cur.blk.DescendantBlocks) == 0 {
			continue
		}
		if cur.depth >= MaxDescendantDepth {
			return nil, ErrMaxDescendantDepth
		}
		nodes[q].firstChild = len(nodes)
		count := 0
		for _, child := range cur.blk.DescendantBlocks {
			if child == nil {
				return nil, ErrNilAccountBlock
			}
			nodes = append(nodes, bfsNode{blk: child, depth: cur.depth + 1})
			count++
		}
		nodes[q].numChild = count
	}
	return nodes, nil
}

func rlpUint64Size(v uint64) uint64 {
	if v < 0x80 {
		return 1
	}
	n := uint64(1)
	for v >>= 8; v != 0; v >>= 8 {
		n++
	}
	return 1 + n
}

func rlpUint256Size(v common.Uint256) uint64 {
	if v.IsZero() {
		return 1
	}
	bl := v.BitLen()
	if bl < 8 {
		return 1
	}
	return 1 + uint64((bl+7)/8)
}

// SerializeProto serializes ab into canonical Zenon AccountBlockProto wire bytes
// (tags 1..15, skipping tag 16, 17..23; spec/03 §3.1.2) in O(N) linear time
// using 2-pass sizing + single-buffer iterative streaming up to MaxDescendantDepth (10,000).
func (ab *AccountBlock) SerializeProto() ([]byte, error) {
	nodes, err := flattenAccountBlockBFS(ab)
	if err != nil {
		return nil, err
	}

	// Pass 1 (bottom-up): compute exact serialized byte length of each node.
	msgLen := make([]int, len(nodes))
	for i := len(nodes) - 1; i >= 0; i-- {
		node := nodes[i]
		b := node.blk
		// Fixed-size always-present fields:
		// hash(36) + previousHash(36) + address(24) + toAddress(24) +
		// amount(34) + tokenStandard(12) + fromBlockHash(36) + nonce(11) + changesHash(37) = 250.
		sz := 250
		if b.Version != 0 {
			sz += 1 + proto.SizeVarint(b.Version)
		}
		if b.ChainIdentifier != 0 {
			sz += 1 + proto.SizeVarint(b.ChainIdentifier)
		}
		if b.BlockType != 0 {
			sz += 1 + proto.SizeVarint(b.BlockType)
		}
		if b.Height != 0 {
			sz += 1 + proto.SizeVarint(b.Height)
		}
		hhLen := 36
		if b.MomentumAcknowledged.Height != 0 {
			hhLen += 1 + proto.SizeVarint(b.MomentumAcknowledged.Height)
		}
		sz += 1 + proto.SizeVarint(uint64(hhLen)) + hhLen

		for c := 0; c < node.numChild; c++ {
			cLen := msgLen[node.firstChild+c]
			sz += 1 + proto.SizeVarint(uint64(cLen)) + cLen
		}
		if len(b.Data) > 0 {
			sz += 1 + proto.SizeBytes(len(b.Data))
		}
		if b.FusedPlasma != 0 {
			sz += 1 + proto.SizeVarint(b.FusedPlasma)
		}
		// Tag 16 is intentionally skipped; tags >= 16 occupy 2 bytes.
		if b.Difficulty != 0 {
			sz += 2 + proto.SizeVarint(b.Difficulty)
		}
		if b.BasePlasma != 0 {
			sz += 2 + proto.SizeVarint(b.BasePlasma)
		}
		if b.TotalPlasma != 0 {
			sz += 2 + proto.SizeVarint(b.TotalPlasma)
		}
		if len(b.PublicKey) > 0 {
			sz += 2 + proto.SizeBytes(len(b.PublicKey))
		}
		if len(b.Signature) > 0 {
			sz += 2 + proto.SizeBytes(len(b.Signature))
		}
		msgLen[i] = sz
	}

	// Pass 2 (top-down pre-order): stream directly into one pre-allocated buffer.
	type emitFrame struct {
		nodeIdx   int
		nextChild int
	}
	out := make([]byte, 0, msgLen[0])
	stack := []emitFrame{{nodeIdx: 0, nextChild: 0}}
	var hashBuf [34]byte
	var addrBuf [22]byte
	var hhBuf [48]byte

	for len(stack) > 0 {
		topIdx := len(stack) - 1
		f := &stack[topIdx]
		node := nodes[f.nodeIdx]
		b := node.blk

		if f.nextChild == 0 {
			if b.Version != 0 {
				out = proto.AppendTagVarint(out, 1, b.Version)
			}
			if b.ChainIdentifier != 0 {
				out = proto.AppendTagVarint(out, 2, b.ChainIdentifier)
			}
			if b.BlockType != 0 {
				out = proto.AppendTagVarint(out, 3, b.BlockType)
			}
			out = proto.AppendTagBytes(out, 4, AppendHashProto(hashBuf[:0], b.Hash))
			out = proto.AppendTagBytes(out, 5, AppendHashProto(hashBuf[:0], b.PreviousHash))
			if b.Height != 0 {
				out = proto.AppendTagVarint(out, 6, b.Height)
			}
			out = proto.AppendTagBytes(out, 7, AppendHashHeightProto(hhBuf[:0], b.MomentumAcknowledged))
			out = proto.AppendTagBytes(out, 8, AppendAddressProto(addrBuf[:0], b.Address))
			out = proto.AppendTagBytes(out, 9, AppendAddressProto(addrBuf[:0], b.ToAddress))
			amt32 := b.Amount.ToBytes32()
			out = proto.AppendTagBytes(out, 10, amt32[:])
			out = proto.AppendTagBytes(out, 11, b.TokenStandard[:])
			out = proto.AppendTagBytes(out, 12, AppendHashProto(hashBuf[:0], b.FromBlockHash))
		}

		if f.nextChild < node.numChild {
			childIdx := node.firstChild + f.nextChild
			f.nextChild++
			out = proto.AppendTag(out, 13, proto.WireBytes)
			out = proto.AppendVarint(out, uint64(msgLen[childIdx]))
			stack = append(stack, emitFrame{nodeIdx: childIdx, nextChild: 0})
			continue
		}

		if len(b.Data) > 0 {
			out = proto.AppendTagBytes(out, 14, b.Data)
		}
		if b.FusedPlasma != 0 {
			out = proto.AppendTagVarint(out, 15, b.FusedPlasma)
		}
		// Tag 16 is intentionally skipped per spec/03 §3.1.2.
		if b.Difficulty != 0 {
			out = proto.AppendTagVarint(out, 17, b.Difficulty)
		}
		out = proto.AppendTagBytes(out, 18, b.Nonce.Data[:])
		if b.BasePlasma != 0 {
			out = proto.AppendTagVarint(out, 19, b.BasePlasma)
		}
		if b.TotalPlasma != 0 {
			out = proto.AppendTagVarint(out, 20, b.TotalPlasma)
		}
		out = proto.AppendTagBytes(out, 21, AppendHashProto(hashBuf[:0], b.ChangesHash))
		if len(b.PublicKey) > 0 {
			out = proto.AppendTagBytes(out, 22, b.PublicKey)
		}
		if len(b.Signature) > 0 {
			out = proto.AppendTagBytes(out, 23, b.Signature)
		}
		stack = stack[:topIdx]
	}

	return out, nil
}

// DeserializeAccountBlockProto decodes canonical AccountBlockProto wire bytes
// iteratively using an explicit heap stack up to MaxDescendantDepth (10,000).
// Unknown tags (including tag 16) are skipped cleanly.
func DeserializeAccountBlockProto(data []byte) (*AccountBlock, error) {
	type decTask struct {
		raw      []byte
		depth    int
		parent   *AccountBlock
		childIdx int
	}

	var root *AccountBlock
	stack := []decTask{{raw: data, depth: 0}}

	for len(stack) > 0 {
		task := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		blk := &AccountBlock{}
		var hasHash, hasPrev, hasMA, hasAddr, hasTo, hasZTS, hasFrom, hasNonce, hasChanges bool
		var childRaws [][]byte

		b := task.raw
		pos := 0
		for pos < len(b) {
			num, typ, tn, err := proto.ConsumeTag(b[pos:])
			if err != nil {
				return nil, err
			}
			pos += tn

			switch num {
			case 1:
				if typ != proto.WireVarint {
					return nil, ErrInvalidWireType
				}
				v, vn, err := proto.ConsumeVarint(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				blk.Version = v
			case 2:
				if typ != proto.WireVarint {
					return nil, ErrInvalidWireType
				}
				v, vn, err := proto.ConsumeVarint(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				blk.ChainIdentifier = v
			case 3:
				if typ != proto.WireVarint {
					return nil, ErrInvalidWireType
				}
				v, vn, err := proto.ConsumeVarint(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				blk.BlockType = v
			case 4:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				h, err := DecodeHashProto(raw)
				if err != nil {
					return nil, err
				}
				blk.Hash = h
				hasHash = true
			case 5:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				h, err := DecodeHashProto(raw)
				if err != nil {
					return nil, err
				}
				blk.PreviousHash = h
				hasPrev = true
			case 6:
				if typ != proto.WireVarint {
					return nil, ErrInvalidWireType
				}
				v, vn, err := proto.ConsumeVarint(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				blk.Height = v
			case 7:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				hh, err := DecodeHashHeightProto(raw)
				if err != nil {
					return nil, err
				}
				blk.MomentumAcknowledged = hh
				hasMA = true
			case 8:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				a, err := DecodeAddressProto(raw)
				if err != nil {
					return nil, err
				}
				blk.Address = a
				hasAddr = true
			case 9:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				a, err := DecodeAddressProto(raw)
				if err != nil {
					return nil, err
				}
				blk.ToAddress = a
				hasTo = true
			case 10:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				amt, err := common.FromBytes(raw)
				if err != nil {
					return nil, err
				}
				blk.Amount = amt
			case 11:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				zts, err := types.BytesToZTS(raw)
				if err != nil {
					return nil, err
				}
				blk.TokenStandard = zts
				hasZTS = true
			case 12:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				h, err := DecodeHashProto(raw)
				if err != nil {
					return nil, err
				}
				blk.FromBlockHash = h
				hasFrom = true
			case 13:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				if task.depth >= MaxDescendantDepth {
					return nil, ErrMaxDescendantDepth
				}
				childRaws = append(childRaws, raw)
			case 14:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				blk.Data = append([]byte(nil), raw...)
			case 15:
				if typ != proto.WireVarint {
					return nil, ErrInvalidWireType
				}
				v, vn, err := proto.ConsumeVarint(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				blk.FusedPlasma = v
			case 17:
				if typ != proto.WireVarint {
					return nil, ErrInvalidWireType
				}
				v, vn, err := proto.ConsumeVarint(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				blk.Difficulty = v
			case 18:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				nonce, err := DeserializeNonce(raw)
				if err != nil {
					return nil, err
				}
				blk.Nonce = nonce
				hasNonce = true
			case 19:
				if typ != proto.WireVarint {
					return nil, ErrInvalidWireType
				}
				v, vn, err := proto.ConsumeVarint(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				blk.BasePlasma = v
			case 20:
				if typ != proto.WireVarint {
					return nil, ErrInvalidWireType
				}
				v, vn, err := proto.ConsumeVarint(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				blk.TotalPlasma = v
			case 21:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				h, err := DecodeHashProto(raw)
				if err != nil {
					return nil, err
				}
				blk.ChangesHash = h
				hasChanges = true
			case 22:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				blk.PublicKey = append([]byte(nil), raw...)
			case 23:
				if typ != proto.WireBytes {
					return nil, ErrInvalidWireType
				}
				raw, vn, err := proto.ConsumeBytes(b[pos:])
				if err != nil {
					return nil, err
				}
				pos += vn
				blk.Signature = append([]byte(nil), raw...)
			default:
				sn, err := proto.SkipField(b[pos:], num, typ)
				if err != nil {
					return nil, err
				}
				pos += sn
			}
		}

		if !hasHash || !hasPrev || !hasMA || !hasAddr || !hasTo || !hasZTS || !hasFrom || !hasNonce || !hasChanges {
			return nil, ErrInvalidAccountBlock
		}

		if len(childRaws) > 0 {
			blk.DescendantBlocks = make([]*AccountBlock, len(childRaws))
			for i := len(childRaws) - 1; i >= 0; i-- {
				stack = append(stack, decTask{
					raw:      childRaws[i],
					depth:    task.depth + 1,
					parent:   blk,
					childIdx: i,
				})
			}
		}

		if task.parent == nil {
			root = blk
		} else {
			task.parent.DescendantBlocks[task.childIdx] = blk
		}
	}

	return root, nil
}

// EncodeRLP encodes ab into Zenon's canonical 22-element RLP list in O(N)
// linear time using 2-pass sizing + single-buffer iterative streaming up to
// MaxDescendantDepth (10,000) (spec/03 §3.2).
func (ab *AccountBlock) EncodeRLP() ([]byte, error) {
	nodes, err := flattenAccountBlockBFS(ab)
	if err != nil {
		return nil, err
	}

	// Pass 1 (bottom-up): compute exact payload, descendant-list, and total RLP sizes.
	payloadLen := make([]uint64, len(nodes))
	descLen := make([]uint64, len(nodes))
	encodedLen := make([]uint64, len(nodes))
	for i := len(nodes) - 1; i >= 0; i-- {
		node := nodes[i]
		b := node.blk
		var dLen uint64
		for c := 0; c < node.numChild; c++ {
			dLen += encodedLen[node.firstChild+c]
		}
		descLen[i] = dLen

		// Fixed-size elements: Hash(33) + PreviousHash(33) + Address(21) + ToAddress(21) +
		// TokenStandard(11) + FromBlockHash(33) + Nonce(10) + ChangesHash(33) = 195.
		p := uint64(195)
		p += rlpUint64Size(b.Version)
		p += rlpUint64Size(b.ChainIdentifier)
		p += rlpUint64Size(b.BlockType)
		p += rlpUint64Size(b.Height)
		p += rlp.ListSize(33 + rlpUint64Size(b.MomentumAcknowledged.Height))
		p += rlpUint256Size(b.Amount)
		p += rlp.ListSize(dLen)
		p += uint64(rlp.BytesSize(b.Data))
		p += rlpUint64Size(b.FusedPlasma)
		p += rlpUint64Size(b.Difficulty)
		p += rlpUint64Size(b.BasePlasma)
		p += rlpUint64Size(b.TotalPlasma)
		p += uint64(rlp.BytesSize(b.PublicKey))
		p += uint64(rlp.BytesSize(b.Signature))

		payloadLen[i] = p
		encodedLen[i] = rlp.ListSize(p)
	}

	// Pass 2 (top-down pre-order): stream directly into one pre-allocated buffer.
	type emitFrame struct {
		nodeIdx   int
		nextChild int
	}
	out := make([]byte, 0, encodedLen[0])
	stack := []emitFrame{{nodeIdx: 0, nextChild: 0}}

	for len(stack) > 0 {
		topIdx := len(stack) - 1
		f := &stack[topIdx]
		node := nodes[f.nodeIdx]
		b := node.blk

		if f.nextChild == 0 {
			out = rlp.AppendListHeader(out, payloadLen[f.nodeIdx])
			out = rlp.AppendUint64(out, b.Version)
			out = rlp.AppendUint64(out, b.ChainIdentifier)
			out = rlp.AppendUint64(out, b.BlockType)
			out = rlp.AppendBytes(out, b.Hash[:])
			out = rlp.AppendBytes(out, b.PreviousHash[:])
			out = rlp.AppendUint64(out, b.Height)
			out = AppendHashHeightRLP(out, b.MomentumAcknowledged)
			out = rlp.AppendBytes(out, b.Address[:])
			out = rlp.AppendBytes(out, b.ToAddress[:])
			out = rlp.AppendUint256(out, b.Amount)
			out = rlp.AppendBytes(out, b.TokenStandard[:])
			out = rlp.AppendBytes(out, b.FromBlockHash[:])
			out = rlp.AppendListHeader(out, descLen[f.nodeIdx])
		}

		if f.nextChild < node.numChild {
			childIdx := node.firstChild + f.nextChild
			f.nextChild++
			stack = append(stack, emitFrame{nodeIdx: childIdx, nextChild: 0})
			continue
		}

		out = rlp.AppendBytes(out, b.Data)
		out = rlp.AppendUint64(out, b.FusedPlasma)
		out = rlp.AppendUint64(out, b.Difficulty)
		out = b.Nonce.AppendRLP(out)
		out = rlp.AppendUint64(out, b.BasePlasma)
		out = rlp.AppendUint64(out, b.TotalPlasma)
		out = rlp.AppendBytes(out, b.ChangesHash[:])
		out = rlp.AppendBytes(out, b.PublicKey)
		out = rlp.AppendBytes(out, b.Signature)
		stack = stack[:topIdx]
	}

	return out, nil
}

// DecodeAccountBlockRLP decodes a standalone canonical 22-element RLP AccountBlock
// iteratively up to MaxDescendantDepth (10,000), rejecting trailing bytes,
// non-canonical RLP, and Amount >= 2^255.
func DecodeAccountBlockRLP(b []byte) (*AccountBlock, error) {
	blk, rest, err := decodeAccountBlockRLPStream(b)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, rlp.ErrTrailingBytes
	}
	return blk, nil
}

// decodeAccountBlockRLPStream decodes one AccountBlock tree from the front of b
// and returns the bytes that follow it.
//
// DescendantBlocks are decoded lazily, one child at a time in depth-first wire
// order, the way go-zenon's reflect RLP decoder fills the slice (LUP-166, #32).
// Each ancestor whose descendant list is not finished keeps one descFrame
// holding the unsplit remainder of that list. A child is split off only when
// it is about to be decoded and is appended to its parent only after all 22 of
// its own fields have decoded. So:
//   - pending traversal state is bounded by tree depth, not by sibling
//     count: the stack holds at most one descFrame per unfinished level (at
//     most MaxDescendantDepth frames), and each frame's rest aliases b;
//   - a sibling that has not been reached yet costs no allocation: no slice
//     entry, frame or block exists for a child before it is decoded, so a
//     list of N malformed children (e.g. N bytes of 0xc0) fails on the first
//     one after the same allocation as a list of one;
//   - allocation is made only for blocks that decode: the AccountBlock, its
//     slot in the parent's DescendantBlocks, and copies of its Data,
//     PublicKey and Signature. The copied bytes come from disjoint regions
//     of b, so together they never exceed len(b), and each decoded block's
//     own fields take more than 200 bytes of b, so the block count is
//     bounded by the input size too;
//   - the accept set and every decoded value equal the earlier eager
//     decoder's. Only which error is reported can differ when an input has
//     several defects: a framing error in a later sibling is now found after
//     the parent's trailing fields and the earlier siblings, not before them.
func decodeAccountBlockRLPStream(b []byte) (*AccountBlock, []byte, error) {
	rootContent, topRest, err := rlp.SplitList(b)
	if err != nil {
		return nil, nil, err
	}

	type descFrame struct {
		blk   *AccountBlock // parent whose DescendantBlocks are being filled
		rest  []byte        // undecoded remainder of blk's DescendantBlocks payload
		depth int           // blk's depth (root = 0)
	}

	var (
		root    *AccountBlock
		stack   []descFrame
		content = rootContent // payload of the block decoded next
		depth   = 0           // its depth
		parent  *AccountBlock // its parent; nil for the root
	)

	for {
		blk := &AccountBlock{}
		rem := content
		var raw []byte

		if blk.Version, rem, err = rlp.DecodeUint64(rem); err != nil {
			return nil, nil, err
		}
		if blk.ChainIdentifier, rem, err = rlp.DecodeUint64(rem); err != nil {
			return nil, nil, err
		}
		if blk.BlockType, rem, err = rlp.DecodeUint64(rem); err != nil {
			return nil, nil, err
		}
		if raw, rem, err = rlp.SplitString(rem); err != nil {
			return nil, nil, err
		}
		if blk.Hash, err = types.BytesToHash(raw); err != nil {
			return nil, nil, ErrInvalidAccountBlockRLP
		}
		if raw, rem, err = rlp.SplitString(rem); err != nil {
			return nil, nil, err
		}
		if blk.PreviousHash, err = types.BytesToHash(raw); err != nil {
			return nil, nil, ErrInvalidAccountBlockRLP
		}
		if blk.Height, rem, err = rlp.DecodeUint64(rem); err != nil {
			return nil, nil, err
		}
		if blk.MomentumAcknowledged, rem, err = DecodeHashHeightRLP(rem); err != nil {
			return nil, nil, err
		}
		if raw, rem, err = rlp.SplitString(rem); err != nil {
			return nil, nil, err
		}
		if blk.Address, err = types.BytesToAddress(raw); err != nil {
			return nil, nil, ErrInvalidAccountBlockRLP
		}
		if raw, rem, err = rlp.SplitString(rem); err != nil {
			return nil, nil, err
		}
		if blk.ToAddress, err = types.BytesToAddress(raw); err != nil {
			return nil, nil, ErrInvalidAccountBlockRLP
		}
		if blk.Amount, rem, err = rlp.DecodeUint256(rem); err != nil {
			return nil, nil, err
		}
		if raw, rem, err = rlp.SplitString(rem); err != nil {
			return nil, nil, err
		}
		if blk.TokenStandard, err = types.BytesToZTS(raw); err != nil {
			return nil, nil, ErrInvalidAccountBlockRLP
		}
		if raw, rem, err = rlp.SplitString(rem); err != nil {
			return nil, nil, err
		}
		if blk.FromBlockHash, err = types.BytesToHash(raw); err != nil {
			return nil, nil, ErrInvalidAccountBlockRLP
		}

		// DescendantBlocks list.
		descList, remAfterDesc, err := rlp.SplitList(rem)
		if err != nil {
			return nil, nil, err
		}
		rem = remAfterDesc
		if len(descList) > 0 && depth >= MaxDescendantDepth {
			return nil, nil, ErrMaxDescendantDepth
		}

		if raw, rem, err = rlp.SplitString(rem); err != nil {
			return nil, nil, err
		}
		// Data, PublicKey and Signature are copied so the block does not pin
		// b. Each copy is exactly as long as the field's bytes in b, so the
		// copies are bounded by the input size, not by any declared count.
		blk.Data = cloneRLPBytes(raw)
		if blk.FusedPlasma, rem, err = rlp.DecodeUint64(rem); err != nil {
			return nil, nil, err
		}
		if blk.Difficulty, rem, err = rlp.DecodeUint64(rem); err != nil {
			return nil, nil, err
		}
		if blk.Nonce, rem, err = DecodeNonceRLP(rem); err != nil {
			return nil, nil, err
		}
		if blk.BasePlasma, rem, err = rlp.DecodeUint64(rem); err != nil {
			return nil, nil, err
		}
		if blk.TotalPlasma, rem, err = rlp.DecodeUint64(rem); err != nil {
			return nil, nil, err
		}
		if raw, rem, err = rlp.SplitString(rem); err != nil {
			return nil, nil, err
		}
		if blk.ChangesHash, err = types.BytesToHash(raw); err != nil {
			return nil, nil, ErrInvalidAccountBlockRLP
		}
		if raw, rem, err = rlp.SplitString(rem); err != nil {
			return nil, nil, err
		}
		blk.PublicKey = cloneRLPBytes(raw)
		if raw, rem, err = rlp.SplitString(rem); err != nil {
			return nil, nil, err
		}
		blk.Signature = cloneRLPBytes(raw)
		if len(rem) != 0 {
			return nil, nil, ErrInvalidAccountBlockRLP
		}

		if parent == nil {
			root = blk
		} else {
			parent.DescendantBlocks = append(parent.DescendantBlocks, blk)
		}
		if len(descList) > 0 {
			stack = append(stack, descFrame{blk: blk, rest: descList, depth: depth})
		}

		// Move to the next undecoded child of the deepest unfinished ancestor.
		for len(stack) > 0 && len(stack[len(stack)-1].rest) == 0 {
			stack = stack[:len(stack)-1]
		}
		if len(stack) == 0 {
			break
		}
		top := &stack[len(stack)-1]
		childContent, nextDesc, err := rlp.SplitList(top.rest)
		if err != nil {
			return nil, nil, err
		}
		top.rest = nextDesc
		content, depth, parent = childContent, top.depth+1, top.blk
	}

	return root, topRest, nil
}

// JSON field names for AccountBlock (spec/03 §3.3, spec/08 §3.1: TotalPlasma -> "usedPlasma").
var accountBlockJSONFields = []string{
	"version",              // 0
	"chainIdentifier",      // 1
	"blockType",            // 2
	"hash",                 // 3
	"previousHash",         // 4
	"height",               // 5
	"momentumAcknowledged", // 6
	"address",              // 7
	"toAddress",            // 8
	"amount",               // 9
	"tokenStandard",        // 10
	"fromBlockHash",        // 11
	"descendantBlocks",     // 12
	"data",                 // 13
	"fusedPlasma",          // 14
	"difficulty",           // 15
	"nonce",                // 16
	"basePlasma",           // 17
	"usedPlasma",           // 18
	"changesHash",          // 19
	"publicKey",            // 20
	"signature",            // 21
}

func appendJSONBytesRequired(dst []byte, b []byte) []byte {
	dst = append(dst, '"')
	if len(b) > 0 {
		encodedLen := base64.StdEncoding.EncodedLen(len(b))
		start := len(dst)
		dst = append(dst, make([]byte, encodedLen)...)
		base64.StdEncoding.Encode(dst[start:], b)
	}
	return append(dst, '"')
}

func appendJSONBytesNullable(dst []byte, b []byte) []byte {
	// nil marshals as null; empty non-nil []byte{} marshals as "", spec/03 §3.3.
	if b == nil {
		return append(dst, "null"...)
	}
	return appendJSONBytesRequired(dst, b)
}

// MarshalJSON implements json.Marshaler iteratively (zero recursion, O(N) time,
// safe up to MaxDescendantDepth = 10,000) matching spec/03 §3.3 and spec/08 §3.1.
func (ab *AccountBlock) MarshalJSON() ([]byte, error) {
	if ab == nil {
		return []byte("null"), nil
	}

	type marshalFrame struct {
		blk       *AccountBlock
		nextChild int
	}

	var out []byte
	stack := []marshalFrame{{blk: ab, nextChild: 0}}

	for len(stack) > 0 {
		topIdx := len(stack) - 1
		f := &stack[topIdx]
		b := f.blk

		if f.nextChild == 0 {
			out = append(out, `{"version":`...)
			out = strconv.AppendUint(out, b.Version, 10)
			out = append(out, `,"chainIdentifier":`...)
			out = strconv.AppendUint(out, b.ChainIdentifier, 10)
			out = append(out, `,"blockType":`...)
			out = strconv.AppendUint(out, b.BlockType, 10)
			out = append(out, `,"hash":"`...)
			out = append(out, b.Hash.String()...)
			out = append(out, `","previousHash":"`...)
			out = append(out, b.PreviousHash.String()...)
			out = append(out, `","height":`...)
			out = strconv.AppendUint(out, b.Height, 10)
			out = append(out, `,"momentumAcknowledged":{"hash":"`...)
			out = append(out, b.MomentumAcknowledged.Hash.String()...)
			out = append(out, `","height":`...)
			out = strconv.AppendUint(out, b.MomentumAcknowledged.Height, 10)
			out = append(out, `},"address":"`...)
			out = append(out, b.Address.String()...)
			out = append(out, `","toAddress":"`...)
			out = append(out, b.ToAddress.String()...)
			out = append(out, `","amount":"`...)
			out = append(out, b.Amount.String()...)
			out = append(out, `","tokenStandard":"`...)
			out = append(out, b.TokenStandard.String()...)
			out = append(out, `","fromBlockHash":"`...)
			out = append(out, b.FromBlockHash.String()...)
			out = append(out, `","descendantBlocks":[`...)
		}

		if f.nextChild < len(b.DescendantBlocks) {
			if len(stack) > MaxDescendantDepth {
				return nil, ErrMaxDescendantDepth
			}
			if f.nextChild > 0 {
				out = append(out, ',')
			}
			child := b.DescendantBlocks[f.nextChild]
			f.nextChild++
			if child == nil {
				out = append(out, "null"...)
				continue
			}
			stack = append(stack, marshalFrame{blk: child, nextChild: 0})
			continue
		}

		out = append(out, `],"data":`...)
		out = appendJSONBytesNullable(out, b.Data)
		out = append(out, `,"fusedPlasma":`...)
		out = strconv.AppendUint(out, b.FusedPlasma, 10)
		out = append(out, `,"difficulty":`...)
		out = strconv.AppendUint(out, b.Difficulty, 10)
		out = append(out, `,"nonce":"`...)
		out = append(out, b.Nonce.String()...)
		out = append(out, `","basePlasma":`...)
		out = strconv.AppendUint(out, b.BasePlasma, 10)
		out = append(out, `,"usedPlasma":`...)
		out = strconv.AppendUint(out, b.TotalPlasma, 10)
		out = append(out, `,"changesHash":"`...)
		out = append(out, b.ChangesHash.String()...)
		out = append(out, `","publicKey":`...)
		out = appendJSONBytesNullable(out, b.PublicKey)
		out = append(out, `,"signature":`...)
		out = appendJSONBytesNullable(out, b.Signature)
		out = append(out, '}')

		stack = stack[:topIdx]
	}

	return out, nil
}

func decodeJSONBase64Nullable(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return nil, err
	}
	if s == "" {
		return []byte{}, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

func decodeJSONHashHeight(raw []byte) (types.HashHeight, error) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return types.ZeroHashHeight, nil
	}
	var hh types.HashHeight
	fields := []string{"hash", "height"}
	err := jsonx.IterObject(trimmed, jsonx.MaxDescendantDepth, func(key string, val []byte) error {
		switch jsonx.MatchField(key, fields) {
		case 0:
			return hh.Hash.UnmarshalJSON(val)
		case 1:
			if bytes.Equal(bytes.TrimSpace(val), []byte("null")) {
				return nil
			}
			return json.Unmarshal(val, &hh.Height)
		}
		return nil
	})
	if err != nil {
		return types.ZeroHashHeight, err
	}
	return hh, nil
}

// UnmarshalJSON implements json.Unmarshaler iteratively using jsonx.Cursor
// (O(N) linear time, zero recursion, safe up to MaxDescendantDepth = 10,000),
// enforcing MaxAmountDigits = 77 pre-parse, ASCII case-folding keys, and
// last-duplicate-wins semantics (spec/03 §3.3).
func (ab *AccountBlock) UnmarshalJSON(data []byte) error {
	if ab == nil {
		return ErrNilAccountBlock
	}
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return ErrInvalidNonceHex
	}

	// Each descendant level adds 2 JSON containers ({ and [), plus 2 for leaf fields/momentumAcknowledged.
	maxJSONDepth := 2*MaxDescendantDepth + 8
	cur, err := jsonx.NewCursor(trimmed, maxJSONDepth)
	if err != nil {
		return err
	}

	if err := cur.BeginObject(); err != nil {
		return err
	}

	type unmarshalFrame struct {
		blk      *AccountBlock
		inArray  bool
		depth    int
		hasNonce bool
	}

	*ab = AccountBlock{}
	stack := []unmarshalFrame{{blk: ab, inArray: false, depth: 0}}

	for len(stack) > 0 {
		topIdx := len(stack) - 1
		f := stack[topIdx]

		if f.inArray {
			more, err := cur.MoreArray()
			if err != nil {
				return err
			}
			if !more {
				stack = stack[:topIdx]
				continue
			}
			if f.depth >= MaxDescendantDepth {
				return ErrMaxDescendantDepth
			}
			nextByte, err := cur.Peek()
			if err != nil {
				return err
			}
			if nextByte == 'n' {
				raw, err := cur.ReadRawValue()
				if err != nil {
					return err
				}
				if !bytes.Equal(raw, []byte("null")) {
					return jsonx.ErrInvalidJSON
				}
				return errors.New("descendant block at index " + strconv.Itoa(len(f.blk.DescendantBlocks)) + " is null")
			}
			if err := cur.BeginObject(); err != nil {
				return err
			}
			child := &AccountBlock{}
			f.blk.DescendantBlocks = append(f.blk.DescendantBlocks, child)
			stack = append(stack, unmarshalFrame{blk: child, inArray: false, depth: f.depth + 1})
			continue
		}

		key, ok, err := cur.NextKey()
		if err != nil {
			return err
		}
		if !ok {
			if !stack[topIdx].hasNonce {
				return ErrInvalidNonceHex
			}
			stack = stack[:topIdx]
			continue
		}

		fieldIdx := jsonx.MatchField(key, accountBlockJSONFields)
		if fieldIdx == 12 {
			// descendantBlocks: stream iteratively instead of calling ReadRawValue (prevents O(N^2)!).
			nextByte, err := cur.Peek()
			if err != nil {
				return err
			}
			if nextByte == 'n' {
				raw, err := cur.ReadRawValue()
				if err != nil {
					return err
				}
				if !bytes.Equal(raw, []byte("null")) {
					return jsonx.ErrInvalidJSON
				}
				f.blk.DescendantBlocks = nil
				continue
			}
			if err := cur.BeginArray(); err != nil {
				return err
			}
			// Reset on duplicate descendantBlocks key so last occurrence wins.
			f.blk.DescendantBlocks = nil
			stack = append(stack, unmarshalFrame{blk: f.blk, inArray: true, depth: f.depth})
			continue
		}

		if fieldIdx < 0 {
			if err := cur.SkipValue(); err != nil {
				return err
			}
			continue
		}

		raw, err := cur.ReadRawValue()
		if err != nil {
			return err
		}
		isNull := bytes.Equal(bytes.TrimSpace(raw), []byte("null"))

		switch fieldIdx {
		case 0:
			if !isNull {
				if err := json.Unmarshal(raw, &f.blk.Version); err != nil {
					return err
				}
			}
		case 1:
			if !isNull {
				if err := json.Unmarshal(raw, &f.blk.ChainIdentifier); err != nil {
					return err
				}
			}
		case 2:
			if !isNull {
				if err := json.Unmarshal(raw, &f.blk.BlockType); err != nil {
					return err
				}
			}
		case 3:
			if err := f.blk.Hash.UnmarshalJSON(raw); err != nil {
				return err
			}
		case 4:
			if err := f.blk.PreviousHash.UnmarshalJSON(raw); err != nil {
				return err
			}
		case 5:
			if !isNull {
				if err := json.Unmarshal(raw, &f.blk.Height); err != nil {
					return err
				}
			}
		case 6:
			hh, err := decodeJSONHashHeight(raw)
			if err != nil {
				return err
			}
			f.blk.MomentumAcknowledged = hh
		case 7:
			if err := f.blk.Address.UnmarshalJSON(raw); err != nil {
				return err
			}
		case 8:
			if err := f.blk.ToAddress.UnmarshalJSON(raw); err != nil {
				return err
			}
		case 9:
			if isNull {
				f.blk.Amount = common.ZeroUint256()
			} else {
				var s string
				if err := json.Unmarshal(raw, &s); err != nil {
					return err
				}
				amt, err := jsonx.ParseAmountUint256(s)
				if err != nil {
					return err
				}
				f.blk.Amount = amt
			}
		case 10:
			if err := f.blk.TokenStandard.UnmarshalJSON(raw); err != nil {
				return err
			}
		case 11:
			if err := f.blk.FromBlockHash.UnmarshalJSON(raw); err != nil {
				return err
			}
		case 13:
			b, err := decodeJSONBase64Nullable(raw)
			if err != nil {
				return err
			}
			f.blk.Data = b
		case 14:
			if !isNull {
				if err := json.Unmarshal(raw, &f.blk.FusedPlasma); err != nil {
					return err
				}
			}
		case 15:
			if !isNull {
				if err := json.Unmarshal(raw, &f.blk.Difficulty); err != nil {
					return err
				}
			}
		case 16:
			if isNull {
				f.blk.Nonce = Nonce{}
				stack[topIdx].hasNonce = false
				continue
			}
			if err := f.blk.Nonce.UnmarshalJSON(raw); err != nil {
				return err
			}
			stack[topIdx].hasNonce = true
		case 17:
			if !isNull {
				if err := json.Unmarshal(raw, &f.blk.BasePlasma); err != nil {
					return err
				}
			}
		case 18:
			if !isNull {
				if err := json.Unmarshal(raw, &f.blk.TotalPlasma); err != nil {
					return err
				}
			}
		case 19:
			if err := f.blk.ChangesHash.UnmarshalJSON(raw); err != nil {
				return err
			}
		case 20:
			b, err := decodeJSONBase64Nullable(raw)
			if err != nil {
				return err
			}
			f.blk.PublicKey = b
		case 21:
			b, err := decodeJSONBase64Nullable(raw)
			if err != nil {
				return err
			}
			f.blk.Signature = b
		}
	}

	return cur.Finish()
}
