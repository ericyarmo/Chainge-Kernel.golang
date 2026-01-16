package kernel

import (
	"sort"
)

// Receipt is an immutable, signed attestation.
type Receipt struct {
	author    Author
	schema    string
	refs      []ReceiptID
	payload   []byte
	signature Signature
}

// Create creates and signs a new receipt.
func Create(kp *Keypair, schema string, refs []ReceiptID, payload []byte) (*Receipt, error) {
	// Validate schema
	if len(schema) > MaxSchemaLen {
		return nil, ErrSchemaTooLong
	}
	for _, c := range schema {
		if c > 127 {
			return nil, ErrSchemaNotASCII
		}
	}

	// Validate refs count
	if len(refs) > MaxRefs {
		return nil, ErrTooManyRefs
	}

	// Validate payload
	if len(payload) > MaxPayloadLen {
		return nil, ErrPayloadTooLarge
	}

	// Normalize refs (sort and check duplicates)
	normalizedRefs, err := normalizeRefs(refs)
	if err != nil {
		return nil, err
	}

	// Encode content
	refBytes := make([][]byte, len(normalizedRefs))
	for i, r := range normalizedRefs {
		refBytes[i] = r.Bytes()
	}
	content := EncodeContent(kp.Author().Bytes(), schema, refBytes, payload)

	// Sign
	signMsg := SignMessage(content)
	signature := kp.Sign(signMsg)

	// Make a copy of payload to ensure immutability
	payloadCopy := make([]byte, len(payload))
	copy(payloadCopy, payload)

	return &Receipt{
		author:    kp.Author(),
		schema:    schema,
		refs:      normalizedRefs,
		payload:   payloadCopy,
		signature: signature,
	}, nil
}

// FromBytes decodes and validates a receipt from CBOR bytes.
func FromBytes(data []byte) (*Receipt, error) {
	author, schema, refBytes, payload, signature, err := DecodeReceipt(data)
	if err != nil {
		return nil, err
	}

	// Parse author
	authorObj, err := AuthorFromBytes(author)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}

	// Validate schema
	if len(schema) > MaxSchemaLen {
		return nil, ErrSchemaTooLong
	}
	for _, c := range schema {
		if c > 127 {
			return nil, ErrSchemaNotASCII
		}
	}

	// Parse refs
	if len(refBytes) > MaxRefs {
		return nil, ErrTooManyRefs
	}
	refs := make([]ReceiptID, len(refBytes))
	for i, rb := range refBytes {
		ref, err := ReceiptIDFromBytes(rb)
		if err != nil {
			return nil, ErrMalformedReceipt
		}
		refs[i] = ref
	}

	// Validate refs are sorted (no duplicates allowed in sorted order)
	if err := validateRefsSorted(refs); err != nil {
		return nil, err
	}

	// Validate payload size
	if len(payload) > MaxPayloadLen {
		return nil, ErrPayloadTooLarge
	}

	// Parse signature
	sig, err := SignatureFromBytes(signature)
	if err != nil {
		return nil, ErrMalformedReceipt
	}

	// Create receipt
	receipt := &Receipt{
		author:    authorObj,
		schema:    schema,
		refs:      refs,
		payload:   payload,
		signature: sig,
	}

	// Verify signature
	if err := receipt.Verify(); err != nil {
		return nil, err
	}

	return receipt, nil
}

// Author returns the receipt author (public key).
func (r *Receipt) Author() Author {
	return r.author
}

// Schema returns the schema URI.
func (r *Receipt) Schema() string {
	return r.schema
}

// Refs returns the receipt references.
func (r *Receipt) Refs() []ReceiptID {
	return r.refs
}

// Payload returns the payload bytes.
func (r *Receipt) Payload() []byte {
	return r.payload
}

// Signature returns the signature.
func (r *Receipt) Signature() Signature {
	return r.signature
}

// ToBytes encodes the receipt as canonical CBOR.
func (r *Receipt) ToBytes() []byte {
	refBytes := make([][]byte, len(r.refs))
	for i, ref := range r.refs {
		refBytes[i] = ref.Bytes()
	}
	return EncodeReceipt(r.author.Bytes(), r.schema, refBytes, r.payload, r.signature.Bytes())
}

// ID returns the content-addressed receipt ID.
func (r *Receipt) ID() ReceiptID {
	return IDMessage(r.ToBytes())
}

// CID returns the CIDv1 string for IPFS compatibility.
func (r *Receipt) CID() string {
	receiptBytes := r.ToBytes()
	hash := SHA256(receiptBytes)
	// CIDv1 format: multibase(base32) + version(1) + codec(dag-cbor=0x71) + multihash(sha256)
	// Multihash: hash_type(sha256=0x12) + length(32=0x20) + digest
	cidBytes := make([]byte, 2+2+32)
	cidBytes[0] = 0x01 // CIDv1
	cidBytes[1] = 0x71 // dag-cbor codec
	cidBytes[2] = 0x12 // sha256 hash type
	cidBytes[3] = 0x20 // 32 bytes
	copy(cidBytes[4:], hash[:])

	return "b" + base32Encode(cidBytes)
}

// Verify verifies the receipt signature.
func (r *Receipt) Verify() error {
	refBytes := make([][]byte, len(r.refs))
	for i, ref := range r.refs {
		refBytes[i] = ref.Bytes()
	}
	content := EncodeContent(r.author.Bytes(), r.schema, refBytes, r.payload)
	signMsg := SignMessage(content)
	return r.author.Verify(signMsg, r.signature.Bytes())
}

// normalizeRefs sorts refs and checks for duplicates.
func normalizeRefs(refs []ReceiptID) ([]ReceiptID, error) {
	if len(refs) <= 1 {
		return refs, nil
	}

	// Sort
	sorted := make([]ReceiptID, len(refs))
	copy(sorted, refs)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Compare(sorted[j]) < 0
	})

	// Check duplicates
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			return nil, ErrRefsDuplicate
		}
	}

	return sorted, nil
}

// validateRefsSorted checks that refs are already sorted with no duplicates.
func validateRefsSorted(refs []ReceiptID) error {
	if len(refs) <= 1 {
		return nil
	}

	for i := 1; i < len(refs); i++ {
		cmp := refs[i-1].Compare(refs[i])
		if cmp == 0 {
			return ErrRefsDuplicate
		}
		if cmp > 0 {
			return ErrRefsNotSorted
		}
	}
	return nil
}

// base32Encode encodes data as lowercase base32 without padding (RFC 4648).
func base32Encode(data []byte) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	var result []byte
	buffer := 0
	bitsInBuffer := 0

	for _, b := range data {
		buffer = (buffer << 8) | int(b)
		bitsInBuffer += 8

		for bitsInBuffer >= 5 {
			bitsInBuffer -= 5
			index := (buffer >> bitsInBuffer) & 0x1f
			result = append(result, alphabet[index])
		}
	}

	if bitsInBuffer > 0 {
		index := (buffer << (5 - bitsInBuffer)) & 0x1f
		result = append(result, alphabet[index])
	}

	return string(result)
}
