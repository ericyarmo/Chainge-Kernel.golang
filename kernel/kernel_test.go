package kernel

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestBasicReceipt(t *testing.T) {
	kp, err := Generate()
	if err != nil {
		t.Fatalf("failed to generate keypair: %v", err)
	}

	receipt, err := Create(kp, "test/v1", nil, []byte("hello"))
	if err != nil {
		t.Fatalf("failed to create receipt: %v", err)
	}

	if err := receipt.Verify(); err != nil {
		t.Fatalf("failed to verify receipt: %v", err)
	}

	if receipt.Author() != kp.Author() {
		t.Error("author mismatch")
	}
	if receipt.Schema() != "test/v1" {
		t.Error("schema mismatch")
	}
	if len(receipt.Refs()) != 0 {
		t.Error("expected no refs")
	}
	if string(receipt.Payload()) != "hello" {
		t.Error("payload mismatch")
	}
}

func TestDeterministicIDs(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = 0x42
	}

	kp, err := KeypairFromSeed(seed)
	if err != nil {
		t.Fatalf("failed to create keypair from seed: %v", err)
	}

	receipt, err := Create(kp, "test/v1", nil, []byte("hello"))
	if err != nil {
		t.Fatalf("failed to create receipt: %v", err)
	}

	id1 := receipt.ID()
	id2 := receipt.ID()

	if id1 != id2 {
		t.Error("receipt IDs should be deterministic")
	}
}

func TestRoundtrip(t *testing.T) {
	kp, err := Generate()
	if err != nil {
		t.Fatalf("failed to generate keypair: %v", err)
	}

	var refBytes [32]byte
	for i := range refBytes {
		refBytes[i] = 0xab
	}
	ref := ReceiptID(refBytes)

	original, err := Create(kp, "test/v1", []ReceiptID{ref}, []byte("hello world"))
	if err != nil {
		t.Fatalf("failed to create receipt: %v", err)
	}

	bytes := original.ToBytes()
	decoded, err := FromBytes(bytes)
	if err != nil {
		t.Fatalf("failed to decode receipt: %v", err)
	}

	if original.ID() != decoded.ID() {
		t.Error("ID mismatch after roundtrip")
	}
	if original.Author() != decoded.Author() {
		t.Error("author mismatch after roundtrip")
	}
	if original.Schema() != decoded.Schema() {
		t.Error("schema mismatch after roundtrip")
	}
}

func TestAutoSortRefs(t *testing.T) {
	kp, err := Generate()
	if err != nil {
		t.Fatalf("failed to generate keypair: %v", err)
	}

	var ref1Bytes, ref2Bytes [32]byte
	for i := range ref1Bytes {
		ref1Bytes[i] = 0xaa
		ref2Bytes[i] = 0xbb
	}
	ref1 := ReceiptID(ref1Bytes)
	ref2 := ReceiptID(ref2Bytes)

	// Pass in wrong order
	receipt, err := Create(kp, "test/v1", []ReceiptID{ref2, ref1}, []byte("payload"))
	if err != nil {
		t.Fatalf("failed to create receipt: %v", err)
	}

	// Should be auto-sorted
	if receipt.Refs()[0] != ref1 {
		t.Error("refs should be sorted, expected ref1 first")
	}
	if receipt.Refs()[1] != ref2 {
		t.Error("refs should be sorted, expected ref2 second")
	}
}

func TestRejectDuplicateRefs(t *testing.T) {
	kp, err := Generate()
	if err != nil {
		t.Fatalf("failed to generate keypair: %v", err)
	}

	var refBytes [32]byte
	for i := range refBytes {
		refBytes[i] = 0xaa
	}
	ref := ReceiptID(refBytes)

	_, err = Create(kp, "test/v1", []ReceiptID{ref, ref}, []byte("payload"))
	if err != ErrRefsDuplicate {
		t.Errorf("expected ErrRefsDuplicate, got %v", err)
	}
}

func TestRejectNonASCIISchema(t *testing.T) {
	kp, err := Generate()
	if err != nil {
		t.Fatalf("failed to generate keypair: %v", err)
	}

	_, err = Create(kp, "test/v1/😀", nil, []byte("hello"))
	if err != ErrSchemaNotASCII {
		t.Errorf("expected ErrSchemaNotASCII, got %v", err)
	}
}

func TestRejectSchemaTooLong(t *testing.T) {
	kp, err := Generate()
	if err != nil {
		t.Fatalf("failed to generate keypair: %v", err)
	}

	longSchema := string(make([]byte, MaxSchemaLen+1))
	for i := range []byte(longSchema) {
		longSchema = longSchema[:i] + "x" + longSchema[i+1:]
	}

	schema := ""
	for i := 0; i < MaxSchemaLen+1; i++ {
		schema += "x"
	}

	_, err = Create(kp, schema, nil, nil)
	if err != ErrSchemaTooLong {
		t.Errorf("expected ErrSchemaTooLong, got %v", err)
	}
}

func TestRejectTooManyRefs(t *testing.T) {
	kp, err := Generate()
	if err != nil {
		t.Fatalf("failed to generate keypair: %v", err)
	}

	refs := make([]ReceiptID, MaxRefs+1)
	for i := range refs {
		var id [32]byte
		id[0] = byte(i % 256)
		id[1] = byte(i / 256)
		refs[i] = ReceiptID(id)
	}

	_, err = Create(kp, "test/v1", refs, nil)
	if err != ErrTooManyRefs {
		t.Errorf("expected ErrTooManyRefs, got %v", err)
	}
}

func TestRejectPayloadTooLarge(t *testing.T) {
	kp, err := Generate()
	if err != nil {
		t.Fatalf("failed to generate keypair: %v", err)
	}

	payload := make([]byte, MaxPayloadLen+1)
	_, err = Create(kp, "test/v1", nil, payload)
	if err != ErrPayloadTooLarge {
		t.Errorf("expected ErrPayloadTooLarge, got %v", err)
	}
}

func TestCIDFormat(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = 0x42
	}

	kp, err := KeypairFromSeed(seed)
	if err != nil {
		t.Fatalf("failed to create keypair from seed: %v", err)
	}

	receipt, err := Create(kp, "test/v1", nil, []byte("hello"))
	if err != nil {
		t.Fatalf("failed to create receipt: %v", err)
	}

	cid := receipt.CID()

	// CID should start with 'b' (base32 multibase prefix)
	if cid[0] != 'b' {
		t.Error("CID should start with 'b'")
	}

	// Should be lowercase
	for _, c := range cid {
		if c >= 'A' && c <= 'Z' {
			t.Error("CID should be lowercase")
			break
		}
	}
}

func TestDomainPrefixes(t *testing.T) {
	if string(SignDomain) != "chainge/receipt-sig/v1" {
		t.Errorf("SignDomain mismatch: %s", SignDomain)
	}
	if len(SignDomain) != 22 {
		t.Errorf("SignDomain length should be 22, got %d", len(SignDomain))
	}

	if string(IDDomain) != "chainge/receipt-id/v1" {
		t.Errorf("IDDomain mismatch: %s", IDDomain)
	}
	if len(IDDomain) != 21 {
		t.Errorf("IDDomain length should be 21, got %d", len(IDDomain))
	}
}

// Golden Vector Tests

type GoldenVector struct {
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	AuthorSeed    string   `json:"author_seed"`
	AuthorPK      string   `json:"author_pk"`
	Schema        string   `json:"schema"`
	Refs          []string `json:"refs"`
	Payload       string   `json:"payload"`
	ContentBytes  string   `json:"content_bytes"`
	SignedMessage string   `json:"signed_message"`
	Signature     string   `json:"signature"`
	ReceiptBytes  string   `json:"receipt_bytes"`
	ReceiptID     string   `json:"receipt_id"`
	CID           string   `json:"cid"`
}

type VectorFile struct {
	Version     string         `json:"version"`
	Description string         `json:"description"`
	DomainSign  string         `json:"domain_sign"`
	DomainID    string         `json:"domain_id"`
	Vectors     []GoldenVector `json:"vectors"`
}

func TestGoldenVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/golden_vectors.json")
	if err != nil {
		t.Fatalf("failed to read golden vectors: %v", err)
	}

	var file VectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatalf("failed to parse golden vectors: %v", err)
	}

	if len(file.Vectors) != 10 {
		t.Fatalf("expected 10 vectors, got %d", len(file.Vectors))
	}

	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			// Parse seed and create keypair
			seed, err := hex.DecodeString(v.AuthorSeed)
			if err != nil {
				t.Fatalf("failed to decode seed: %v", err)
			}

			kp, err := KeypairFromSeed(seed)
			if err != nil {
				t.Fatalf("failed to create keypair: %v", err)
			}

			// Verify author matches
			if kp.Author().Hex() != v.AuthorPK {
				t.Errorf("author mismatch: got %s, want %s", kp.Author().Hex(), v.AuthorPK)
			}

			// Parse refs
			refs := make([]ReceiptID, len(v.Refs))
			refBytes := make([][]byte, len(v.Refs))
			for i, refHex := range v.Refs {
				ref, err := ReceiptIDFromHex(refHex)
				if err != nil {
					t.Fatalf("failed to parse ref: %v", err)
				}
				refs[i] = ref
				refBytes[i] = ref.Bytes()
			}

			// Parse payload
			payload, err := hex.DecodeString(v.Payload)
			if err != nil {
				t.Fatalf("failed to decode payload: %v", err)
			}

			// Test canonical content
			contentBytes := EncodeContent(kp.Author().Bytes(), v.Schema, refBytes, payload)
			if hex.EncodeToString(contentBytes) != v.ContentBytes {
				t.Errorf("content bytes mismatch:\ngot:  %s\nwant: %s", hex.EncodeToString(contentBytes), v.ContentBytes)
			}

			// Test signed message (pre-hash form)
			fullMsg := make([]byte, len(SignDomain)+len(contentBytes))
			copy(fullMsg, SignDomain)
			copy(fullMsg[len(SignDomain):], contentBytes)
			if hex.EncodeToString(fullMsg) != v.SignedMessage {
				t.Errorf("signed message mismatch:\ngot:  %s\nwant: %s", hex.EncodeToString(fullMsg), v.SignedMessage)
			}

			// Create receipt
			receipt, err := Create(kp, v.Schema, refs, payload)
			if err != nil {
				t.Fatalf("failed to create receipt: %v", err)
			}

			// Test signature
			if receipt.Signature().Hex() != v.Signature {
				t.Errorf("signature mismatch:\ngot:  %s\nwant: %s", receipt.Signature().Hex(), v.Signature)
			}

			// Test receipt bytes
			if hex.EncodeToString(receipt.ToBytes()) != v.ReceiptBytes {
				t.Errorf("receipt bytes mismatch:\ngot:  %s\nwant: %s", hex.EncodeToString(receipt.ToBytes()), v.ReceiptBytes)
			}

			// Test receipt ID
			if receipt.ID().Hex() != v.ReceiptID {
				t.Errorf("receipt ID mismatch:\ngot:  %s\nwant: %s", receipt.ID().Hex(), v.ReceiptID)
			}

			// Test CID
			if receipt.CID() != v.CID {
				t.Errorf("CID mismatch:\ngot:  %s\nwant: %s", receipt.CID(), v.CID)
			}

			// Test verification
			if err := receipt.Verify(); err != nil {
				t.Errorf("verification failed: %v", err)
			}

			// Test roundtrip
			decoded, err := FromBytes(receipt.ToBytes())
			if err != nil {
				t.Fatalf("failed to decode receipt: %v", err)
			}
			if decoded.ID() != receipt.ID() {
				t.Error("ID mismatch after roundtrip")
			}
		})
	}
}
