package kernel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// ReceiptID is a 32-byte content-addressed receipt identifier.
type ReceiptID [ReceiptIDSize]byte

// Zero returns the zero receipt ID.
func (id ReceiptID) Zero() ReceiptID {
	return ReceiptID{}
}

// IsZero returns true if this is the zero ID.
func (id ReceiptID) IsZero() bool {
	return id == ReceiptID{}
}

// Hex returns the hexadecimal encoding of the ID.
func (id ReceiptID) Hex() string {
	return hex.EncodeToString(id[:])
}

// Bytes returns the raw bytes.
func (id ReceiptID) Bytes() []byte {
	return id[:]
}

// Compare compares two receipt IDs lexicographically.
// Returns -1 if id < other, 0 if equal, 1 if id > other.
func (id ReceiptID) Compare(other ReceiptID) int {
	return bytes.Compare(id[:], other[:])
}

// ReceiptIDFromHex parses a receipt ID from hex string.
func ReceiptIDFromHex(s string) (ReceiptID, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return ReceiptID{}, fmt.Errorf("invalid hex: %w", err)
	}
	if len(b) != ReceiptIDSize {
		return ReceiptID{}, fmt.Errorf("receipt ID must be %d bytes, got %d", ReceiptIDSize, len(b))
	}
	var id ReceiptID
	copy(id[:], b)
	return id, nil
}

// ReceiptIDFromBytes creates a receipt ID from bytes.
func ReceiptIDFromBytes(b []byte) (ReceiptID, error) {
	if len(b) != ReceiptIDSize {
		return ReceiptID{}, fmt.Errorf("receipt ID must be %d bytes, got %d", ReceiptIDSize, len(b))
	}
	var id ReceiptID
	copy(id[:], b)
	return id, nil
}

// Author is a 32-byte Ed25519 public key.
type Author [PublicKeySize]byte

// Hex returns the hexadecimal encoding of the author.
func (a Author) Hex() string {
	return hex.EncodeToString(a[:])
}

// Bytes returns the raw bytes.
func (a Author) Bytes() []byte {
	return a[:]
}

// Verify verifies a signature against a message.
func (a Author) Verify(message, signature []byte) error {
	if len(signature) != SignatureSize {
		return ErrInvalidSignature
	}
	if !ed25519.Verify(ed25519.PublicKey(a[:]), message, signature) {
		return ErrInvalidSignature
	}
	return nil
}

// AuthorFromHex parses an author from hex string.
func AuthorFromHex(s string) (Author, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return Author{}, fmt.Errorf("invalid hex: %w", err)
	}
	if len(b) != PublicKeySize {
		return Author{}, fmt.Errorf("author must be %d bytes, got %d", PublicKeySize, len(b))
	}
	var a Author
	copy(a[:], b)
	return a, nil
}

// AuthorFromBytes creates an author from bytes.
func AuthorFromBytes(b []byte) (Author, error) {
	if len(b) != PublicKeySize {
		return Author{}, fmt.Errorf("author must be %d bytes, got %d", PublicKeySize, len(b))
	}
	var a Author
	copy(a[:], b)
	return a, nil
}

// Signature is a 64-byte Ed25519 signature.
type Signature [SignatureSize]byte

// Hex returns the hexadecimal encoding of the signature.
func (s Signature) Hex() string {
	return hex.EncodeToString(s[:])
}

// Bytes returns the raw bytes.
func (s Signature) Bytes() []byte {
	return s[:]
}

// SignatureFromHex parses a signature from hex string.
func SignatureFromHex(s string) (Signature, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return Signature{}, fmt.Errorf("invalid hex: %w", err)
	}
	if len(b) != SignatureSize {
		return Signature{}, fmt.Errorf("signature must be %d bytes, got %d", SignatureSize, len(b))
	}
	var sig Signature
	copy(sig[:], b)
	return sig, nil
}

// SignatureFromBytes creates a signature from bytes.
func SignatureFromBytes(b []byte) (Signature, error) {
	if len(b) != SignatureSize {
		return Signature{}, fmt.Errorf("signature must be %d bytes, got %d", SignatureSize, len(b))
	}
	var sig Signature
	copy(sig[:], b)
	return sig, nil
}

// Keypair is an Ed25519 keypair for signing receipts.
type Keypair struct {
	seed      [32]byte
	publicKey Author
}

// Generate creates a new random keypair.
func Generate() (*Keypair, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	var seed [32]byte
	copy(seed[:], priv[:32])
	var author Author
	copy(author[:], pub)
	return &Keypair{
		seed:      seed,
		publicKey: author,
	}, nil
}

// KeypairFromSeed creates a keypair from a 32-byte seed.
func KeypairFromSeed(seed []byte) (*Keypair, error) {
	if len(seed) != 32 {
		return nil, fmt.Errorf("seed must be 32 bytes, got %d", len(seed))
	}
	var s [32]byte
	copy(s[:], seed)
	priv := ed25519.NewKeyFromSeed(seed)
	var author Author
	copy(author[:], priv.Public().(ed25519.PublicKey))
	return &Keypair{
		seed:      s,
		publicKey: author,
	}, nil
}

// Author returns the public key.
func (kp *Keypair) Author() Author {
	return kp.publicKey
}

// Sign signs a message and returns the signature.
func (kp *Keypair) Sign(message []byte) Signature {
	priv := ed25519.NewKeyFromSeed(kp.seed[:])
	sig := ed25519.Sign(priv, message)
	var signature Signature
	copy(signature[:], sig)
	return signature
}

// SHA256 computes SHA-256 hash of data.
func SHA256(data []byte) [32]byte {
	return sha256.Sum256(data)
}

// SignMessage prepends the sign domain to content for signing.
// Returns domain || content (Ed25519 does its own internal hashing).
func SignMessage(content []byte) []byte {
	msg := make([]byte, len(SignDomain)+len(content))
	copy(msg, SignDomain)
	copy(msg[len(SignDomain):], content)
	return msg
}

// IDMessage prepends the ID domain to receipt bytes for ID computation.
func IDMessage(receiptBytes []byte) ReceiptID {
	msg := make([]byte, len(IDDomain)+len(receiptBytes))
	copy(msg, IDDomain)
	copy(msg[len(IDDomain):], receiptBytes)
	return SHA256(msg)
}
