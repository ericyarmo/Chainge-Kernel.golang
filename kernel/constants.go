package kernel

// Domain separation prefixes for cryptographic operations.
var (
	// SignDomain is the prefix for signature messages (22 bytes).
	SignDomain = []byte("chainge/receipt-sig/v1")

	// IDDomain is the prefix for receipt ID computation (21 bytes).
	IDDomain = []byte("chainge/receipt-id/v1")
)

// Size limits.
const (
	// MaxSchemaLen is the maximum schema string length in bytes.
	MaxSchemaLen = 256

	// MaxRefs is the maximum number of refs allowed.
	MaxRefs = 128

	// MaxPayloadLen is the maximum payload size in bytes (64KB).
	MaxPayloadLen = 65536

	// PublicKeySize is the Ed25519 public key size.
	PublicKeySize = 32

	// SignatureSize is the Ed25519 signature size.
	SignatureSize = 64

	// ReceiptIDSize is the SHA-256 hash size.
	ReceiptIDSize = 32
)
