// Package kernel provides cryptographic receipts for the Chainge protocol.
package kernel

import "errors"

// Sentinel errors for the Chainge Kernel.
var (
	// ErrSchemaTooLong indicates the schema exceeds MaxSchemaLen bytes.
	ErrSchemaTooLong = errors.New("schema exceeds maximum length")

	// ErrSchemaNotASCII indicates the schema contains non-ASCII characters.
	ErrSchemaNotASCII = errors.New("schema contains non-ASCII characters")

	// ErrTooManyRefs indicates refs array exceeds MaxRefs.
	ErrTooManyRefs = errors.New("too many refs")

	// ErrRefsDuplicate indicates duplicate ref IDs.
	ErrRefsDuplicate = errors.New("duplicate ref IDs")

	// ErrRefsNotSorted indicates refs are not in canonical order.
	ErrRefsNotSorted = errors.New("refs not in canonical sorted order")

	// ErrPayloadTooLarge indicates payload exceeds MaxPayloadLen.
	ErrPayloadTooLarge = errors.New("payload exceeds maximum length")

	// ErrInvalidSignature indicates signature verification failed.
	ErrInvalidSignature = errors.New("invalid signature")

	// ErrInvalidPublicKey indicates malformed public key.
	ErrInvalidPublicKey = errors.New("invalid public key")

	// ErrMalformedReceipt indicates invalid receipt structure.
	ErrMalformedReceipt = errors.New("malformed receipt")

	// ErrDecodingFailed indicates CBOR parsing failed.
	ErrDecodingFailed = errors.New("decoding failed")
)
