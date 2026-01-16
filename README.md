# Chainge Kernel for Go

[![Go Reference](https://pkg.go.dev/badge/github.com/ericyarmo/Chainge-Kernel.golang.svg)](https://pkg.go.dev/github.com/ericyarmo/Chainge-Kernel.golang)
[![Go Version](https://img.shields.io/badge/Go-1.21+-blue.svg)](https://golang.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

The official Go implementation of the Chainge Kernel - a cryptographic primitive for creating tamper-proof, content-addressed receipts.

## Overview

The Chainge Kernel provides a universal format for **cryptographic receipts** - signed attestations that form an auditable, content-addressed DAG (Directed Acyclic Graph). Each receipt contains:

| Field | Description |
|-------|-------------|
| **Author** | Ed25519 public key (32 bytes) - who signed this |
| **Schema** | URI string (ASCII, max 256 bytes) - how to interpret the payload |
| **Refs** | Array of receipt IDs - causal references to other receipts |
| **Payload** | Opaque bytes (max 64KB) - the actual content |
| **Signature** | Ed25519 signature (64 bytes) - cryptographic proof |

## Features

- **Deterministic** - Same inputs always produce identical outputs across all implementations
- **Content-addressed** - Receipt IDs are SHA-256 hashes with domain separation
- **IPFS-compatible** - CIDv1 generation for decentralized storage
- **Canonical encoding** - DAG-CBOR with deterministic key ordering
- **Cross-platform** - Byte-for-byte compatible with Rust, Swift, TypeScript, Kotlin, and Java implementations
- **Zero dependencies** - Uses only Go standard library

## Installation

```bash
go get github.com/ericyarmo/Chainge-Kernel.golang/kernel
```

## Quick Start

```go
package main

import (
    "fmt"
    "log"

    "github.com/ericyarmo/Chainge-Kernel.golang/kernel"
)

func main() {
    // Generate a new keypair
    kp, err := kernel.Generate()
    if err != nil {
        log.Fatal(err)
    }

    // Create a receipt
    receipt, err := kernel.Create(
        kp,
        "example.attestation/v1",
        nil, // No refs
        []byte("Hello, World!"),
    )
    if err != nil {
        log.Fatal(err)
    }

    // Get the receipt ID (content-addressed hash)
    fmt.Println("Receipt ID:", receipt.ID().Hex())

    // Get CID for IPFS
    fmt.Println("CID:", receipt.CID())

    // Verify the signature
    if err := receipt.Verify(); err != nil {
        log.Fatal("Verification failed:", err)
    }

    // Serialize to bytes
    bytes := receipt.ToBytes()

    // Deserialize and verify
    decoded, err := kernel.FromBytes(bytes)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("Decoded ID:", decoded.ID().Hex())
}
```

## API Reference

### `Keypair`

Ed25519 keypair for signing receipts.

```go
// Generate random keypair
kp, err := kernel.Generate()

// Create from 32-byte seed (deterministic)
kp, err := kernel.KeypairFromSeed(seedBytes)

// Get the public key
author := kp.Author()

// Sign a message
signature := kp.Sign(message)
```

### `Receipt`

Immutable, signed attestation.

```go
// Create and sign
receipt, err := kernel.Create(keypair, schema, refs, payload)

// Accessors
receipt.Author()    // Author (public key)
receipt.Schema()    // string
receipt.Refs()      // []ReceiptID (sorted)
receipt.Payload()   // []byte
receipt.Signature() // Signature

// Methods
receipt.ID()        // ReceiptID - content-addressed hash
receipt.CID()       // string - CIDv1 for IPFS
receipt.Verify()    // error - verify signature
receipt.ToBytes()   // []byte - canonical CBOR encoding

// Decode (validates signature)
receipt, err := kernel.FromBytes(bytes)
```

### `ReceiptID`

32-byte content-addressed identifier.

```go
id, err := kernel.ReceiptIDFromHex("abcd...")
id, err := kernel.ReceiptIDFromBytes(bytes)
id.Hex()           // hex string
id.Bytes()         // []byte
id.IsZero()        // bool
id.Compare(other)  // -1, 0, or 1
```

### `Author`

32-byte Ed25519 public key.

```go
author, err := kernel.AuthorFromHex("abcd...")
author, err := kernel.AuthorFromBytes(bytes)
author.Hex()       // hex string
author.Bytes()     // []byte
author.Verify(message, signature) // error
```

## Error Types

```go
var (
    ErrSchemaTooLong     // Schema exceeds 256 bytes
    ErrSchemaNotASCII    // Schema contains non-ASCII
    ErrTooManyRefs       // More than 128 refs
    ErrRefsDuplicate     // Duplicate ref IDs
    ErrRefsNotSorted     // Refs not in canonical order (decode)
    ErrPayloadTooLarge   // Payload exceeds 64KB
    ErrInvalidSignature  // Signature verification failed
    ErrInvalidPublicKey  // Malformed public key
    ErrMalformedReceipt  // CBOR structure invalid
    ErrDecodingFailed    // CBOR parsing failed
)
```

## Canonical Format

Receipts use DAG-CBOR encoding with deterministic key ordering:

```
Receipt = {
    "refs": [bytes],      // Sorted array of 32-byte IDs
    "author": bytes,      // 32-byte public key
    "schema": text,       // ASCII string
    "payload": bytes,     // Opaque data
    "signature": bytes    // 64-byte Ed25519 signature
}
```

Keys are ordered by their CBOR-encoded byte representation (RFC 8949).

### Domain Separation

- **Signing**: `Ed25519Sign("chainge/receipt-sig/v1" || content_cbor)`
- **Receipt ID**: `SHA256("chainge/receipt-id/v1" || receipt_cbor)`

## Cross-Platform Compatibility

This implementation passes the official Chainge Kernel golden vector test suite, ensuring byte-for-byte compatibility with:

- [Chainge-Kernel.TS](https://github.com/ericyarmo/Chainge-Kernel.TS) - TypeScript/JavaScript
- [Chainge-Kernel.Swift](https://github.com/ericyarmo/Chainge-Kernel.Swift) - Swift/iOS/macOS
- [Chainge-Kernel.Rust](https://github.com/chainge/kernel-rust) - Rust
- [Chainge-Kernel.Kotlin](https://github.com/chainge/kernel-kotlin) - Kotlin/Android
- [Chainge-Kernel.Java](https://github.com/chainge/kernel-java) - Java

## Use Cases

- **Supply Chain** - Track goods with signed attestations at each handoff
- **IoT Sensors** - Tamper-proof sensor readings with causal ordering
- **Digital Signatures** - Countersigning, multi-party agreements
- **Audit Logs** - Immutable, verifiable event sequences
- **Decentralized Identity** - Self-sovereign credential issuance

## Requirements

- Go 1.21+

## Running Tests

```bash
go test ./kernel/...
```

The test suite includes:
- Unit tests for all public APIs
- Golden vector tests (10 vectors) for cross-platform compatibility

## License

MIT License - see [LICENSE](LICENSE) for details.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

---

**Part of the Chainge Kernel family** - Universal cryptographic receipts for every platform.
