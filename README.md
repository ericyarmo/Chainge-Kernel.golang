# Kernel (Go)

Cryptographic receipts for portable, verifiable memory.

## What It Is

A receipt is a signed attestation:

```go
type Receipt struct {
    Author    [32]byte   // Ed25519 public key
    Schema    string     // Payload type identifier (≤256 bytes)
    Refs      [][32]byte // Links to other receipts (sorted, ≤128)
    Payload   []byte     // Opaque content (≤64KB)
    Signature [64]byte   // Ed25519 signature
}
```

Properties:
- **Signed** - Cryptographic proof of authorship
- **Immutable** - Content-addressed, can't be changed
- **Linkable** - Refs create DAGs (chains, merges, witnesses)
- **Portable** - Verify anywhere, no network required

## Install

```bash
go get github.com/ericyarmo/ChaingeKernelGo/kernel
```

## Usage

```go
import "github.com/ericyarmo/ChaingeKernelGo/kernel"

// Create keypair
kp, _ := kernel.Generate()
// kp, _ := kernel.KeypairFromSeed(seed)  // deterministic

// Create receipt
receipt, _ := kernel.Create(
    kp,
    "example/v1",
    nil,  // refs
    []byte("hello"),
)

// Verify
receipt.Verify()

// Serialize
bytes := receipt.ToBytes()
decoded, _ := kernel.FromBytes(bytes)

// Get IDs
receiptId := receipt.ID()  // 32-byte hash
cid := receipt.CID()       // IPFS CIDv1
```

## Encoding

DAG-CBOR with deterministic key ordering:
- Keys: `refs` < `author` < `schema` < `payload` < `signature`
- Refs sorted lexicographically, no duplicates

Domain separation:
- Signing: `sha256("chainge/receipt-sig/v1" || content_cbor)`
- Receipt ID: `sha256("chainge/receipt-id/v1" || receipt_cbor)`

## Test Vectors

`testdata/golden_vectors.json` contains 10 vectors. Any implementation producing identical outputs is compatible.

```bash
go test ./...
```

## Other Implementations

| Language | Repository |
|----------|------------|
| Rust | [github.com/ericyarmo/Chainge-Kernel](https://github.com/ericyarmo/Chainge-Kernel) |
| TypeScript | [github.com/ericyarmo/ChaingeKernelTS](https://github.com/ericyarmo/ChaingeKernelTS) |
| Swift | [github.com/ericyarmo/ChaingeKernelSwift](https://github.com/ericyarmo/ChaingeKernelSwift) |
| Kotlin | [github.com/ericyarmo/ChaingeKernelKotlin](https://github.com/ericyarmo/ChaingeKernelKotlin) |
| Java | [github.com/ericyarmo/ChaingeKernelJava](https://github.com/ericyarmo/ChaingeKernelJava) |
| Python | [github.com/ericyarmo/ChaingeKernelPy](https://github.com/ericyarmo/ChaingeKernelPy) |
| C# | [github.com/ericyarmo/ChaingeKernelCSharp](https://github.com/ericyarmo/ChaingeKernelCSharp) |
| JavaScript | [github.com/ericyarmo/ChaingeKernelJS](https://github.com/ericyarmo/ChaingeKernelJS) |
| R | [github.com/ericyarmo/ChaingeKernelR](https://github.com/ericyarmo/ChaingeKernelR) |

## Requirements

- Go 1.21+

## License

MIT

## Contact

chaingestl@gmail.com
