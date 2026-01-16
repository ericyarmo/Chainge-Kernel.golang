# Contributing to Chainge Kernel for Go

Thank you for your interest in contributing to the Chainge Kernel! This document provides guidelines for contributing to the Go implementation.

## Code of Conduct

Be respectful, inclusive, and constructive. We're building infrastructure for trust - let's embody that in our community.

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/YOUR_USERNAME/Chainge-Kernel.golang.git`
3. Create a branch: `git checkout -b feature/your-feature`
4. Make your changes
5. Run tests: `go test ./...`
6. Commit with clear messages
7. Push and open a Pull Request

## Development Setup

```bash
# Clone
git clone https://github.com/ericyarmo/Chainge-Kernel.golang.git
cd Chainge-Kernel.golang

# Test
go test ./kernel/...

# Test with verbose output
go test -v ./kernel/...
```

## Golden Vector Compatibility

**Critical**: All changes must maintain compatibility with the golden vector test suite. These vectors ensure byte-for-byte compatibility across all Chainge Kernel implementations (Rust, Swift, TypeScript, etc.).

```bash
go test ./kernel/...
```

If golden tests fail, your changes break cross-platform compatibility and cannot be merged.

## What We're Looking For

### Good Contributions

- Bug fixes with test coverage
- Performance improvements (with benchmarks)
- Documentation improvements
- Additional test cases
- Error message clarity improvements

### Before Adding Features

The Chainge Kernel is intentionally minimal. Before proposing new features:

1. Check if other implementations have the feature
2. Open an issue to discuss the design
3. Consider if it belongs in application code instead

## Pull Request Guidelines

### PR Checklist

- [ ] All tests pass (`go test ./...`)
- [ ] Golden vector tests pass
- [ ] Code compiles without errors
- [ ] Code follows Go conventions (gofmt, golint)
- [ ] Public APIs have GoDoc comments
- [ ] No unnecessary dependencies added
- [ ] Commit messages are clear and descriptive

### Commit Messages

```
feat: Add browser crypto support

- Add Web Crypto API fallback
- Update build configuration
- Add browser tests
```

Use prefixes: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `perf:`

## Code Style

- Follow standard Go conventions
- Run `gofmt` before committing
- Use meaningful variable names
- Document public APIs with GoDoc comments
- Keep functions focused and testable
- Use error wrapping for context

## Testing

### Running Tests

```bash
# All tests
go test ./kernel/...

# Verbose mode
go test -v ./kernel/...

# With race detection
go test -race ./kernel/...
```

### Writing Tests

```go
func TestYourFeature(t *testing.T) {
    // Arrange
    kp, err := kernel.Generate()
    if err != nil {
        t.Fatalf("failed to generate keypair: %v", err)
    }

    // Act
    receipt, err := kernel.Create(kp, "test/v1", nil, []byte("test"))
    if err != nil {
        t.Fatalf("failed to create receipt: %v", err)
    }

    // Assert
    if err := receipt.Verify(); err != nil {
        t.Errorf("verification failed: %v", err)
    }
}
```

## Security

If you discover a security vulnerability, please email security@chainge.io instead of opening a public issue.

## Questions?

- Open a GitHub Issue for bugs or feature discussions
- Check existing issues before creating new ones

## License

By contributing, you agree that your contributions will be licensed under the MIT License.

---

Thank you for helping make Chainge Kernel better!
