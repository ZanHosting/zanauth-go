# Contributing

Thank you for helping improve this SDK. Please keep each pull request small and focused on one change.

- Run `go vet ./...` and `go test ./...` before opening a pull request. None of the tests require a ZanAuth account or network access.
- This module uses only the Go standard library; pull requests that add external dependencies will be declined.
- Keep ML-DSA code in `mldsa.go` behind the `go1.27` build tag, with `mldsa_unsupported.go` returning `unsupported_algorithm` on older Go versions. Test your changes on both Go 1.26 and the latest Go release.
- `api_generated.go` is generated from ZanAuth's OpenAPI document. Please don't edit it by hand; open an issue describing the problem instead.
- Any change to how tokens, `state`, `nonce`, or redirect URLs are validated must include a test demonstrating that invalid input is rejected.
- Never include a real secret, token, or private key in a test, example, or issue.
- Report security vulnerabilities privately by following [SECURITY.md](SECURITY.md).
