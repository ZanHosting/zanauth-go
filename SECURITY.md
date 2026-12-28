# Security

## Reporting a vulnerability

Please report security vulnerabilities privately. On GitHub, open this repository's **Security** tab and choose **Report a vulnerability**. Don't open a public issue.

Include the SDK version you used, the steps to reproduce the issue, and what happened. We prioritize reports of token forgery or improper token acceptance, token or secret leaks, and ways to read or tamper with a sealed session.

## What this SDK checks

- Access tokens and ID tokens are verified locally for signature validity, an exact `iss` match, `aud`, a strict `exp`, and 30 seconds of leeway on `nbf` and `iat`. Tokens larger than 64 KiB are rejected.
- The `alg: none` algorithm is always rejected, as is any algorithm not listed in the issuer's discovery document. Every signing key must match the token's algorithm, and an ML-DSA key must declare its own algorithm.
- Access tokens and ID tokens without `sub` or `iat` are rejected.
- An ID token with multiple audiences must include an `azp` claim matching your client ID.
- Every sign-in uses PKCE (`S256`), constant-time `state` comparison, and `nonce`, and verifies the `iss` parameter returned on the callback (RFC 9207).
- Session cookies are sealed with AES-256-GCM using the cookie name as additional authenticated data, so a pending sign-in cookie can't be replayed as a session cookie. A session too large for two cookies is rejected rather than truncated.
- Errors include a stable `Code` and never include a token, secret, or authorization code.
- ML-DSA requires Go 1.27 or later. On Go 1.26, ML-DSA tokens and keys return `unsupported_algorithm` and are never accepted without verification.

## Your responsibilities

- Keep client secrets, private keys, and session keys out of source control and logs, and rotate session keys with `WithSessionKeys(newKey, oldKey)`.
- Serve your application over HTTPS and set `Secure` on cookies. The SDK seals only the cookie values; your application sets the HTTP cookies.
- Protect your own application forms against cross-site request forgery; the SDK protects only the sign-in flow.
- Store refresh tokens as carefully as passwords. The session cookie stores them sealed with the session key above.
