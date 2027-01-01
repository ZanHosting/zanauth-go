# Changelog

All notable changes to this SDK are listed here, newest first. Versions follow [Calendar Versioning](https://calver.org): year, month, and a number that counts up within the month. Go's form puts the year and month second, as in `v0.202612.0`.

## 0.202612.1

- A token whose header has `crit` is refused, as RFC 7515 requires.
- The web sign-in example, also as the README shows it, keeps the pending sign-in until `Finish` succeeds or ZanAuth refuses the code for good, so reloading the page can retry after a temporary error.

## 0.202612.0

Initial release, covering authorization code sign-in with PKCE, sealed session cookies, local access token verification, machine-to-machine tokens, public apps, program account management, and the customer-area management API. It builds on Go 1.26 and later; ML-DSA signatures require Go 1.27 or later.

Public app sessions keep the latest ID token so the sign-out URL can send `id_token_hint`, which lets mobile and desktop apps sign users out without a confirmation prompt. Sealed session cookies omit the ID token to keep them small.
