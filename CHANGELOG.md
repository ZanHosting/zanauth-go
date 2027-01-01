# Changelog

All notable changes to this SDK are listed here, newest first. Versions follow [Calendar Versioning](https://calver.org): year, month, and a number that counts up within the month. Go's form puts the year and month second, as in `v0.202612.0`.

## 0.202701.0

- The library itself is unchanged since 0.202612.2.
- The web sign-in example now refreshes its session. It passes the user's IP address when it finishes the sign-in and at every refresh, as ZanAuth's IP address check needs.
- The README says that adding a secret or a key to a machine takes the Credentials manager role.
- The sign-up fields and an app's profile fields take only -1 (off), 1 (optional) or 100 (required), as their descriptions say.

## 0.202612.2

- The sign-in options take `InviteKey`, the `za_invite_key` of an invite link, so that an invited user can sign up.
- The customer area takes back a role invite to a team: `Team.DeleteRoleInvite`, for a galaxy and for a solar system.
- The token, refresh and introspection calls follow no redirect.
- Printing the client or a credential leaves out the client secret, the private key and the session keys.
- `WithAPIURL` takes plain http only for localhost: an app that reaches another machine over plain http stops working until the address is https.
- An app that hasn't been able to read ZanAuth's keys for 24 hours refuses tokens until it can.
- `WithClientIP` gives `SignIn.Finish`, `Session.Refresh`, `Tokens.Introspect` and `Request.Authenticate` the user's IP address, which ZanAuth needs when the IP address check is on or a static key is limited to address ranges.
- The command-line sign-in example passes over a callback that isn't its own and goes on waiting.
- The web sign-in example signs out only on a POST from its own page.

## 0.202612.1

- A token whose header has `crit` is refused, as RFC 7515 requires.
- The web sign-in example, also as the README shows it, keeps the pending sign-in until `Finish` succeeds or ZanAuth refuses the code for good, so reloading the page can retry after a temporary error.

## 0.202612.0

Initial release, covering authorization code sign-in with PKCE, sealed session cookies, local access token verification, machine-to-machine tokens, public apps, program account management, and the customer-area management API. It builds on Go 1.26 and later; ML-DSA signatures require Go 1.27 or later.

Public app sessions keep the latest ID token so the sign-out URL can send `id_token_hint`, which lets mobile and desktop apps sign users out without a confirmation prompt. Sealed session cookies omit the ID token to keep them small.
