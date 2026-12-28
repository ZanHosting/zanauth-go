# Quickstart: Sign users in with Go

This walkthrough takes about ten minutes. You'll need Go 1.26 or later and a ZanAuth organization (you can create one at https://zanauth.com).

Because ZanAuth implements standard OpenID Connect, you can use any OpenID Connect library; this SDK is an optional shortcut for the same standard flow.

## 1. Create an application in ZanAuth

In your organization, add a **Web app with a server** application. Register `http://localhost:8080/callback` as its redirect URI and `http://localhost:8080/` as its sign-out redirect URI.

ZanAuth displays four values for the app: the **issuer URL** (`https://<your-address>.zanauth.com`), the **client ID**, the **client secret** (shown only once, so copy it right away), and the discovery URL. This quickstart uses the first three.

## 2. Start a Go module

```sh
mkdir signin && cd signin
go mod init example.com/signin
go get github.com/zanhosting/zanauth-go
```

Running `go mod init` writes your toolchain's exact version (such as `go 1.26.12`) into `go.mod`, which works fine.

## 3. Copy the example

Copy [examples/web_sign_in/main.go](examples/web_sign_in/main.go) into the `signin` directory as `main.go`. The same program is also shown in the [README](README.md#quickstart-a-working-sign-in-with-nethttp).

## 4. Run it

Keep your client secret out of shell history and source files by loading it from your secret store:

```sh
export ZANAUTH_ISSUER=https://<your-address>.zanauth.com
export ZANAUTH_CLIENT_ID=<the client ID>
export ZANAUTH_CLIENT_SECRET=<the client secret>
go run .
```

Open `http://localhost:8080/login` in your browser. You'll be redirected to your organization's sign-in page, returned to `/callback`, and redirected to `/me`, which displays `Signed in as ` followed by your account's subject. On your first visit, choose **Create an account**, pick **Email code** (or set a password), and choose **Continue without one** when ZanAuth offers a backup sign-in method. Users of your app are stored separately from your ZanAuth dashboard account. If port 8080 is already in use, update the port in `main.go` and update the redirect URI registered for your app in ZanAuth.

Here is what the program did, step by step:

1. `client.SignIn.Start` built the authorization URL with a PKCE challenge, `state`, and `nonce`, and stored their private halves in a short-lived sealed cookie (`za_pending`).
2. `client.SignIn.Finish` validated the callback by checking `iss`, verifying `state`, exchanging the authorization code with the PKCE verifier, and checking the ID token's signature and `nonce`.
3. `client.Session.Seal` encrypted the tokens into a sealed session cookie (`za_session`), and `/me` opened that cookie to read the session.

Because this example generates a fresh session key on every startup, restarting it signs everyone out. In a real application, make a key once with `zanauth.GenerateSessionKey()`, keep it in your secret store, and pass it to `zanauth.WithSessionKeys`.

## Troubleshooting

- **Missing environment variable:** If the program exits and names a variable, make sure it is exported in your shell. An `invalid_config` error means the issuer isn't an `https` URL.
- **Redirect URI mismatch:** The callback URL must match the redirect URI registered in ZanAuth exactly, including `localhost` and the port.
- **Cookies on localhost:** The example sets `Secure` on cookies everywhere except plain `http://localhost`, where Safari would drop them. When you deploy over HTTPS, the cookies become `Secure` automatically.
- **Any other error:** Every SDK error is a `*zanauth.Error` with a stable `Code` (use `errors.As` to inspect it; all codes are listed in [errors.go](errors.go)) an `OAuthError` when ZanAuth answered with one, and a `RequestID` you can include when asking for help.

## Next steps

Try the other examples in the repository: [protect an API](examples/protect_api/main.go), [machine to machine](examples/machine_token/main.go), [a command-line sign-in](examples/public_pkce/main.go), [the management API](examples/manage_api/main.go), and [a service's own account](examples/account/main.go).
