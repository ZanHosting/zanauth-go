package zanauth

import (
	"context"
	"net/netip"
	"net/url"
)

type clientIPKey struct{}

// WithClientIP gives the calls made with ctx the user's IP address: SignIn.Finish, Session.Refresh,
// Tokens.Introspect and Request.Authenticate send it to ZanAuth, which needs it when the organization or app has the IP address
// check on, or a static key is limited to address ranges. Pass the address your server saw the user at, or
// the one your own proxy tells you, never a header a visitor can set.
func WithClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, clientIPKey{}, ip)
}

// setClientIP adds the address WithClientIP put on ctx, if any, and refuses a value that is no IP address.
func setClientIP(ctx context.Context, form url.Values) error {
	ip, given := ctx.Value(clientIPKey{}).(string)
	if !given {
		return nil
	}
	if addr, err := netip.ParseAddr(ip); err != nil || addr.Zone() != "" {
		return newError(ErrInvalidConfig, "client IP must be an IP address")
	}
	form.Set("za_client_ip", ip)
	return nil
}
