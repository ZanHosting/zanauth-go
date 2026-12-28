package zanauth

import "fmt"

// Printing one of these values, with any fmt or log verb, shows only its times
// (an AuthResult: who signed in, or why not), so that no token reaches a log.
// Marshaling to JSON keeps every field, which is how a session is stored.

func (s Session) String() string {
	return fmt.Sprintf("Session{AccessTokenExpiresAt:%d ExpiresAt:%d}", s.AccessTokenExpiresAt, s.ExpiresAt)
}

// GoString is what %#v prints: the same as String.
func (s Session) GoString() string { return s.String() }

func (p PendingSignIn) String() string {
	return fmt.Sprintf("PendingSignIn{ExpiresAt:%d}", p.ExpiresAt)
}

// GoString is what %#v prints: the same as String.
func (p PendingSignIn) GoString() string { return p.String() }

func (t AccessToken) String() string {
	return fmt.Sprintf("AccessToken{ExpiresAt:%d}", t.ExpiresAt)
}

// GoString is what %#v prints: the same as String.
func (t AccessToken) GoString() string { return t.String() }

func (r AuthResult) String() string {
	if r.SignedIn && r.Claims != nil {
		return fmt.Sprintf("AuthResult{SignedIn:true Subject:%q}", r.Claims.Subject)
	}
	return fmt.Sprintf("AuthResult{SignedIn:%t Code:%q}", r.SignedIn, r.Code)
}

// GoString is what %#v prints: the same as String.
func (r AuthResult) GoString() string { return r.String() }
