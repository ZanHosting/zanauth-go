package zanauth

import "fmt"

// ErrorCode identifies a stable failure reason returned by the SDK.
type ErrorCode string

const (
	ErrInvalidConfig       ErrorCode = "invalid_config"
	ErrDiscoveryFailed     ErrorCode = "discovery_failed"
	ErrJWKSFailed          ErrorCode = "jwks_failed"
	ErrTokenMalformed      ErrorCode = "token_malformed"
	ErrInvalidToken        ErrorCode = "invalid_token"
	ErrAlgorithmNotAllowed ErrorCode = "algorithm_not_allowed"
	ErrUnsupportedAlg      ErrorCode = "unsupported_algorithm"
	ErrUnknownKeyID        ErrorCode = "unknown_key_id"
	ErrInvalidSignature    ErrorCode = "invalid_signature"
	ErrInvalidIssuer       ErrorCode = "invalid_issuer"
	ErrUnknownIssuer       ErrorCode = "unknown_issuer"
	ErrInvalidAudience     ErrorCode = "invalid_audience"
	ErrInvalidTokenType    ErrorCode = "invalid_token_type"
	ErrTokenExpired        ErrorCode = "token_expired"
	ErrTokenNotYetValid    ErrorCode = "token_not_yet_valid"
	ErrInvalidNonce        ErrorCode = "invalid_nonce"
	ErrSubjectMismatch     ErrorCode = "subject_mismatch"
	ErrInvalidState        ErrorCode = "invalid_state"
	ErrInvalidCallback     ErrorCode = "invalid_callback"
	ErrPendingExpired      ErrorCode = "pending_expired"
	ErrInvalidSession      ErrorCode = "invalid_session"
	ErrInvalidKey          ErrorCode = "invalid_key"
	ErrOAuthError          ErrorCode = "oauth_error"
	ErrNetworkError        ErrorCode = "network_error" // ZanAuth could not be reached
	ErrHTTPError           ErrorCode = "http_error"    // ZanAuth returned an unexpected response
	ErrMissingCredential   ErrorCode = "missing_credential"
)

// Error is the typed error value returned by all SDK operations.
// It never carries raw tokens, secrets, or authorization codes.
type Error struct {
	Code    ErrorCode
	Message string
	Status  int
	// OAuthError is the OAuth error code ZanAuth answered with, such as invalid_grant.
	OAuthError string
	RequestID  string
	// Problem holds ZanAuth's raw problem-details JSON response for a rejected API call, including any rejected fields.
	Problem []byte
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.RequestID != "" && e.Status > 0 {
		return fmt.Sprintf("zanauth: %s: %s (status=%d, request_id=%s)", e.Code, e.Message, e.Status, e.RequestID)
	}
	if e.Status > 0 {
		return fmt.Sprintf("zanauth: %s: %s (status=%d)", e.Code, e.Message, e.Status)
	}
	if e.RequestID != "" {
		return fmt.Sprintf("zanauth: %s: %s (request_id=%s)", e.Code, e.Message, e.RequestID)
	}
	return fmt.Sprintf("zanauth: %s: %s", e.Code, e.Message)
}

func newError(code ErrorCode, msg string) *Error {
	return &Error{Code: code, Message: msg}
}

func newHTTPError(code ErrorCode, msg string, status int, requestID string) *Error {
	return &Error{
		Code:      code,
		Message:   msg,
		Status:    status,
		RequestID: requestID,
	}
}
