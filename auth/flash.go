package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/meehow/securebytes"
)

// Flash messages: one-time notices carried across a redirect.
//
// The framework answers a successful write with a 303, so the page that
// reports "saved" is a different request from the one that saved. A flash is
// the message in between: set on the redirect, shown by the next page that
// renders, and gone after that.
//
// It lives in a cookie of its own, sealed like the session (AES-GCM) but
// under a key derived for the purpose, so a flash can never be opened as a
// session or the other way about. Sealing rather than signing keeps its text
// out of the browser's view, and either stops a cookie set from a sibling
// domain from putting words on the application's pages.

// Flash kinds. A theme maps each to its own notice style.
const (
	FlashInfo    = "info"
	FlashSuccess = "success"
	FlashWarning = "warning"
	FlashError   = "error"
)

// FlashLifetime is how long a flash waits for the page that shows it. It is
// short because a flash is meant for the redirect's target; one that
// surfaces on a page loaded much later reports something stale.
const FlashLifetime = 5 * time.Minute

// MaxFlashBytes bounds a flash message. Cookies are limited to about 4 KiB
// after encoding and sealing, and a notice longer than this is not a notice.
const MaxFlashBytes = 1024

// ErrFlashInvalid reports a flash that cannot be set: an unknown kind, or a
// message that is empty or too long.
var ErrFlashInvalid = errors.New("auth: invalid flash")

// Flash is a one-time message.
type Flash struct {
	// Kind is FlashInfo, FlashSuccess, FlashWarning, or FlashError.
	Kind string
	// Message is plain text; templates escape it like any other value.
	Message string
	// Expires is when the flash stops being shown.
	Expires time.Time
}

// FlashName returns the flash cookie's name: the session cookie's with a
// "_flash" suffix, so it follows the application's prefix.
func (s *Service) FlashName() string { return s.policy.Name + "_flash" }

// SetFlash stores a one-time message for the next page the client renders.
// A second call before then replaces the first.
func (s *Service) SetFlash(w http.ResponseWriter, kind, message string) error {
	switch kind {
	case FlashInfo, FlashSuccess, FlashWarning, FlashError:
	default:
		return fmt.Errorf("%w: unknown kind %q", ErrFlashInvalid, kind)
	}
	if message == "" || len(message) > MaxFlashBytes {
		return fmt.Errorf("%w: message must be 1 to %d bytes, not %d", ErrFlashInvalid, MaxFlashBytes, len(message))
	}
	expires := s.now().Add(FlashLifetime)
	value, err := s.flashCodec.EncryptToBase64(Flash{Kind: kind, Message: message, Expires: expires})
	if err != nil {
		return fmt.Errorf("auth: could not seal flash: %w", err)
	}
	s.writeFlashCookie(w, value, expires, int(FlashLifetime.Seconds()))
	return nil
}

// TakeFlash returns the pending flash, if there is one, and clears it, so it
// is shown once. A cookie that is malformed, sealed with another key,
// expired, or sent more than once is cleared and reported as no flash.
//
// It writes a Set-Cookie header, so call it before the response is
// committed; the framework's renderer does.
func (s *Service) TakeFlash(w http.ResponseWriter, r *http.Request) (Flash, bool) {
	value, present := readSessionValue(r, s.FlashName())
	if !present && !hasCookie(r, s.FlashName()) {
		return Flash{}, false
	}
	s.writeFlashCookie(w, "", time.Unix(0, 0), -1)
	if !present {
		return Flash{}, false
	}
	var f Flash
	if err := s.flashCodec.DecryptBase64(value, &f); err != nil {
		return Flash{}, false
	}
	if f.Message == "" || !s.now().Before(f.Expires) {
		return Flash{}, false
	}
	return f, true
}

func (s *Service) writeFlashCookie(w http.ResponseWriter, value string, expires time.Time, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.FlashName(),
		Value:    value,
		Path:     "/",
		Domain:   s.policy.Domain,
		Expires:  expires,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.policy.Secure,
		SameSite: s.policy.SameSite,
	})
}

// hasCookie reports whether the request carries any cookie of that name,
// including a duplicated one readSessionValue refuses.
func hasCookie(r *http.Request, name string) bool {
	for _, c := range r.Cookies() {
		if c.Name == name {
			return true
		}
	}
	return false
}

// newFlashCodec builds the flash cipher from a key derived from the session
// key with its own label, for the reason deriveCSRFKey gives.
func newFlashCodec(sessionKey string) (*securebytes.SecureBytes, error) {
	if sessionKey == "" {
		return nil, errors.New("auth: cannot derive a flash key from an empty session key")
	}
	mac := hmac.New(sha256.New, []byte(sessionKey))
	mac.Write([]byte("webapp/flash/v1"))
	key := hex.EncodeToString(mac.Sum(nil))
	return securebytes.New([]byte(key), securebytes.JSONSerializer{}), nil
}
