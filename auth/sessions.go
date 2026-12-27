package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/the-maldridge/webapp/db"
	"gorm.io/gorm"
)

// ErrServerSessionsDisabled is returned by the revocation methods of a Service
// built without WithServerSessions. Succeeding there would report a revocation
// that did not happen.
var ErrServerSessionsDisabled = errors.New("auth: server-side sessions are not enabled")

// errSessionNotLive records, for logs, why a well-formed session was refused.
var errSessionNotLive = errors.New("auth: session is revoked or unknown")

// pruneInterval bounds how often issuing a session also deletes expired rows.
const pruneInterval = time.Hour

// ServerSession is the server's record of one issued session, kept when the
// service was built with WithServerSessions. The cookie still carries the
// user; this row decides whether the cookie is still honored.
type ServerSession struct {
	// ID is random, and is sealed into the cookie the row belongs to.
	ID       string `gorm:"primaryKey;size:64"`
	Identity string `gorm:"size:255;not null;index"`

	// AuthedBy is the mechanism that established the identity, recorded for
	// audit. Nothing is decided from it.
	AuthedBy string `gorm:"size:255"`

	CreatedAt time.Time
	ExpiresAt time.Time `gorm:"not null;index"`

	// RevokedAt is set when the session is ended early. The row is kept
	// until it would have expired anyway.
	RevokedAt *time.Time
}

// TableName names the table.
func (ServerSession) TableName() string { return "auth_sessions" }

// WithServerSessions records every issued session in the database, so that it
// can be ended before it expires: by signing out, by RevokeSession or
// RevokeSessions, and by disabling or deleting the account. The cost is one
// query for every request carrying a session.
//
// A session is refused when its row is missing or revoked, and when the row
// cannot be read: a database fault must not restore a revoked session.
//
// Cookies issued before the option was turned on name no row. They keep working
// until they expire and cannot be revoked, so enabling the option signs nobody
// out. Cookies that do name a row are refused by a service without the option,
// so turning it off signs those users out rather than reviving revoked
// sessions. Every replica sharing a session key should agree on it.
//
// The table is part of Models().
func WithServerSessions() Option {
	return func(s *Service) error {
		s.serverSessions = true
		return nil
	}
}

// RevokeSession ends one session. Revoking a session that is unknown or already
// ended is not an error.
//
// The ID of the current request's session is s.Info(r).SessionID.
func (s *Service) RevokeSession(ctx context.Context, id string) error {
	if !s.serverSessions {
		return ErrServerSessionsDisabled
	}
	// Refused explicitly: an empty ID is what a session predating the option
	// reports, and there is no row for it to end.
	if id == "" {
		return nil
	}
	return s.store.revokeSessions(ctx, "id = ?", id, s.now().UTC())
}

// RevokeSessions ends every session an identity holds, on every device. It does
// not prevent the identity from signing in again, and it does not touch API
// tokens.
func (s *Service) RevokeSessions(ctx context.Context, identity string) error {
	if !s.serverSessions {
		return ErrServerSessionsDisabled
	}
	identity = normalizeIdentity(identity)
	if identity == "" {
		return ErrUnknownAccount
	}
	return s.store.revokeSessions(ctx, "identity = ?", identity, s.now().UTC())
}

// PruneSessions deletes the rows of sessions that have expired. Issuing a
// session does this at most once an hour, so calling it is only necessary for
// an application that wants the table trimmed on its own schedule.
func (s *Service) PruneSessions(ctx context.Context) error {
	if !s.serverSessions {
		return ErrServerSessionsDisabled
	}
	return s.store.pruneSessions(ctx, s.now().UTC())
}

// EndSession signs the current request out: it revokes the session the cookie
// names, when server-side sessions are enabled, and clears the cookies. It is
// what LogoutHandler does, for an application writing its own logout.
//
// The cookies are cleared even when revocation fails. The error then means that
// a copy of the cookie would still be accepted until it expires.
func (s *Service) EndSession(w http.ResponseWriter, r *http.Request) error {
	var err error
	if s.serverSessions {
		if value, ok := readSessionValue(r, s.policy.Name); ok {
			if session, opened := s.codec.open(value); opened && session.ID != "" {
				err = s.RevokeSession(r.Context(), session.ID)
			}
		}
	}
	s.ClearSession(w)
	return err
}

// recordSession stores the row for a session about to be issued and returns its
// ID.
func (s *Service) recordSession(ctx context.Context, u User, expires time.Time) (string, error) {
	id, err := newToken()
	if err != nil {
		return "", err
	}
	s.pruneIfDue(ctx)
	err = db.G[ServerSession](s.store.d).Create(ctx, &ServerSession{
		ID:        id,
		Identity:  u.Identity,
		AuthedBy:  u.AuthedBy,
		ExpiresAt: expires.UTC(),
	})
	if err != nil {
		return "", fmt.Errorf("auth: could not record session: %w", err)
	}
	return id, nil
}

// pruneIfDue trims expired rows if this process has not done so recently. A
// failure is logged and not returned: it must not stop somebody signing in.
func (s *Service) pruneIfDue(ctx context.Context) {
	now := s.now()
	last := s.lastPrune.Load()
	if last != 0 && now.Sub(time.Unix(0, last)) < pruneInterval {
		return
	}
	if !s.lastPrune.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	if err := s.store.pruneSessions(ctx, now.UTC()); err != nil {
		s.logger.WarnContext(ctx, "auth: could not prune expired sessions", "error", err)
	}
}

// checkSession decides whether a cookie that opened, and has not expired, is
// still honored. A nil error admits it.
func (s *Service) checkSession(ctx context.Context, id, identity string) error {
	// Predates server-side sessions, or the option is off and always was.
	if id == "" {
		return nil
	}
	// The cookie was issued as revocable, and there is no way to tell here
	// whether it has been revoked.
	if !s.serverSessions {
		return errSessionNotLive
	}
	row, err := db.G[ServerSession](s.store.d).Where("id = ?", id).First(ctx)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return errSessionNotLive
	}
	if err != nil {
		s.logger.ErrorContext(ctx, "auth: could not read a session, refusing it",
			"identity", identity, "error", err)
		return fmt.Errorf("auth: could not read session: %w", err)
	}
	if row.RevokedAt != nil || row.Identity != identity || !s.now().Before(row.ExpiresAt) {
		return errSessionNotLive
	}
	return nil
}

// revokeSessions marks the live rows matching one condition as revoked.
func (s *store) revokeSessions(ctx context.Context, condition, value string, now time.Time) error {
	_, err := db.G[ServerSession](s.d).
		Where(condition, value).
		Where("revoked_at IS NULL").
		Update(ctx, "revoked_at", now)
	return err
}

// pruneSessions deletes rows that expired before now.
func (s *store) pruneSessions(ctx context.Context, now time.Time) error {
	_, err := db.G[ServerSession](s.d).Where("expires_at <= ?", now).Delete(ctx)
	return err
}
