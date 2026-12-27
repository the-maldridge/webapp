package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/meehow/securebytes"
	"github.com/the-maldridge/webapp/db"
)

// MechanismOIDC is the AuthedBy of a session established by single sign-on.
// Like the database mechanism's name it is reserved: the groups of such a
// session are read from the store on every request, so that grants made to the
// identity apply to it and revoking one takes effect at once.
const MechanismOIDC = "oidc"

// WithSessionMechanism declares a name the application itself issues sessions
// under, as the AuthedBy it passes to IssueSession. It is for a sign-in the
// Mechanism interface cannot express, such as one where what is typed is not
// the identity.
//
// Such a session is treated as a single sign-on session is: its groups are read
// from the store on every request, so HasPerm and HasGroup see grants and
// revocations, and the access control screen lists the people who have one.
// Call SetDisplayName at sign-in, which is also what puts them in that list.
//
// Declare only a name that identifies people whose groups the database holds.
// Any groups sealed into such a session are ignored.
func WithSessionMechanism(name string) Option {
	return func(s *Service) error {
		switch name {
		case "":
			return errors.New("auth: WithSessionMechanism needs a name")
		case databaseMechanismName, MechanismOIDC:
			return fmt.Errorf("auth: WithSessionMechanism: %q is reserved", name)
		}
		s.sessionMechanisms = append(s.sessionMechanisms, name)
		return nil
	}
}

// SessionMechanisms returns the names whose sessions have no password mechanism
// of their own but read their groups from the store: MechanismOIDC and those
// declared with WithSessionMechanism. Profiles lists the people of each.
func (s *Service) SessionMechanisms() []string {
	return append([]string{MechanismOIDC}, s.sessionMechanisms...)
}

// maxDisplayName bounds what SetDisplayName stores, in characters.
const maxDisplayName = 255

// WithoutPasswords removes every password mechanism, for an application whose
// users sign in somewhere else. Password logins and Authorization: Basic are
// refused. API tokens are a separate chain and keep working.
func WithoutPasswords() Option {
	return func(s *Service) error {
		s.mechanisms = nil
		return nil
	}
}

// WithoutBasicAuth stops requests being authenticated by an Authorization:
// Basic header, while passwords go on working through Authenticate and the
// login handler.
//
// It is for an application whose sign-in handler does something that a header
// would walk past: throttling, a second factor, or checks on the person before
// a session is issued. API tokens are not affected.
func WithoutBasicAuth() Option {
	return func(s *Service) error {
		s.noBasicAuth = true
		return nil
	}
}

// BasicAuth reports whether an Authorization: Basic header can authenticate a
// request, which is what decides whether a 401 invites one.
func (s *Service) BasicAuth() bool { return !s.noBasicAuth && s.HasPasswords() }

// HasPasswords reports whether any password mechanism is installed.
func (s *Service) HasPasswords() bool { return len(s.mechanisms) > 0 }

// ServerSessions reports whether the service was built with
// WithServerSessions.
func (s *Service) ServerSessions() bool { return s.serverSessions }

// CookiePolicy returns the cookie attributes in effect, for a package that sets
// a cookie of its own alongside the session.
func (s *Service) CookiePolicy() CookiePolicy { return s.policy }

// Sealer encrypts and authenticates small values, such as the state a sign-in
// redirect carries in a cookie.
type Sealer struct {
	sb *securebytes.SecureBytes
}

// Sealer returns a Sealer keyed from the session key and a purpose. Values
// sealed for one purpose cannot be opened for another, or as a session.
//
// Sealing does not expire anything. A value that should not be accepted forever
// carries its own expiry, checked after opening it.
func (s *Service) Sealer(purpose string) (*Sealer, error) {
	if purpose == "" {
		return nil, errors.New("auth: a sealer needs a purpose")
	}
	mac := hmac.New(sha256.New, []byte(s.sessionKey))
	mac.Write([]byte("webapp/sealer/v1/" + purpose))
	key := hex.EncodeToString(mac.Sum(nil))
	return &Sealer{sb: securebytes.New([]byte(key), securebytes.JSONSerializer{})}, nil
}

// Seal encodes v into a string safe for a cookie value.
func (s *Sealer) Seal(v any) (string, error) {
	out, err := s.sb.EncryptToBase64(v)
	if err != nil {
		return "", fmt.Errorf("auth: could not seal value: %w", err)
	}
	return out, nil
}

// Open decodes into v. It reports false for anything it did not seal.
func (s *Sealer) Open(value string, v any) bool {
	return s.sb.DecryptBase64(value, v) == nil
}

// SetDisplayName records the name to show for an identity, creating its
// profile if there is none. It is for identities that are not fit to print,
// such as the subject of an OpenID Connect token. Nothing is decided from it.
func (s *Service) SetDisplayName(ctx context.Context, identity, authedBy, name string) error {
	p, err := s.Profile(ctx, identity, authedBy)
	if err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > maxDisplayName {
		name = string([]rune(name)[:maxDisplayName])
	}
	if p.DisplayName == name {
		return nil
	}
	_, err = db.G[Profile](s.store.d).Where("id = ?", p.ID).Update(ctx, "display_name", name)
	return err
}

// DisplayNames returns the recorded names of the given identities, keyed by
// identity as normalized. Identities with no name are absent, so the caller
// chooses what to show for them. It is what a page listing other people uses,
// such as the owners of a set of records.
func (s *Service) DisplayNames(ctx context.Context, identities []string) (map[string]string, error) {
	wanted := make([]string, 0, len(identities))
	for _, identity := range identities {
		if identity = normalizeIdentity(identity); identity != "" {
			wanted = append(wanted, identity)
		}
	}
	names := map[string]string{}
	for batch := range slices.Chunk(wanted, db.MaxPageSize) {
		rows, err := db.G[Profile](s.store.d).Where("identity IN ?", batch).Find(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range rows {
			if p.DisplayName != "" {
				names[p.Identity] = p.DisplayName
			}
		}
	}
	return names, nil
}

// Profiles lists the profiles first established by one mechanism, ordered by
// identity, a page at a time as Accounts is. With MechanismOIDC it is the
// people who have signed in by single sign-on, who have no account to list.
func (s *Service) Profiles(ctx context.Context, authedBy string, limit, offset int) ([]Profile, error) {
	if limit <= 0 {
		limit = db.DefaultPageSize
	}
	limit = min(limit, db.MaxPageSize)
	return db.G[Profile](s.store.d).
		Where("authed_by = ?", authedBy).
		Order("identity ASC").
		Limit(limit).
		Offset(max(offset, 0)).
		Find(ctx)
}

type displayNameContextKey struct{}

// DisplayNameFrom returns the name recorded for the request's user, and false
// when there is none or the profile middleware is not installed.
func DisplayNameFrom(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	name, ok := r.Context().Value(displayNameContextKey{}).(string)
	return name, ok && name != ""
}
