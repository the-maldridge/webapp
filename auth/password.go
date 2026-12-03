package auth

import (
	"context"
	"errors"
	"fmt"
)

// maxBcryptInput is the longest input bcrypt will hash. bcrypt ignores
// anything past 72 bytes, so a longer password would be verified against
// fewer bytes than the person chose. This is a property of the hash function
// rather than an opinion about strength, which is why no policy may raise it.
const maxBcryptInput = 72

// ErrWeakPassword is the sentinel every password refusal matches, including a
// refusal produced by an application's own rule. A signup form that only needs
// to know "this password was refused, here is why" tests for this and prints
// the message; one that has to tell a refusal apart from a database or
// transport failure uses it as the discriminator.
var ErrWeakPassword = errors.New("auth: password rejected by policy")

// PasswordRejection is a refusal that carries the rule it hit, so a form can
// render the requirement rather than recover it from an error string. It is a
// type for the same reason permDenial is one in the web core: whoever displays
// it needs a field, not a sentence. Every refusal this package produces, from
// a length bound or from an application's own rule, is one of these.
type PasswordRejection struct {
	// Requirement is the clause to show whoever is typing, as in "password
	// must be at least 12 bytes". It is written for a person, which is the
	// only reason it is a field rather than a code.
	Requirement string
}

// Error states the refusal in one line.
func (e *PasswordRejection) Error() string {
	return "auth: " + e.Requirement
}

// Unwrap reports every refusal as ErrWeakPassword.
func (e *PasswordRejection) Unwrap() error { return ErrWeakPassword }

// PasswordRule is one requirement the application has and the framework did
// not think of: that a password not contain the username, that it not appear
// on a list this deployment checks, that it satisfy a rule written by a
// compliance team somewhere else.
//
// A rule sees the plaintext, so it must not log it or echo it back in an
// error. The error's text is what whoever is typing will be shown, so write it
// as a clause about the password: "password must not contain the username".
//
// Rules are consulted when a password is being stored and never when one is
// being verified, so a rule adopted after accounts exist cannot lock anybody
// out. One that asks something over the network takes the caller's context for
// its deadline and should keep its answer cached: it runs inside a request
// that is creating an account, not during a login.
type PasswordRule func(ctx context.Context, identity, password string) error

// PasswordPolicy is the set of requirements a password must satisfy before
// this application will store it. The zero value asks nothing beyond the two
// rules that are not opinions (see Service.checkPassword), which is what makes
// the policy opt-in: an application that never mentions it accepts any
// non-empty password bcrypt is able to hash.
//
// Lengths are counted in bytes, because bytes are what bcrypt limits and what
// len reports for a Go string. Twelve characters of a multi-byte alphabet is
// more than twelve bytes, and a requirement counted in bytes says so.
type PasswordPolicy struct {
	// MinLength is the shortest accepted password, in bytes. Zero means no
	// minimum. No composition rule is attached to it, because requiring
	// symbols is what pushes people toward writing the password on a sticky
	// note, and an application that wants one can state it as a Rule.
	MinLength int

	// MaxLength is the longest accepted password, in bytes. Zero means
	// maxBcryptInput. It may not exceed maxBcryptInput: past that point the
	// stored credential protects fewer bytes than the person typing believes,
	// and the framework would be the thing that let that happen quietly. An
	// application that wants to accept longer input hashes it first and hands
	// over the digest.
	MaxLength int

	// Rules are evaluated in order once the length checks pass, and the first
	// failure is the one reported. A nil element is a configuration error and
	// stops construction.
	Rules []PasswordRule
}

// RecommendedPasswordPolicy is the requirement webapp enforced before the
// requirement became the application's to make: a 12 byte minimum, and no
// composition rules, because length is what does the work.
//
// It is a named value rather than a default so that keeping it is a line the
// application wrote, not a behavior it inherited.
func RecommendedPasswordPolicy() PasswordPolicy {
	return PasswordPolicy{MinLength: 12, MaxLength: maxBcryptInput}
}

// WithPasswordPolicy states the requirements this application imposes on a
// password before storing it. Without it the framework imposes none, which is
// the point: strength is a policy of the deployment, and the people who know
// whose passwords these are are the ones configuring it.
//
// The policy is consulted when a credential is created or replaced, and never
// when one is verified. An application that adopts a stricter rule partway
// through its life should refuse a weak password submitted now and should not
// lock out everyone whose password predates the rule.
func WithPasswordPolicy(p PasswordPolicy) Option {
	return func(s *Service) error {
		if err := p.validate(); err != nil {
			return fmt.Errorf("auth: invalid password policy: %w", err)
		}
		policy := p
		s.passwordPolicy = &policy
		return nil
	}
}

// PasswordPolicy returns the configured policy and whether one was configured
// at all, which is what a signup form needs in order to state the requirement
// before anybody is rejected by it.
func (s *Service) PasswordPolicy() (PasswordPolicy, bool) {
	if s.passwordPolicy == nil {
		return PasswordPolicy{}, false
	}
	return *s.passwordPolicy, true
}

// validate rejects a policy that cannot be honored, at construction rather
// than at the first rejected password. A maximum above bcrypt's ceiling is the
// important one: it is a policy that looks configured and silently does
// nothing past 72 bytes.
func (p PasswordPolicy) validate() error {
	var errs []error

	if p.MinLength < 0 {
		errs = append(errs, fmt.Errorf("MinLength is %d, may not be negative", p.MinLength))
	}
	if p.MaxLength < 0 {
		errs = append(errs, fmt.Errorf("MaxLength is %d, may not be negative", p.MaxLength))
	}
	if p.MaxLength > maxBcryptInput {
		errs = append(errs, fmt.Errorf(
			"MaxLength is %d but bcrypt ignores anything past %d bytes; hash longer input before handing it over",
			p.MaxLength, maxBcryptInput))
	}
	if ceiling := p.ceiling(); p.MinLength > ceiling {
		errs = append(errs, fmt.Errorf(
			"MinLength is %d, above the longest accepted password of %d bytes", p.MinLength, ceiling))
	}
	for i, rule := range p.Rules {
		if rule == nil {
			errs = append(errs, fmt.Errorf("Rules[%d] is nil", i))
		}
	}
	return errors.Join(errs...)
}

// ceiling is the longest password this policy accepts.
func (p PasswordPolicy) ceiling() int {
	if p.MaxLength <= 0 {
		return maxBcryptInput
	}
	return p.MaxLength
}

// check applies the policy to a password about to be stored. The structural
// rules are applied by Service.checkPassword, which owns this call.
func (p PasswordPolicy) check(ctx context.Context, identity, password string) error {
	if p.MinLength > 0 && len(password) < p.MinLength {
		return &PasswordRejection{Requirement: fmt.Sprintf("password must be at least %d bytes", p.MinLength)}
	}
	if len(password) > p.ceiling() {
		return &PasswordRejection{Requirement: fmt.Sprintf(
			"password must be at most %d bytes; bcrypt ignores anything past %d bytes",
			p.ceiling(), maxBcryptInput)}
	}
	for _, rule := range p.Rules {
		if err := rule(ctx, identity, password); err != nil {
			// The rule's own wording is the requirement, carried in the same
			// type the length checks use so that one errors.As handles every
			// refusal a form has to render.
			return &PasswordRejection{Requirement: err.Error()}
		}
	}
	return nil
}

// checkPassword applies the two rules that are not opinions, then whatever
// policy the application opted into, to a password about to be stored.
//
// Nothing in this path runs when a password is being verified. A credential
// can only be judged against a policy at the moment the application decides
// whether to accept it.
func (s *Service) checkPassword(ctx context.Context, identity, password string) error {
	// An empty password is the absence of a credential rather than a weak
	// one. Authenticate refuses it whatever the policy says, so storing a
	// bcrypt sum of it would create an account that can never sign in, with
	// nothing at creation time to say so.
	if password == "" {
		return &PasswordRejection{Requirement: "password must not be empty"}
	}
	// The ceiling holds with or without a policy. Checked here rather than
	// left to bcrypt's own error so the message says why, and so the rule is
	// stated once in the place a reader looks for it.
	if len(password) > maxBcryptInput {
		return &PasswordRejection{Requirement: fmt.Sprintf(
			"password must be at most %d bytes; bcrypt ignores anything past %d bytes",
			maxBcryptInput, maxBcryptInput)}
	}
	if s.passwordPolicy == nil {
		return nil
	}
	return s.passwordPolicy.check(ctx, identity, password)
}
