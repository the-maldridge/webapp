package auth

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// The tests here are about who decides what a valid password is. The answers
// are deliberately opposite in the two directions: an application that asks
// for nothing gets nothing enforced, and an application that asks for
// something is refused at the moment it stores a credential, not the moment
// somebody types it.

func TestNoPasswordPolicyIsTheDefault(t *testing.T) {
	svc := newTestService(t)

	if policy, configured := svc.PasswordPolicy(); configured {
		t.Errorf("a service nobody configured reported a policy as configured: %+v", policy)
	}

	// A requirement this short is the application's to refuse, not the
	// framework's. The framework's job ends at storing what it is given.
	if _, err := svc.CreateAccount(context.Background(), "short", "x"); err != nil {
		t.Errorf("a one byte password should be accepted with no policy: %v", err)
	}
	if _, err := svc.Authenticate(context.Background(), "short", "x"); err != nil {
		t.Errorf("and it should then authenticate: %v", err)
	}
}

func TestStructuralRulesHoldWithoutAPolicy(t *testing.T) {
	svc := newTestService(t)

	// An empty password is the absence of a credential rather than a weak one.
	// Authenticate refuses it whatever the policy says, so storing a bcrypt sum
	// of it would produce an account that can never sign in, with nothing said
	// at the moment that made it.
	if _, err := svc.CreateAccount(context.Background(), "empty", ""); err == nil {
		t.Error("an empty password must be refused with or without a policy")
	} else if !errors.Is(err, ErrWeakPassword) {
		t.Errorf("err = %v, want ErrWeakPassword", err)
	}

	// bcrypt reads 72 bytes and ignores the rest, so a longer password would be
	// verified against a prefix of what the person chose.
	long := strings.Repeat("a", maxBcryptInput+1)
	if _, err := svc.CreateAccount(context.Background(), "long", long); err == nil {
		t.Error("a password past bcrypt's input limit must be refused with or without a policy")
	}
	if err := svc.SetPassword(context.Background(), "long", long); err == nil {
		t.Error("SetPassword must apply the same ceiling")
	}
}

func TestBcryptHashRefusesOverlongInput(t *testing.T) {
	// The guard lives in the hash function as well as in the policy gate, so a
	// caller that skips the gate still cannot store a partial credential.
	if _, err := bcryptHash(strings.Repeat("a", maxBcryptInput+1)); err == nil {
		t.Error("bcryptHash must refuse input it cannot hash in full")
	}

	// And bcrypt itself refuses the same input. Asserted rather than assumed,
	// because every comment in this package that says "bcrypt ignores anything
	// past 72 bytes" is a claim about the library, and a claim that stops being
	// true should stop a build rather than become folklore.
	if _, err := bcrypt.GenerateFromPassword(
		[]byte(strings.Repeat("a", maxBcryptInput+1)), bcryptCost); err == nil {
		t.Error("bcrypt accepted input past its input limit; the ceiling comments no longer hold")
	}
}

func TestRecommendedPolicyLengthBoundaries(t *testing.T) {
	svc := newTestService(t, WithPasswordPolicy(RecommendedPasswordPolicy()))

	policy, configured := svc.PasswordPolicy()
	if !configured {
		t.Fatal("WithPasswordPolicy did not take")
	}
	if policy.MinLength != 12 {
		t.Errorf("MinLength = %d, want 12", policy.MinLength)
	}

	tooShort := strings.Repeat("a", policy.MinLength-1)
	if _, err := svc.CreateAccount(context.Background(), "short", tooShort); err == nil {
		t.Error("a password below the minimum must be refused")
	} else if !errors.Is(err, ErrWeakPassword) {
		t.Errorf("err = %v, want ErrWeakPassword", err)
	}

	exact := strings.Repeat("a", policy.MinLength)
	if _, err := svc.CreateAccount(context.Background(), "exact", exact); err != nil {
		t.Errorf("a password at exactly the minimum should be accepted: %v", err)
	}

	longest := strings.Repeat("a", maxBcryptInput)
	if _, err := svc.CreateAccount(context.Background(), "long", longest); err != nil {
		t.Errorf("a password at the bcrypt limit should be accepted: %v", err)
	}

	over := strings.Repeat("a", maxBcryptInput+1)
	if _, err := svc.CreateAccount(context.Background(), "over", over); err == nil {
		t.Error("a password past the bcrypt limit must be refused")
	}
}

func TestPolicyRejectionCarriesTheRequirement(t *testing.T) {
	svc := newTestService(t, WithPasswordPolicy(RecommendedPasswordPolicy()))

	_, err := svc.CreateAccount(context.Background(), "ada", "short")

	var rejection *PasswordRejection
	if !errors.As(err, &rejection) {
		t.Fatalf("err = %v, want a *PasswordRejection", err)
	}
	if rejection.Requirement == "" {
		t.Error("the refusal carries no requirement for a signup form to render")
	}
	if !strings.Contains(rejection.Error(), "12") {
		t.Errorf("the message does not state the minimum: %q", rejection.Error())
	}
}

func TestPasswordPolicyConfigurationRejected(t *testing.T) {
	cases := []struct {
		name   string
		policy PasswordPolicy
	}{
		{"negative minimum", PasswordPolicy{MinLength: -1}},
		{"negative maximum", PasswordPolicy{MaxLength: -1}},
		{"maximum past bcrypt's input", PasswordPolicy{MaxLength: maxBcryptInput + 1}},
		{"minimum above maximum", PasswordPolicy{MinLength: 12, MaxLength: 8}},
		{"minimum above bcrypt's input", PasswordPolicy{MinLength: maxBcryptInput + 1}},
		{"nil rule", PasswordPolicy{Rules: []PasswordRule{nil}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// New directly rather than newTestService, which fails the test on a
			// construction error, and this case is one that must error.
			_, err := New(newTestDB(t),
				WithSessionKey(testSessionKey),
				WithPasswordPolicy(tc.policy),
			)
			if err == nil {
				t.Fatal("a policy that cannot be honored must stop construction")
			}
			if !strings.Contains(err.Error(), "password policy") {
				t.Errorf("the error does not name the policy: %v", err)
			}
		})
	}
}

func TestPasswordRuleRejection(t *testing.T) {
	notTheUsername := func(_ context.Context, identity, password string) error {
		if strings.Contains(strings.ToLower(password), identity) {
			return errors.New("password must not contain the username")
		}
		return nil
	}

	svc := newTestService(t, WithPasswordPolicy(PasswordPolicy{
		MinLength: 8,
		Rules:     []PasswordRule{notTheUsername},
	}))

	_, err := svc.CreateAccount(context.Background(), "ada", "adaadada")
	if !errors.Is(err, ErrWeakPassword) {
		t.Errorf("a rule refusal must match ErrWeakPassword, got %v", err)
	}
	// A rule's refusal arrives in the same shape as a length refusal, so a
	// signup form has one case to write rather than one per kind of rule.
	var rejection *PasswordRejection
	if !errors.As(err, &rejection) {
		t.Fatalf("a rule refusal should be a *PasswordRejection, got %v", err)
	}
	if rejection.Requirement != "password must not contain the username" {
		t.Errorf("Requirement = %q, want the rule's own wording", rejection.Requirement)
	}
	if _, err := svc.CreateAccount(context.Background(), "ada", "invented-phrase"); err != nil {
		t.Errorf("a password satisfying the policy should be accepted: %v", err)
	}
}

func TestPasswordRulesRunInOrderAndStopAtTheFirstFailure(t *testing.T) {
	var ran []string

	first := func(context.Context, string, string) error {
		ran = append(ran, "first")
		return errors.New("password must satisfy the first rule")
	}
	second := func(context.Context, string, string) error {
		ran = append(ran, "second")
		return nil
	}

	svc := newTestService(t, WithPasswordPolicy(PasswordPolicy{
		Rules: []PasswordRule{first, second},
	}))

	_, err := svc.CreateAccount(context.Background(), "ada", "anything at all")
	if !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("err = %v, want ErrWeakPassword", err)
	}
	if !strings.Contains(err.Error(), "first rule") {
		t.Errorf("the rule's own reason should reach whoever renders the refusal: %v", err)
	}
	if len(ran) != 1 || ran[0] != "first" {
		t.Errorf("rules that ran = %v, want only the first", ran)
	}
}

func TestPolicyNotAppliedToExistingPasswords(t *testing.T) {
	handle := newTestDB(t)

	const legacy = "short"
	lax := newTestServiceOn(t, handle)
	if _, err := lax.CreateAccount(context.Background(), "ada", legacy); err != nil {
		t.Fatalf("CreateAccount with no policy: %v", err)
	}

	// The same database behind a service that now demands more. An existing
	// password is subject to verification and not to acceptance, so that
	// adopting a policy on a Tuesday does not lock out everybody who set a
	// password before it.
	strict := newTestServiceOn(t, handle, WithPasswordPolicy(PasswordPolicy{MinLength: 40}))

	if _, err := strict.Authenticate(context.Background(), "ada", legacy); err != nil {
		t.Errorf("an existing password must keep working under a stricter policy: %v", err)
	}

	// Supplying a password now is a different act, and the policy applies to it.
	if err := strict.SetPassword(context.Background(), "ada", legacy); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("storing the same password again must be refused, got %v", err)
	}
}

func TestUpgradeBypassesPasswordPolicy(t *testing.T) {
	handle := newTestDB(t)

	const legacy = "short"
	lax := newTestServiceOn(t, handle)
	if _, err := lax.CreateAccount(context.Background(), "upgrade-me", legacy); err != nil {
		t.Fatalf("CreateAccount with no policy: %v", err)
	}
	if err := lax.store.setPassword(context.Background(), "upgrade-me", hashAtCost(t, legacy, 10)); err != nil {
		t.Fatalf("planting a weak hash: %v", err)
	}

	strict := newTestServiceOn(t, handle, WithPasswordPolicy(RecommendedPasswordPolicy()))

	if _, err := strict.Authenticate(context.Background(), "upgrade-me", legacy); err != nil {
		t.Fatalf("login must succeed: %v", err)
	}

	acct, err := strict.Account(context.Background(), "upgrade-me")
	if err != nil {
		t.Fatalf("Account: %v", err)
	}
	// The hash is still short by the strict policy's rule, and that is correct.
	// Running the acceptance check on the upgrade path would fail here: the
	// login would succeed, the re-hash would be refused, and the account would
	// sit at the weak cost forever behind one warning line nobody reads.
	if needsUpgrade(acct.PasswordHash) {
		t.Error("the upgrade was refused by the policy, leaving the hash at the weak cost")
	}
}

func TestProductionWarnsWithoutAPolicy(t *testing.T) {
	var logged bytes.Buffer
	_ = newTestService(t,
		WithProduction(true),
		WithLogger(slog.New(slog.NewTextHandler(&logged, nil))),
	)

	if !strings.Contains(logged.String(), "no password policy configured") {
		t.Errorf("a production service storing local passwords should say the policy is unset; logged:\n%s",
			logged.String())
	}
}

func TestProductionSilentWithAPolicy(t *testing.T) {
	var logged bytes.Buffer
	_ = newTestService(t,
		WithProduction(true),
		WithPasswordPolicy(RecommendedPasswordPolicy()),
		WithLogger(slog.New(slog.NewTextHandler(&logged, nil))),
	)

	if strings.Contains(logged.String(), "password policy") {
		t.Errorf("an application that configured a policy should hear nothing about it; logged:\n%s",
			logged.String())
	}
}

func TestProductionSilentWithoutDatabasePasswords(t *testing.T) {
	var logged bytes.Buffer
	_ = newTestService(t,
		WithProduction(true),
		WithOnlyMechanisms(stubMechanism{name: "directory"}),
		WithLogger(slog.New(slog.NewTextHandler(&logged, nil))),
	)

	// Passwords are verified somewhere this package cannot set a rule, so a
	// warning about an unset local policy is noise, and noise is what makes
	// whoever reads the log stop reading it.
	if strings.Contains(logged.String(), "password policy") {
		t.Errorf("a deployment with no local password table has no policy to set; logged:\n%s",
			logged.String())
	}
}

// The padding hash that equalizes the cost of probing an unknown identity is
// made once, on first use, and never at package initialization, where every
// program that imports the package would pay for a bcrypt at the full cost
// whether or not it ever verified a password.
func TestBurnHashIsMadeOnceAndIsValid(t *testing.T) {
	first, second := defaultBurnHash(), defaultBurnHash()
	if !bytes.Equal(first, second) {
		t.Error("the padding hash changed between calls; it should be made once")
	}
	if cost, err := bcrypt.Cost(first); err != nil || cost != bcryptCost {
		t.Errorf("padding hash cost = %d, %v; want a valid hash at cost %d", cost, err, bcryptCost)
	}
	burnBcrypt("anything") // must not panic
}
