package adminui

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/auth"
)

// The JSON API is the same three resources the screen edits, exposed for the
// things that are not browsers: Terraform, a bootstrap script, an operator with
// curl and a bad morning.
//
// Two things are deliberately different here from the UI. Bodies are decoded
// into structs with explicit lowercase field names rather than the bare Go
// names, because a wire format an external tool is generated against has to be
// stable across a refactor that renames a field, and because "it looked like
// whatever the struct said" is not a contract anybody wants to maintain. And
// errors are written as JSON here rather than routed through the application's
// error page, because a client that asked for one format should not receive
// HTML because it did not think to set an Accept header.
//
// Writes are idempotent where idempotency is meaningful. A tool that applies a
// desired state retries, and a retry that reports a failure looks identical to
// a policy that was never applied, so "it was already true" has to be a
// success.

// maxBodyBytes bounds a request body. The payloads are a handful of short
// strings, so anything larger is either a mistake or an attempt to make the
// decoder allocate on someone else's behalf.
const maxBodyBytes = 4 << 10

// grantBody is a membership in wire form.
type grantBody struct {
	Identity string `json:"identity"`
	Group    string `json:"group"`
}

// grantListBody is an identity's memberships in wire form.
type grantListBody struct {
	Identity string   `json:"identity"`
	Groups   []string `json:"groups"`
}

// implicationBody is one group-to-permission implication in wire form.
type implicationBody struct {
	Group string `json:"group"`
	Perm  string `json:"perm"`
}

// implicationListBody is the whole implication table in wire form.
type implicationListBody struct {
	Implications []implicationBody `json:"implications"`
}

// tokenRequestBody is what a caller asks for.
type tokenRequestBody struct {
	Identity string `json:"identity"`
	Name     string `json:"name"`
	// ExpiresDays zero means the token never expires, which is the caller
	// saying so rather than a default they never looked at.
	ExpiresDays int `json:"expires_days"`
}

// tokenCreatedBody carries the plaintext. It is the only response in this
// package that ever contains a usable credential, and only for one request.
type tokenCreatedBody struct {
	ID       uint   `json:"id"`
	Identity string `json:"identity"`
	Name     string `json:"name"`
	Prefix   string `json:"prefix"`
	Token    string `json:"token"`
}

// tokenListBody is a token as it can safely be listed: identity, label, prefix,
// and lifetime, with no digest and no plaintext.
type tokenListBody struct {
	Tokens []tokenWire `json:"tokens"`
}

// tokenWire is one token's public description. The digest is absent from the
// type rather than from the serializer, because a field that exists on a wire
// struct is a field somebody will eventually populate.
type tokenWire struct {
	ID         uint   `json:"id"`
	Identity   string `json:"identity"`
	Name       string `json:"name"`
	Prefix     string `json:"prefix"`
	CreatedAt  string `json:"created_at"`
	LastUsedAt string `json:"last_used_at,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	Disabled   bool   `json:"disabled"`
}

// errorBody is the shape of every refusal from this package.
type errorBody struct {
	Error string `json:"error"`
}

// apiListGrants reports one identity's memberships.
//
// Identity is required rather than defaulted to "everybody" because the
// unbounded version of this list is a bulk export of who can do what, which is
// the question to ask of a report, not of an endpoint reachable with a bearer
// token.
func (m *module) apiListGrants(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	identity := strings.TrimSpace(r.URL.Query().Get("identity"))
	if identity == "" {
		writeError(w, http.StatusBadRequest, "identity is required")
		return
	}
	groups, err := svc.Groups(r.Context(), identity)
	if err != nil {
		m.log.Error("listing grants failed", "error", err)
		writeError(w, http.StatusInternalServerError, "could not read memberships")
		return
	}
	writeJSON(w, http.StatusOK, grantListBody{Identity: identity, Groups: setNames(groups)})
}

// apiGrant adds a membership.
func (m *module) apiGrant(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	var body grantBody
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(body.Identity) == "" {
		writeError(w, http.StatusBadRequest, "identity is required")
		return
	}
	group, err := auth.NormalizeGroup(body.Group)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := svc.Grant(r.Context(), body.Identity, group); err != nil {
		m.log.Error("granting a group failed", "identity", body.Identity, "error", err)
		writeError(w, statusForAuthError(err), "could not record the membership")
		return
	}
	groups, err := svc.Groups(r.Context(), body.Identity)
	if err != nil {
		m.log.Error("listing grants failed", "error", err)
		writeError(w, http.StatusInternalServerError, "could not read memberships")
		return
	}
	writeJSON(w, http.StatusOK, grantListBody{Identity: body.Identity, Groups: setNames(groups)})
}

// apiRevoke removes a membership.
//
// The two values are query parameters rather than a body because a DELETE with
// a request body is legal and poorly supported by clients, and a tool that
// cannot send one should not have to special-case this endpoint.
func (m *module) apiRevoke(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	identity := strings.TrimSpace(r.URL.Query().Get("identity"))
	group := strings.TrimSpace(r.URL.Query().Get("group"))
	if identity == "" || group == "" {
		writeError(w, http.StatusBadRequest, "identity and group are both required")
		return
	}
	canon, err := auth.NormalizeGroup(group)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if refuseSelfRevoke(w, r, svc, removal{identity: identity, memberships: []string{canon}}) {
		return
	}
	if err := svc.Revoke(r.Context(), identity, canon); err != nil {
		m.log.Error("revoking a group failed", "identity", identity, "error", err)
		writeError(w, statusForAuthError(err), "could not remove the membership")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// refuseSelfRevoke answers 409 for a change that would lock the caller out,
// and reports whether it has answered.
func refuseSelfRevoke(w http.ResponseWriter, r *http.Request, svc *auth.Service, change removal) bool {
	loses, err := losesAdmin(r, svc, change)
	switch {
	case err != nil:
		writeError(w, http.StatusInternalServerError, "could not check your own access")
	case loses:
		writeError(w, http.StatusConflict, selfRevokeMessage)
	default:
		return false
	}
	return true
}

// apiListImplications reports the whole implication table.
func (m *module) apiListImplications(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	rows, err := svc.ListGroupPermissions(r.Context())
	if err != nil {
		m.log.Error("listing implications failed", "error", err)
		writeError(w, http.StatusInternalServerError, "could not read implications")
		return
	}
	out := implicationListBody{Implications: make([]implicationBody, 0, len(rows))}
	for _, row := range rows {
		out.Implications = append(out.Implications, implicationBody{Group: row.Name, Perm: row.Perm})
	}
	writeJSON(w, http.StatusOK, out)
}

// apiAddImplication records that a group satisfies a permission.
//
// Already-present is a 200 with the row rather than a 409: the caller wanted
// this to be true, and it is. The existence check is a read before the write
// rather than a read of the write's effect, so two concurrent identical POSTs
// can both report 201. The stored state is the same either way, which is what
// the caller is asserting.
func (m *module) apiAddImplication(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	var body implicationBody
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	group, err := auth.NormalizeExternalGroup(body.Group)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	perm, err := auth.ParsePerm(body.Perm)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	existing, err := svc.ListGroupPermissions(r.Context())
	if err != nil {
		m.log.Error("listing implications failed", "error", err)
		writeError(w, http.StatusInternalServerError, "could not read implications")
		return
	}
	status := http.StatusCreated
	for _, row := range existing {
		if strings.EqualFold(row.Name, group) && strings.EqualFold(row.Perm, perm.String()) {
			status = http.StatusOK
			break
		}
	}
	if err := svc.GrantGroupPermission(r.Context(), group, perm.String()); err != nil {
		m.log.Error("recording an implication failed", "group", group, "error", err)
		writeError(w, statusForAuthError(err), "could not record the implication")
		return
	}
	writeJSON(w, status, implicationBody{Group: group, Perm: perm.String()})
}

// apiRemoveImplication drops an implication.
func (m *module) apiRemoveImplication(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	group := strings.TrimSpace(r.URL.Query().Get("group"))
	perm := strings.TrimSpace(r.URL.Query().Get("perm"))
	if group == "" || perm == "" {
		writeError(w, http.StatusBadRequest, "group and perm are both required")
		return
	}
	canonGroup, err := auth.NormalizeExternalGroup(group)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	canonPerm, err := auth.ParsePerm(perm)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	change := removal{implications: []auth.GroupGrant{{Name: canonGroup, Perm: canonPerm.String()}}}
	if refuseSelfRevoke(w, r, svc, change) {
		return
	}
	if err := svc.RevokeGroupPermission(r.Context(), canonGroup, canonPerm.String()); err != nil {
		m.log.Error("removing an implication failed", "group", canonGroup, "error", err)
		writeError(w, statusForAuthError(err), "could not remove the implication")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// apiListTokens lists an identity's tokens.
func (m *module) apiListTokens(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	identity := strings.TrimSpace(r.URL.Query().Get("identity"))
	if identity == "" {
		writeError(w, http.StatusBadRequest, "identity is required")
		return
	}
	tokens, err := svc.ListTokens(r.Context(), identity)
	if err != nil {
		m.log.Error("listing tokens failed", "error", err)
		writeError(w, http.StatusInternalServerError, "could not read tokens")
		return
	}
	writeJSON(w, http.StatusOK, tokenListBody{Tokens: tokenWires(tokens)})
}

// apiIssueToken creates a bearer token and returns the plaintext once.
//
// The account has to exist first. Issuing a credential for an identity nothing
// else knows about produces a token that authenticates as nobody in
// particular, and the operator finds that out at the worst possible moment;
// making the principal an explicit prior step keeps "who is this" and "what may
// it do" separate decisions, recorded separately.
func (m *module) apiIssueToken(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	var body tokenRequestBody
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := svc.Account(r.Context(), body.Identity); err != nil {
		if errors.Is(err, auth.ErrUnknownAccount) {
			writeError(w, http.StatusNotFound, "no such principal")
			return
		}
		m.log.Error("reading a principal failed", "error", err)
		writeError(w, http.StatusInternalServerError, "could not read the principal")
		return
	}
	result, err := svc.NewToken(r.Context(), body.Identity, body.Name, tokenLifetime(body.ExpiresDays))
	if err != nil {
		m.log.Error("issuing a token failed", "identity", body.Identity, "error", err)
		writeError(w, http.StatusInternalServerError, "could not issue a token")
		return
	}
	writeJSON(w, http.StatusCreated, tokenCreatedBody{
		ID:       result.Record.ID,
		Identity: result.Record.Identity,
		Name:     result.Record.Name,
		Prefix:   result.Record.Prefix,
		Token:    result.Token,
	})
}

// apiRevokeToken disables a token by ID.
func (m *module) apiRevokeToken(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	id, err := uintParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "id must be a token id")
		return
	}
	if err := svc.RevokeToken(r.Context(), id); err != nil {
		m.log.Error("revoking a token failed", "id", id, "error", err)
		writeError(w, statusForAuthError(err), "could not revoke the token")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// tokenWires renders tokens for the wire.
//
// Timestamps are formatted strings rather than time.Time because a consumer
// generated from this schema should not have to guess which layout a producer
// emits, and an absent expiry should be absent rather than a zero date that
// reads as "expired in year one".
func tokenWires(tokens []auth.APIToken) []tokenWire {
	out := make([]tokenWire, 0, len(tokens))
	for _, t := range tokens {
		row := tokenWire{
			ID:        t.ID,
			Identity:  t.Identity,
			Name:      t.Name,
			Prefix:    t.Prefix,
			CreatedAt: t.CreatedAt.Format(time.RFC3339),
			Disabled:  t.Disabled,
		}
		if t.LastUsedAt != nil {
			row.LastUsedAt = t.LastUsedAt.Format(time.RFC3339)
		}
		if t.ExpiresAt != nil {
			row.ExpiresAt = t.ExpiresAt.Format(time.RFC3339)
		}
		out = append(out, row)
	}
	return out
}

// decodeBody reads a JSON object into target, rejecting a body that is not one
// object of a sane size.
//
// The limit matters because the decoders here are reached by anybody holding
// the admin credential, and an endpoint that will decode an arbitrarily large
// document is a way to make the process allocate.
func decodeBody(r *http.Request, target any) error {
	if r.Body == nil {
		return errors.New("a JSON body is required")
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return errors.New("body must be a JSON object: " + err.Error())
	}
	return nil
}

// uintParam reads a numeric path parameter.
func uintParam(r *http.Request, name string) (uint, error) {
	value, err := webapp.ParamUint(r, name)
	if err != nil {
		return 0, err
	}
	return uint(value), nil
}

// statusForAuthError chooses a status for an error the auth service returned
// after the input had already been validated here.
//
// Everything that is not a known "no such row" is therefore a server fault, and
// reported as one. Guessing that an unrecognised error was the caller's typo
// would hide a failing database behind a status code that tells the operator to
// go and fix their input.
func statusForAuthError(err error) int {
	if errors.Is(err, auth.ErrUnknownAccount) {
		return http.StatusNotFound
	}
	return http.StatusInternalServerError
}

// writeJSON emits a body with the framing every client of this package expects.
func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		// Headers are already sent, so the only thing left is to make the
		// truncated response findable in a log.
		http.Error(w, "", http.StatusInternalServerError)
	}
}

// writeError refuses a request in the same format successes are reported in,
// so a client can parse a failure without sniffing content types.
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, errorBody{Error: message})
}
