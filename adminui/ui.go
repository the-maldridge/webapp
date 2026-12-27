package adminui

import (
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/the-maldridge/webapp"
	"github.com/the-maldridge/webapp/auth"
)

// accountsPage is how many accounts are read from the database at a time.
const accountsPage = 200

// accountRow is one identity in the user list.
type accountRow struct {
	Identity string

	// Sources names what accepts a credential for the identity: "database"
	// for a local password, or a mechanism that lists it.
	Sources []string

	// Name is what to show for the identity, when one has been recorded.
	Name string

	// Principal is an account nothing accepts a password for.
	Principal bool

	// Disabled is the database account's flag. It does not reach a backend.
	Disabled bool
}

// backendNotes is what a list built from several backends has to admit.
type backendNotes struct{ unread, truncated, unlisted []string }

func (n *backendNotes) add(l auth.BackendListing) {
	switch {
	case l.Err != nil:
		n.unread = append(n.unread, l.Mechanism)
	case l.Unsupported:
		n.unlisted = append(n.unlisted, l.Mechanism)
	case l.Truncated:
		n.truncated = append(n.truncated, l.Mechanism)
	}
}

func (n *backendNotes) into(c webapp.Context) webapp.Context {
	c["unread"], c["truncated"] = n.unread, n.truncated
	c["unlisted"] = strings.Join(n.unlisted, ", ")
	return c
}

// person is an identity and the name to show for it, which may be empty.
type person struct{ Identity, Name string }

// label is how a person is written in a sentence. The identity stays, because
// two people can have one name.
func (p person) label() string {
	if p.Name == "" {
		return p.Identity
	}
	return p.Name + " (" + p.Identity + ")"
}

// sortKey orders people by what a reader sees.
func sortKey(identity, name string) string {
	if name == "" {
		name = identity
	}
	return strings.ToLower(name) + "\x00" + identity
}

// lookupPerson names one identity. A failed lookup is not worth failing a page
// over: the identity is always there to show.
func (m *module) lookupPerson(r *http.Request, svc *auth.Service, identity string) person {
	names, err := svc.DisplayNames(r.Context(), []string{identity})
	if err != nil {
		slog.WarnContext(r.Context(), "adminui: could not read a display name", "error", err)
	}
	return person{Identity: identity, Name: names[strings.ToLower(strings.TrimSpace(identity))]}
}

// uiUsers lists every identity: the database's accounts, the users of every
// backend that can enumerate its own, and whoever has signed in by single
// sign-on.
func (m *module) uiUsers(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	passwords := slices.Contains(svc.Mechanisms(), "database")
	found := map[string]*accountRow{}
	for offset := 0; ; offset += accountsPage {
		accounts, err := svc.Accounts(r.Context(), accountsPage, offset)
		if err != nil {
			m.app.Fail(w, r, http.StatusInternalServerError, err)
			return
		}
		for _, a := range accounts {
			row := &accountRow{Identity: a.Identity, Disabled: a.Disabled}
			if passwords && a.PasswordHash != "" {
				row.Sources = []string{"database"}
			}
			found[a.Identity] = row
		}
		if len(accounts) < accountsPage {
			break
		}
	}
	var notes backendNotes
	for _, list := range svc.ListBackendUsers(r.Context()) {
		notes.add(list)
		for _, identity := range list.Names {
			if found[identity] == nil {
				found[identity] = &accountRow{Identity: identity}
			}
			found[identity].Sources = append(found[identity].Sources, list.Mechanism)
		}
	}
	for _, mechanism := range svc.SessionMechanisms() {
		for offset := 0; ; offset += accountsPage {
			profiles, err := svc.Profiles(r.Context(), mechanism, accountsPage, offset)
			if err != nil {
				m.app.Fail(w, r, http.StatusInternalServerError, err)
				return
			}
			for _, p := range profiles {
				if found[p.Identity] == nil {
					found[p.Identity] = &accountRow{Identity: p.Identity}
				}
				found[p.Identity].Sources = append(found[p.Identity].Sources, mechanism)
			}
			if len(profiles) < accountsPage {
				break
			}
		}
	}
	names, err := svc.DisplayNames(r.Context(), slices.Collect(maps.Keys(found)))
	if err != nil {
		m.app.Fail(w, r, http.StatusInternalServerError, err)
		return
	}
	rows := make([]accountRow, 0, len(found))
	for identity, entry := range found {
		row := *entry
		row.Name = names[identity]
		row.Principal = len(row.Sources) == 0
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b accountRow) int {
		return strings.Compare(sortKey(a.Identity, a.Name), sortKey(b.Identity, b.Name))
	})
	m.app.View(w, r, "@adminui/users.p2", notes.into(webapp.Context{"accounts": rows}))
}

// userAccess is what one identity holds, split the way the page shows it.
type userAccess struct {
	// direct is the database memberships, the only part this screen edits.
	direct  map[string]bool
	implied map[string][]string
	// backend is the groups other mechanisms report, and unreadable names
	// the mechanisms that could not be asked.
	backend    []backendGroup
	unreadable []string
}

// backendGroup is one group held outside the database.
type backendGroup struct{ Name, Mechanism string }

func readUserAccess(r *http.Request, svc *auth.Service, identity string) (userAccess, error) {
	access := userAccess{direct: map[string]bool{}, implied: map[string][]string{}}
	groups, err := svc.Groups(r.Context(), identity)
	if err != nil {
		return access, err
	}
	rows, err := svc.ListGroupPermissions(r.Context())
	if err != nil {
		return access, err
	}
	for name := range groups {
		access.direct[name] = true
	}
	for _, row := range rows {
		if access.direct[row.Name] {
			access.implied[row.Perm] = append(access.implied[row.Perm], row.Name)
		}
	}
	for _, report := range svc.BackendGroups(r.Context(), identity) {
		if report.Err != nil {
			access.unreadable = append(access.unreadable, report.Mechanism)
			continue
		}
		for _, name := range setNames(report.Groups) {
			name = strings.ToUpper(strings.TrimSpace(name))
			access.backend = append(access.backend, backendGroup{Name: name, Mechanism: report.Mechanism})
			access.implied[name] = append(access.implied[name], report.Mechanism)
			for _, row := range rows {
				if row.Name == name {
					access.implied[row.Perm] = append(access.implied[row.Perm], name+" ("+report.Mechanism+")")
				}
			}
		}
	}
	return access, nil
}

// uiUser shows one identity: permission cards, groups, and tokens.
func (m *module) uiUser(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	identity := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("identity")))
	if identity == "" {
		m.app.SeeOther(w, r, "/ui/admin/users")
		return
	}
	access, err := readUserAccess(r, svc, identity)
	if err != nil {
		m.app.Fail(w, r, http.StatusInternalServerError, err)
		return
	}
	tokens, err := svc.ListTokens(r.Context(), identity)
	if err != nil {
		m.app.Fail(w, r, http.StatusInternalServerError, err)
		return
	}
	hasAccount, disabled := true, false
	if account, err := svc.Account(r.Context(), identity); errors.Is(err, auth.ErrUnknownAccount) {
		hasAccount = false
	} else if err != nil {
		m.app.Fail(w, r, http.StatusInternalServerError, err)
		return
	} else {
		disabled = account.Disabled
	}
	m.app.View(w, r, "@adminui/user.p2", webapp.Context{
		"identity":      identity,
		"subjectName":   m.lookupPerson(r, svc, identity).Name,
		"hasAccount":    hasAccount,
		"disabled":      disabled,
		"sessions":      svc.ServerSessions(),
		"cards":         m.cards(access.direct, access.implied),
		"others":        m.undeclared(access.direct),
		"backend":       access.backend,
		"unreadable":    strings.Join(access.unreadable, ", "),
		"tokens":        tokenRows(tokens),
		"expiresOption": expireOptions(),
	})
}

// uiSaveUser makes an identity's direct grants match the ticked boxes.
func (m *module) uiSaveUser(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	identity, err := webapp.FormString(r, "identity")
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	identity = strings.ToLower(strings.TrimSpace(identity))
	access, err := readUserAccess(r, svc, identity)
	if err != nil {
		m.app.Fail(w, r, http.StatusInternalServerError, err)
		return
	}
	add, remove := m.diff(r.PostForm["permissions"], access.direct)
	back := userURL(identity)
	if len(remove) > 0 {
		if !m.allowed(w, r, svc, back, removal{identity: identity, memberships: remove}) {
			return
		}
		if !confirmed(r) {
			m.confirm(w, r, "Change permissions for "+m.lookupPerson(r, svc, identity).label(), changes(add, remove), back)
			return
		}
	}
	for _, name := range add {
		if err := svc.Grant(r.Context(), identity, name); err != nil {
			m.redirect(r, w, back, auth.FlashError, "Could not grant "+name+": "+err.Error())
			return
		}
	}
	for _, name := range remove {
		if err := svc.Revoke(r.Context(), identity, name); err != nil {
			m.redirect(r, w, back, auth.FlashError, "Could not revoke "+name+": "+err.Error())
			return
		}
	}
	m.redirect(r, w, back, auth.FlashSuccess, "Permissions saved.")
}

// selfDisableMessage explains a refused change.
const selfDisableMessage = "You cannot disable your own account. Ask another administrator to do it."

// uiDisableUser disables an account, after confirmation.
func (m *module) uiDisableUser(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	identity, ok := m.formIdentity(w, r)
	if !ok {
		return
	}
	back := userURL(identity)
	// Refused whatever the operator holds: it would end this session, and
	// nobody else may be able to turn the account back on.
	if strings.EqualFold(identity, svc.Info(r).User.Identity) {
		m.redirect(r, w, back, auth.FlashError, selfDisableMessage)
		return
	}
	if !confirmed(r) {
		lines := []string{"Refuse its password and its API tokens"}
		if svc.ServerSessions() {
			lines = append(lines, "End its sessions in this application")
		}
		m.confirm(w, r, "Disable "+m.lookupPerson(r, svc, identity).label(), lines, back)
		return
	}
	if err := svc.SetDisabled(r.Context(), identity, true); err != nil {
		m.redirect(r, w, back, auth.FlashError, "Could not disable that account: "+err.Error())
		return
	}
	m.redirect(r, w, back, auth.FlashSuccess, "Account disabled.")
}

// uiEnableUser turns a disabled account back on. It takes nothing away, so it
// is not confirmed.
func (m *module) uiEnableUser(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	identity, ok := m.formIdentity(w, r)
	if !ok {
		return
	}
	back := userURL(identity)
	if err := svc.SetDisabled(r.Context(), identity, false); err != nil {
		m.redirect(r, w, back, auth.FlashError, "Could not enable that account: "+err.Error())
		return
	}
	m.redirect(r, w, back, auth.FlashSuccess, "Account enabled.")
}

// uiSignOutUser ends every session an identity holds here, after confirmation.
func (m *module) uiSignOutUser(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	identity, ok := m.formIdentity(w, r)
	if !ok {
		return
	}
	back := userURL(identity)
	if !confirmed(r) {
		lines := []string{"End every session in this application, on every device"}
		if strings.EqualFold(identity, svc.Info(r).User.Identity) {
			lines = append(lines, "This is you, so you will have to sign in again")
		}
		m.confirm(w, r, "Sign out "+m.lookupPerson(r, svc, identity).label(), lines, back)
		return
	}
	if err := svc.RevokeSessions(r.Context(), identity); err != nil {
		m.redirect(r, w, back, auth.FlashError, "Could not sign them out: "+err.Error())
		return
	}
	m.redirect(r, w, back, auth.FlashSuccess, "Signed out everywhere.")
}

// formIdentity reads the identity a form names, answering the request itself
// when there is none.
func (m *module) formIdentity(w http.ResponseWriter, r *http.Request) (string, bool) {
	identity, err := webapp.FormString(r, "identity")
	if err == nil {
		identity = strings.ToLower(strings.TrimSpace(identity))
		if identity == "" {
			err = errors.New("adminui: no identity named")
		}
	}
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return "", false
	}
	return identity, true
}

// groupRow is one group on the groups page.
type groupRow struct {
	Name string

	// Sources names what holds the group: "database" or a mechanism.
	Sources []string

	// Usable is false for a name that cannot be given permissions or members.
	Usable bool
}

// uiGroups lists the groups held by the database and by every backend that can
// enumerate its own.
func (m *module) uiGroups(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	stored, err := svc.ListGroups(r.Context())
	if err != nil {
		m.app.Fail(w, r, http.StatusInternalServerError, err)
		return
	}
	sources := map[string][]string{}
	for _, name := range stored {
		sources[name] = []string{"database"}
	}
	var notes backendNotes
	for _, list := range svc.ListBackendGroups(r.Context()) {
		notes.add(list)
		for _, name := range list.Names {
			sources[name] = append(sources[name], list.Mechanism)
		}
	}

	// "groups" stays a list of linkable names, which is what a replacement
	// template written against it expects; "rows" carries the rest.
	var groups []string
	var rows []groupRow
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		canonical, err := auth.NormalizeExternalGroup(name)
		usable := err == nil && canonical == name
		if usable {
			groups = append(groups, name)
		}
		rows = append(rows, groupRow{Name: name, Sources: sources[name], Usable: usable})
	}
	m.app.View(w, r, "@adminui/groups.p2",
		notes.into(webapp.Context{"groups": groups, "rows": rows}))
}

// groupImplications returns the permissions a group implies.
func groupImplications(r *http.Request, svc *auth.Service, group string) (map[string]bool, error) {
	rows, err := svc.ListGroupPermissions(r.Context())
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, row := range rows {
		if row.Name == group {
			out[row.Perm] = true
		}
	}
	return out, nil
}

// uiGroup shows what a group implies and who is in it. A group with neither is
// shown empty, which is how a new one is made.
func (m *module) uiGroup(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	group, err := auth.NormalizeExternalGroup(r.URL.Query().Get("name"))
	if err != nil {
		m.redirect(r, w, "/ui/admin/groups", auth.FlashError, "Not a usable group name: "+err.Error())
		return
	}
	direct, err := groupImplications(r, svc, group)
	if err != nil {
		m.app.Fail(w, r, http.StatusInternalServerError, err)
		return
	}
	// A name the database cannot hold has no members there to list.
	var members []string
	if _, err := auth.NormalizeGroup(group); err == nil {
		if members, err = svc.GroupMembers(r.Context(), group); err != nil {
			m.app.Fail(w, r, http.StatusInternalServerError, err)
			return
		}
	}
	// A group whose own name is a permission satisfies it by name.
	implied := map[string][]string{}
	if _, err := auth.ParsePerm(group); err == nil {
		implied[group] = []string{"the group's name"}
	}
	names, err := svc.DisplayNames(r.Context(), members)
	if err != nil {
		m.app.Fail(w, r, http.StatusInternalServerError, err)
		return
	}
	people := make([]person, 0, len(members))
	for _, identity := range members {
		people = append(people, person{Identity: identity, Name: names[identity]})
	}
	slices.SortFunc(people, func(a, b person) int {
		return strings.Compare(sortKey(a.Identity, a.Name), sortKey(b.Identity, b.Name))
	})
	m.app.View(w, r, "@adminui/group.p2", webapp.Context{
		"group":      group,
		"cards":      m.cards(direct, implied),
		"others":     m.undeclared(direct),
		"members":    members,
		"memberList": people,
	})
}

// uiSaveGroup makes a group's implications match the ticked boxes.
func (m *module) uiSaveGroup(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	group, err := auth.NormalizeExternalGroup(r.PostFormValue("group"))
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	direct, err := groupImplications(r, svc, group)
	if err != nil {
		m.app.Fail(w, r, http.StatusInternalServerError, err)
		return
	}
	add, remove := m.diff(r.PostForm["permissions"], direct)
	back := groupURL(group)
	if len(remove) > 0 {
		change := removal{}
		for _, perm := range remove {
			change.implications = append(change.implications, auth.GroupGrant{Name: group, Perm: perm})
		}
		if !m.allowed(w, r, svc, back, change) {
			return
		}
		if !confirmed(r) {
			m.confirm(w, r, "Change permissions for group "+group, changes(add, remove), back)
			return
		}
	}
	for _, perm := range add {
		if err := svc.GrantGroupPermission(r.Context(), group, perm); err != nil {
			m.redirect(r, w, back, auth.FlashError, "Could not add "+perm+": "+err.Error())
			return
		}
	}
	for _, perm := range remove {
		if err := svc.RevokeGroupPermission(r.Context(), group, perm); err != nil {
			m.redirect(r, w, back, auth.FlashError, "Could not remove "+perm+": "+err.Error())
			return
		}
	}
	m.redirect(r, w, back, auth.FlashSuccess, "Permissions saved.")
}

// uiCreatePrincipal creates an account that cannot sign in by password.
//
// The reason it is a separate action rather than a checkbox on a grant is that
// the two operations are separately interesting: creating the row grants
// nothing, and an operator reviewing the audit trail should see the two events
// rather than one aggregate that hides which happened.
func (m *module) uiCreatePrincipal(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	identity, err := webapp.FormString(r, "identity")
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	acct, err := svc.NewPrincipal(r.Context(), identity)
	if err != nil {
		m.redirect(r, w, "/ui/admin/users", auth.FlashError, "Could not create that principal: "+err.Error())
		return
	}
	m.redirect(r, w, userURL(acct.Identity), auth.FlashSuccess,
		"Principal created. It has no password and cannot sign in by one.")
}

// uiAddMembership grants a group.
//
// A group name this backend could not express in a .htgroup file is accepted
// here on purpose; that is most of the point. The screen speaks the database's
// alphabet, which includes the colon a MODULE:GRANT needs.
func (m *module) uiAddMembership(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	identity, group, err := identityGroupForm(r)
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	if err := svc.Grant(r.Context(), identity, group); err != nil {
		m.redirect(r, w, userURL(identity), auth.FlashError, "Could not grant that group: "+err.Error())
		return
	}
	m.redirect(r, w, userURL(identity), auth.FlashSuccess, "Granted "+strings.ToUpper(group)+".")
}

// uiRemoveMembership revokes a group, after confirmation.
func (m *module) uiRemoveMembership(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	identity, group, err := identityGroupForm(r)
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	group, err = auth.NormalizeGroup(group)
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	back := userURL(identity)
	if !m.allowed(w, r, svc, back, removal{identity: identity, memberships: []string{group}}) {
		return
	}
	if !confirmed(r) {
		m.confirm(w, r, "Revoke from "+m.lookupPerson(r, svc, identity).label(), changes(nil, []string{group}), back)
		return
	}
	if err := svc.Revoke(r.Context(), identity, group); err != nil {
		m.redirect(r, w, back, auth.FlashError, "Could not revoke that group: "+err.Error())
		return
	}
	m.redirect(r, w, back, auth.FlashSuccess, "Revoked "+group+".")
}

// uiAddImplication records that a group satisfies a permission.
func (m *module) uiAddImplication(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	group, perm, err := groupPermForm(r)
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	if err := svc.GrantGroupPermission(r.Context(), group, perm); err != nil {
		m.redirect(r, w, groupURL(group), auth.FlashError, "Could not record that implication: "+err.Error())
		return
	}
	m.redirect(r, w, groupURL(group), auth.FlashSuccess,
		strings.ToUpper(group)+" now satisfies "+strings.ToUpper(perm)+".")
}

// uiRemoveImplication drops an implication, after confirmation.
func (m *module) uiRemoveImplication(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	group, perm, err := groupPermForm(r)
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	group, err = auth.NormalizeExternalGroup(group)
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	parsed, err := auth.ParsePerm(perm)
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	perm = parsed.String()
	back := groupURL(group)
	change := removal{implications: []auth.GroupGrant{{Name: group, Perm: perm}}}
	if !m.allowed(w, r, svc, back, change) {
		return
	}
	if !confirmed(r) {
		m.confirm(w, r, "Change permissions for group "+group, changes(nil, []string{perm}), back)
		return
	}
	if err := svc.RevokeGroupPermission(r.Context(), group, perm); err != nil {
		m.redirect(r, w, back, auth.FlashError, "Could not remove that implication: "+err.Error())
		return
	}
	m.redirect(r, w, back, auth.FlashSuccess, group+" no longer satisfies "+perm+".")
}

// uiIssueToken creates a bearer token and shows the plaintext once.
//
// The value travels from here to the template exactly once, in the render
// immediately after creation, and the redirect that follows it deliberately
// does not carry it. A secret that survives a reload is a secret that ends up
// in a browser history, a proxy log, or a screenshot in a ticket.
func (m *module) uiIssueToken(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	identity, err := webapp.FormString(r, "identity")
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	name, err := webapp.FormString(r, "name")
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	days, err := webapp.FormIntDefault(r, "expires_days", 0)
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	// The principal has to exist first, for the reason apiIssueToken gives.
	if _, err := svc.Account(r.Context(), identity); err != nil {
		if errors.Is(err, auth.ErrUnknownAccount) {
			m.redirect(r, w, userURL(identity), auth.FlashError,
				"No such principal. Create it before issuing a token.")
			return
		}
		m.app.Fail(w, r, http.StatusInternalServerError, err)
		return
	}
	result, err := svc.NewToken(r.Context(), identity, name, tokenLifetime(days))
	if err != nil {
		m.redirect(r, w, userURL(identity), auth.FlashError, "Could not issue a token: "+err.Error())
		return
	}
	m.app.View(w, r, "@adminui/token.p2", webapp.Context{
		"identity":    identity,
		"subjectName": m.lookupPerson(r, svc, identity).Name,
		"token":       result.Token,
		"record":      result.Record,
		"shownOnce":   true,
	})
}

// uiRevokeToken disables a token by ID, after confirmation.
func (m *module) uiRevokeToken(w http.ResponseWriter, r *http.Request, svc *auth.Service) {
	id, err := webapp.FormUint(r, "id")
	if err != nil {
		m.app.Fail(w, r, http.StatusBadRequest, err)
		return
	}
	back := userURL(r.FormValue("identity"))
	if !confirmed(r) {
		m.confirm(w, r, "Revoke a token", []string{"Revoke token " + r.FormValue("label")}, back)
		return
	}
	if err := svc.RevokeToken(r.Context(), uint(id)); err != nil {
		m.redirect(r, w, back, auth.FlashError, "Could not revoke that token: "+err.Error())
		return
	}
	m.redirect(r, w, back, auth.FlashSuccess, "Token revoked.")
}

// confirmed reports whether the operator has been through the confirmation page.
func confirmed(r *http.Request) bool { return r.PostFormValue("confirm") == "yes" }

// hiddenField is one posted value carried through the confirmation page.
type hiddenField struct{ Name, Value string }

// confirm shows what is about to be removed and re-posts the same form once
// the operator agrees. It is a page rather than a script dialog so that it
// works under a content security policy and without JavaScript.
func (m *module) confirm(w http.ResponseWriter, r *http.Request, heading string, lines []string, back string) {
	var fields []hiddenField
	for name, values := range r.PostForm {
		if name == "csrf_token" || name == "confirm" {
			continue
		}
		for _, value := range values {
			fields = append(fields, hiddenField{Name: name, Value: value})
		}
	}
	m.app.View(w, r, "@adminui/confirm.p2", webapp.Context{
		"heading": heading,
		"changes": lines,
		"fields":  fields,
		"action":  r.URL.Path,
		"back":    back,
	})
}

// allowed refuses a change that would lock the operator out, and reports
// whether the handler may carry on.
func (m *module) allowed(w http.ResponseWriter, r *http.Request, svc *auth.Service, back string, change removal) bool {
	loses, err := losesAdmin(r, svc, change)
	if err != nil {
		m.app.Fail(w, r, http.StatusInternalServerError, err)
		return false
	}
	if loses {
		m.redirect(r, w, back, auth.FlashError, selfRevokeMessage)
		return false
	}
	return true
}

// changes describes a change for the confirmation page.
func changes(add, remove []string) []string {
	var out []string
	for _, name := range remove {
		out = append(out, "Remove "+name)
	}
	for _, name := range add {
		out = append(out, "Add "+name)
	}
	return out
}

func userURL(identity string) string {
	return "/ui/admin/user?identity=" + url.QueryEscape(strings.ToLower(strings.TrimSpace(identity)))
}

func groupURL(group string) string {
	return "/ui/admin/group?name=" + url.QueryEscape(strings.ToUpper(strings.TrimSpace(group)))
}

// redirect sends the operator back to a page with a one-line outcome.
//
// POST-redirect-GET here is not ceremony: without it, a refresh of the screen
// after a grant repeats the grant, and an operator who notices the confirmation
// message again has no way to tell whether the second one also went through.
func (m *module) redirect(r *http.Request, w http.ResponseWriter, target, kind, message string) {
	m.flash(w, kind, message)
	m.app.SeeOther(w, r, target)
}

// flash queues a one-line outcome for the next page.
//
// A failure to queue it is logged and otherwise ignored: the action it reports
// on has already happened, and losing a confirmation banner is not a reason to
// tell the operator their grant failed, or to fail a request that succeeded.
func (m *module) flash(w http.ResponseWriter, kind, message string) {
	if err := m.app.Flash(w, kind, message); err != nil {
		m.log.Error("could not queue a flash message", "kind", kind, "error", err)
	}
}

// identityGroupForm reads the two fields every membership form posts.
func identityGroupForm(r *http.Request) (identity, group string, err error) {
	identity, err = webapp.FormString(r, "identity")
	if err != nil {
		return "", "", err
	}
	group, err = webapp.FormString(r, "group")
	if err != nil {
		return "", "", err
	}
	return identity, group, nil
}

// groupPermForm reads the two fields every implication form posts.
func groupPermForm(r *http.Request) (group, perm string, err error) {
	group, err = webapp.FormString(r, "group")
	if err != nil {
		return "", "", err
	}
	perm, err = webapp.FormString(r, "perm")
	if err != nil {
		return "", "", err
	}
	return group, perm, nil
}

// tokenLifetime turns a day count into a lifetime. Zero means never expires,
// which NewToken requires to be a deliberate choice rather than a default.
func tokenLifetime(days int) time.Duration {
	if days <= 0 {
		return 0
	}
	return time.Duration(days) * 24 * time.Hour
}

// expireOptions is the day-count menu, in the order an operator reads it: the
// short-lived credential first, the permanent one last, because the last one is
// the one that should make them pause.
func expireOptions() []int { return []int{1, 7, 30, 90, 365, 0} }

// setNames renders a group set as a sorted name slice for the template.
func setNames(groups map[string]struct{}) []string {
	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// tokenRow is one token as the table renders it. The digest is absent because
// nothing here needs it and rendering the wrong field of a token model is how
// a hash ends up on a screen.
type tokenRow struct {
	ID        string
	Name      string
	Prefix    string
	CreatedAt string
	LastUsed  string
	Expires   string
	Expired   bool
	Disabled  bool
}

func tokenRows(tokens []auth.APIToken) []tokenRow {
	out := make([]tokenRow, 0, len(tokens))
	for _, t := range tokens {
		row := tokenRow{
			ID:        strconv.FormatUint(uint64(t.ID), 10),
			Name:      t.Name,
			Prefix:    t.Prefix,
			CreatedAt: t.CreatedAt.Format("2006-01-02"),
			Disabled:  t.Disabled,
		}
		if t.LastUsedAt != nil {
			row.LastUsed = t.LastUsedAt.Format("2006-01-02 15:04")
		}
		if t.ExpiresAt != nil {
			row.Expires = t.ExpiresAt.Format("2006-01-02")
			row.Expired = time.Now().After(*t.ExpiresAt)
		} else {
			row.Expires = "never"
		}
		out = append(out, row)
	}
	return out
}
