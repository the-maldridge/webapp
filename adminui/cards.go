package adminui

import (
	"slices"
	"strings"

	"github.com/the-maldridge/webapp/auth"
)

// permCard is one module's permissions as checkboxes.
type permCard struct {
	Title string
	Boxes []permBox
}

// permBox is one permission on a card.
type permBox struct {
	Value   string
	Label   string
	Checked bool
	// Locked means the subject holds the permission only through something
	// else, so there is nothing here to untick.
	Locked bool
	Via    string
}

// declared returns every permission the cards offer: what the loaded modules
// declared, plus CORE:ADMIN, which the framework owns and no module declares.
func (m *module) declared() []auth.Perm {
	perms := m.app.Permissions()
	if !slices.Contains(perms, auth.CoreAdmin()) {
		perms = append(perms, auth.CoreAdmin())
	}
	slices.SortFunc(perms, func(a, b auth.Perm) int { return strings.Compare(a.String(), b.String()) })
	return perms
}

// cards builds the checkboxes for one subject. direct holds what a box can
// untick, and implied maps a permission to the groups that confer it.
func (m *module) cards(direct map[string]bool, implied map[string][]string) []permCard {
	holds := func(name string) bool { return direct[name] || len(implied[name]) > 0 }
	var cards []permCard
	for _, p := range m.declared() {
		name := p.String()
		var via []string
		via = append(via, implied[name]...)
		admin := auth.P(p.Module, auth.GrantAdmin).String()
		if name != admin && holds(admin) {
			via = append(via, admin)
		}
		if core := auth.CoreAdmin().String(); name != core && admin != core && holds(core) {
			via = append(via, core)
		}
		box := permBox{
			Value:   name,
			Label:   title(p.Grant),
			Checked: direct[name] || len(via) > 0,
			Locked:  !direct[name] && len(via) > 0,
			Via:     strings.Join(via, ", "),
		}
		if t := title(p.Module); len(cards) == 0 || cards[len(cards)-1].Title != t {
			cards = append(cards, permCard{Title: t})
		}
		cards[len(cards)-1].Boxes = append(cards[len(cards)-1].Boxes, box)
	}
	return cards
}

// diff compares the ticked boxes with what is held directly. Only declared
// permissions are considered, so saving the cards never touches a plain group
// or a permission no loaded module knows about.
func (m *module) diff(ticked []string, direct map[string]bool) (add, remove []string) {
	for _, p := range m.declared() {
		name := p.String()
		switch want := slices.Contains(ticked, name); {
		case want && !direct[name]:
			add = append(add, name)
		case !want && direct[name]:
			remove = append(remove, name)
		}
	}
	return add, remove
}

// undeclared returns the names in held that no card shows, sorted.
func (m *module) undeclared(held map[string]bool) []string {
	declared := map[string]bool{}
	for _, p := range m.declared() {
		declared[p.String()] = true
	}
	var out []string
	for name := range held {
		if !declared[name] {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// title renders one half of a permission for people: POTD becomes Potd.
func title(s string) string {
	if s == "" {
		return ""
	}
	return s[:1] + strings.ToLower(s[1:])
}
