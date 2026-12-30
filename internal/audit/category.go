package audit

import "strings"

// Categories group the actions, in the order they are offered. An action
// belongs to the first category with a matching prefix.
var Categories = []string{"access", "keys", "certs", "ca", "connectors", "database", "audit", "server"}

var categoryPrefixes = map[string][]string{
	"access": {"database.unlock", "database.lock", "database.approve", "database.background_", "method.", "backupcode.", "server.login", "server.logout",
		"server.passkey_", "server.session_", "server.username_", "server.password_", "server.approve", "server.user_", "server.restore", "server.backup_code"},
	"keys":       {"key.", "pgp."},
	"certs":      {"cert.", "request.", "template.", "item.", "items."},
	"ca":         {"ca.", "crl.", "ocsp."},
	"connectors": {"connector.", "est.", "acme."},
	"database":   {"database.", "backup.", "server.database_"},
	"audit":      {"audit."},
	"server":     {"server."},
}

// Category returns the category of an action, "" when it has none.
func Category(action string) string {
	for _, c := range Categories {
		for _, p := range categoryPrefixes[c] {
			if strings.HasPrefix(action, p) {
				return c
			}
		}
	}
	return ""
}

// Category returns the event's category.
func (e Event) Category() string { return Category(e.Action) }

// ValidCategory reports whether name is one of Categories.
func ValidCategory(name string) bool { return categoryPrefixes[name] != nil }

// categorySQL is Category(action) == name as a condition.
func categorySQL(name string) (string, []any) {
	match := func(prefixes []string) (string, []any) {
		var conds []string
		var args []any
		for _, p := range prefixes {
			conds = append(conds, "substr(action, 1, ?)=?")
			args = append(args, len(p), p)
		}
		return "(" + strings.Join(conds, " OR ") + ")", args
	}
	if !ValidCategory(name) {
		return "0", nil
	}
	cond, args := match(categoryPrefixes[name])
	for _, c := range Categories {
		if c == name {
			break
		}
		not, a := match(categoryPrefixes[c])
		cond += " AND NOT " + not
		args = append(args, a...)
	}
	return cond, args
}
