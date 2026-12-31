package web

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mailsvb/openkca/internal/db"
)

// helpSection is the info overlay of an editor section: the "infobtn"
// next to the section's heading opens it ("sectionhelp" renders them).
type helpSection struct {
	ID    string // "help-<ID>" is the dialog's element id
	Title string
	Intro []string
	Items []helpItem
}

// helpItem explains one field of a section.
type helpItem struct {
	Label, Text string
}

// helpOptions are what the editor's sections depend on.
type helpOptions struct {
	Kind       string // "cert", "request" or "template"
	Published  bool   // the issuer's published CRL and certificate are offered
	BaseURLs   []string
	NoNetscape bool
	Connector  bool // the connector form: only the profile sections
	ACME       bool // of an ACME connector, whose profiles have the lifetime
}

// editorHelp lists the info overlays of the editor's sections, worded in
// the page's language.
func editorHelp(t func(string, ...any) string, o helpOptions) []helpSection {
	cert, req, tmpl := o.Kind == "cert", o.Kind == "request", o.Kind == "template"
	item := func(label, text string, args ...any) helpItem {
		return helpItem{Label: upperFirst(label), Text: t(text, args...)}
	}
	var out []helpSection
	add := func(s helpSection, ok bool) {
		if ok {
			out = append(out, s)
		}
	}
	if !o.Connector {
		add(helpSection{ID: "start", Title: t("editor.start"), Intro: []string{t("editor.info.start")}, Items: []helpItem{
			item(t("editor.profiles"), "editor.info.start.profiles"),
			item(t("editor.templates"), "editor.info.start.templates"),
			item(t("editor.apply.all"), "editor.info.start.all"),
			item(t("editor.apply.subject"), "editor.info.start.subject"),
			item(t("editor.apply.ext"), "editor.info.start.ext"),
		}}, true)
		add(helpSection{ID: "source", Title: t("editor.source"), Intro: []string{t("editor.info.source")}, Items: []helpItem{
			item(t("editor.selfsigned"), "editor.info.source.self"),
			item(t("editor.signing"), "editor.info.source.ca"),
		}}, cert)

		subj := helpSection{ID: "subject", Title: t("editor.subject"), Intro: []string{t("editor.info.subject")}}
		subj.Items = append(subj.Items, item(t("col.name"), "editor.info.subject.name"), item(t("editor.subjectrows"), "editor.info.subject.rows"))
		if cert {
			subj.Items = append(subj.Items, item(t("editor.reqsubject"), "editor.info.subject.request"))
		}
		if tmpl {
			subj.Items = append(subj.Items, item(t("editor.templates"), "editor.info.subject.template"))
		}
		subj.Items = append(subj.Items, item(t("editor.san"), "editor.info.subject.san"))
		for _, st := range sanTypes {
			subj.Items = append(subj.Items, item(st.Name, "editor.info.san."+strings.ToLower(st.Name)))
		}
		subj.Items = append(subj.Items, item(t("editor.sancopycn"), "editor.info.subject.copycn"),
			item(t("editor.sancopyemail"), "editor.info.subject.copyemail"))
		add(subj, true)

		key := helpSection{ID: "key", Title: t("editor.key"), Intro: []string{t("editor.info.key")}, Items: []helpItem{
			item(t("editor.newkey"), "editor.info.key.new"),
			item(t("editor.existingkey"), "editor.info.key.existing"),
		}}
		if cert {
			key.Items = append(key.Items, item(t("editor.fromreq"), "editor.info.key.request"),
				item(t("editor.reqsubject"), "editor.info.key.reqsubject"),
				item(t("editor.copyreqext"), "editor.info.key.copyreqext"))
		}
		key.Items = append(key.Items, item(t("editor.keypass"), "editor.info.key.keypass"))
		add(key, !tmpl)
	}

	val := helpSection{ID: "validity", Title: t("editor.validity"), Intro: []string{t("editor.info.validity"), t("editor.utc")}}
	if cert {
		val.Items = append(val.Items, item(t("cert.notbefore"), "editor.info.validity.notbefore"))
	}
	if !o.ACME {
		val.Items = append(val.Items, item(t("editor.period"), "editor.info.validity.period"))
	}
	if o.Connector {
		val.Items = append(val.Items, item(t("connector.backdate"), "connector.info.backdate"))
	}
	if cert {
		val.Items = append(val.Items, item(t("editor.notafter"), "editor.info.validity.notafter"))
	}
	if !o.ACME {
		val.Items = append(val.Items, item(t("editor.midnight"), "editor.info.validity.midnight"),
			item(t("cert.noexpiry"), "editor.info.validity.noexpiry"))
	}
	add(val, !req)

	ext := helpSection{ID: "ext", Title: t("editor.extensions"), Intro: []string{t("editor.info.ext")}, Items: []helpItem{
		item(t("editor.bc"), "editor.info.ext.bc"),
		item(t("editor.pathlen"), "editor.info.ext.pathlen"),
		item(t("ext.critical"), "editor.info.ext.critical"),
		item(t("editor.keyids"), "editor.info.ext.keyids"),
	}}
	if o.Published && !req {
		ext.Items = append(ext.Items, item(t("editor.published"), "editor.info.ext.published", strings.Join(o.BaseURLs, ", ")))
	}
	ext.Items = append(ext.Items,
		item(t("editor.crldist"), "editor.info.ext.crldist"),
		item(t("editor.aia"), "editor.info.ext.aia"),
		item(t("ext.ku"), "editor.info.ext.ku"),
		item(t("ext.eku"), "editor.info.ext.eku"),
		item(t("editor.ekuother"), "editor.info.ext.ekuother"))
	add(ext, true)

	exp := helpSection{ID: "expert", Title: t("editor.expert"), Intro: []string{t("editor.info.expert")}}
	if !tmpl {
		exp.Items = append(exp.Items, item(t("editor.hash"), "editor.info.expert.hash"))
	}
	if !req {
		exp.Items = append(exp.Items, item(t("editor.ian"), "editor.info.expert.ian"))
	}
	exp.Items = append(exp.Items,
		item(t("editor.namecons"), "editor.info.expert.namecons"),
		item(t("editor.ocspstaple"), "editor.info.expert.ocspstaple"),
		item(t("editor.advanced"), "editor.info.expert.advanced"))
	if !o.NoNetscape {
		exp.Items = append(exp.Items, item(t("editor.netscape"), "editor.info.expert.netscape"))
	}
	add(exp, true)
	return out
}

// connectorHelp lists the info overlays of the connector form's own
// sections for a connector type; the certificate properties follow from
// editorHelp.
func connectorHelp(t func(string, ...any) string, typ string) []helpSection {
	item := func(label, text string) helpItem {
		return helpItem{Label: upperFirst(t(label)), Text: t(text)}
	}
	section := func(id, title string, items ...helpItem) helpSection {
		return helpSection{ID: "c-" + id, Title: t(title), Intro: []string{t("connector.info." + id)}, Items: items}
	}
	isACME := typ == db.ConnectorACME
	labelInfo := "connector.info.general.label"
	if isACME {
		labelInfo = "connector.info.general.label.acme"
	}
	general := section("general", "connector.general",
		item("connector.name", "connector.info.general.name"),
		item("connector.label", labelInfo),
		item("connector.enabled", "connector.info.general.enabled"))
	if !isACME {
		general.Items = append(general.Items, item("connector.col.ca", "connector.info.general.ca"))
	}
	profile := section("profile", "connector.profile",
		item("editor.profiles", "editor.info.start.profiles"),
		item("editor.templates", "connector.info.profile.templates"),
		item("editor.apply.ext", "connector.info.profile.apply"))
	keys := section("keys", "connector.keys",
		item("newkey.group.rsa", "connector.info.keys.rsa"),
		item("newkey.group.ec", "connector.info.keys.ec"),
		item("newkey.group.edwards", "connector.info.keys.eddsa"),
		item("connector.keys.mldsa", "connector.info.keys.mldsa"),
		item("connector.keys.slhdsa", "connector.info.keys.slhdsa"),
		item("connector.keys.composite", "connector.info.keys.composite"),
		item("connector.keys.minhash", "connector.info.keys.minhash"))
	if isACME {
		profile.Intro = []string{t("connector.info.profile.acme")}
		return []helpSection{general,
			section("acme_profiles", "connector.col.ca",
				item("connector.profiles.name", "connector.info.acme_profiles.name"),
				item("connector.col.ca", "connector.info.general.ca"),
				item("connector.profiles.lifetime", "connector.info.acme_profiles.lifetime"),
				item("connector.profiles.renew", "connector.info.acme_profiles.renew"),
				item("connector.profiles.default", "connector.info.acme_profiles.default")),
			section("acme_accounts", "connector.acme.accounts",
				item("connector.acme.eab", "connector.info.acme_accounts.eab"),
				item("connector.acme.terms", "connector.info.acme_accounts.terms"),
				item("connector.acme.termsreq", "connector.info.acme_accounts.termsreq")),
			section("acme_orders", "connector.acme.orders",
				item("connector.acme.hours", "connector.info.acme_orders.hours"),
				item("connector.acme.retry", "connector.info.acme_orders.retry"),
				item("connector.acme.recheck", "connector.info.acme_orders.recheck"),
				item("connector.acme.proofhours", "connector.info.acme_orders.proofhours"),
				item("connector.acme.maxorders", "connector.info.acme_orders.max"),
				item("connector.acme.cleanorders", "connector.info.acme_orders.cleanorders"),
				item("connector.acme.cleancerts", "connector.info.acme_orders.cleancerts")),
			section("acme_checks", "connector.acme.checks",
				item("connector.acme.challenge.http-01", "connector.info.acme_checks.http"),
				item("connector.acme.challenge.dns-01", "connector.info.acme_checks.dns"),
				item("connector.acme.challenge.tls-alpn-01", "connector.info.acme_checks.alpn"),
				item("connector.acme.challenge.dns-persist-01", "connector.info.acme_checks.persist"),
				item("connector.acme.systemdns", "connector.info.acme_checks.system"),
				item("connector.acme.dns", "connector.info.acme_checks.servers"),
				item("connector.acme.networks", "connector.info.acme_checks.networks"),
				item("connector.acme.names", "connector.info.acme_checks.names"),
				item("connector.acme.caa", "connector.info.acme_checks.caa")),
			keys,
			section("acme_names", "connector.san",
				item("connector.san.dns", "connector.info.san.dns"),
				item("connector.san.dnspat", "connector.info.san.dnspat"),
				item("connector.san.wildcards", "connector.info.acme_names.wildcards"),
				item("connector.san.ip", "connector.info.san.ip"),
				item("connector.acme.max", "connector.info.acme_names.max")),
			section("acme_subject", "connector.acme.subject",
				item("connector.san.tocn", "connector.info.acme_subject.tocn"),
				item("connector.rule.value", "connector.info.acme_subject.value"),
				item("connector.rule.add", "connector.info.subject.add")),
			profile}
	}
	return []helpSection{general,
		section("auth", "connector.auth",
			item("connector.user", "connector.info.auth.user"),
			item("connector.password", "connector.info.auth.password"),
			item("connector.reenroll", "connector.info.auth.reenroll")),
		keys,
		section("subject", "connector.subject",
			item("editor.attr", "connector.info.subject.attr"),
			item("connector.mode.required", "connector.info.subject.required"),
			item("connector.mode.optional", "connector.info.subject.optional"),
			item("connector.mode.fixed", "connector.info.subject.fixed"),
			item("connector.mode.forbidden", "connector.info.subject.forbidden"),
			item("connector.rule.pattern", "connector.info.subject.pattern"),
			item("connector.rule.add", "connector.info.subject.add"),
			item("connector.unlisted", "connector.info.subject.unlisted")),
		section("san", "connector.san",
			item("connector.san.dns", "connector.info.san.dns"),
			item("connector.san.dnspat", "connector.info.san.dnspat"),
			item("connector.san.wildcards", "connector.info.san.wildcards"),
			item("connector.san.ip", "connector.info.san.ip"),
			item("connector.san.email", "connector.info.san.email"),
			item("connector.san.uri", "connector.info.san.uri"),
			item("connector.san.max", "connector.info.san.max"),
			item("connector.san.fixed", "connector.info.san.fixed"),
			item("editor.sancopycn", "connector.info.san.copycn"),
			item("editor.sancopyemail", "connector.info.san.copyemail"),
			item("connector.san.tocn", "connector.info.san.tocn")),
		profile,
	}
}

// upperFirst capitalises a field label used as a term ("critical").
func upperFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[n:]
}
