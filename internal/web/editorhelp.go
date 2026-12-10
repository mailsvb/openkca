package web

import (
	"strings"
	"unicode"
	"unicode/utf8"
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
	val.Items = append(val.Items, item(t("editor.period"), "editor.info.validity.period"))
	if cert {
		val.Items = append(val.Items, item(t("editor.notafter"), "editor.info.validity.notafter"))
	}
	val.Items = append(val.Items, item(t("editor.midnight"), "editor.info.validity.midnight"),
		item(t("cert.noexpiry"), "editor.info.validity.noexpiry"))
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

// upperFirst capitalises a field label used as a term ("critical").
func upperFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[n:]
}
