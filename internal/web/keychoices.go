package web

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/mailsvb/openkca/internal/pki"
)

type keyChoice struct{ Value, Label string }

// keyGroup is a family of key types in the selection for new keys.
type keyGroup struct {
	Label   string // message key
	Choices []keyChoice
}

// keyGroups are the key types offered when generating a key, as
// "type:argument" values parseKeyChoice reads.
var keyGroups = func() []keyGroup {
	var rsa, pss, ec, mldsa, slhdsa, comp, mlkem, compKEM []keyChoice
	for _, b := range pki.RSASizes {
		rsa = append(rsa, keyChoice{fmt.Sprintf("RSA:%d", b), fmt.Sprintf("RSA %d", b)})
		pss = append(pss, keyChoice{fmt.Sprintf("RSA-PSS:%d", b), fmt.Sprintf("RSA-PSS %d", b)})
	}
	for _, c := range pki.ECCurves {
		ec = append(ec, keyChoice{"EC:" + c.Name, "ECDSA " + c.Name})
	}
	for _, p := range pki.MLDSAParamSets {
		mldsa = append(mldsa, keyChoice{"ML-DSA:" + p.Name, p.Name})
	}
	for _, p := range pki.SLHDSAParamSets {
		slhdsa = append(slhdsa, keyChoice{"SLH-DSA:" + p.Name, p.Name})
	}
	for _, a := range pki.CompositeAlgs {
		comp = append(comp, keyChoice{"Composite:" + a.Name, a.Name})
	}
	for _, p := range pki.MLKEMParamSets {
		mlkem = append(mlkem, keyChoice{"ML-KEM:" + p.Name, p.Name})
	}
	for _, a := range pki.CompositeKEMAlgs {
		compKEM = append(compKEM, keyChoice{"CompositeKEM:" + a.Name, a.Name})
	}
	return []keyGroup{
		{"newkey.group.rsa", rsa},
		{"newkey.group.rsapss", pss},
		{"newkey.group.ec", ec},
		{"newkey.group.edwards", []keyChoice{{"Ed25519", "Ed25519"}, {"Ed448", "Ed448"}}},
		{"newkey.group.mldsa", mldsa},
		{"newkey.group.slhdsa", slhdsa},
		{"newkey.group.composite", comp},
		{"newkey.group.ecdh", []keyChoice{{"X25519", "X25519"}, {"X448", "X448"}}},
		{"newkey.group.mlkem", mlkem},
		{"newkey.group.compositekem", compKEM},
	}
}()

// keyDefault is the database option holding the default variant of a key
// family (a keyGroups label), offered by the certificate presets.
type keyDefault struct {
	Group, Option, Default string
}

// keyDefaults are the per-database default variants, in keyGroups order.
var keyDefaults = []keyDefault{
	{"newkey.group.rsa", "default_key_rsa", "RSA:3072"},
	{"newkey.group.rsapss", "default_key_rsapss", "RSA-PSS:3072"},
	{"newkey.group.ec", "default_key_ec", "EC:P-384"},
	{"newkey.group.edwards", "default_key_eddsa", "Ed448"},
	{"newkey.group.mldsa", "default_key_mldsa", "ML-DSA:ML-DSA-65"},
	{"newkey.group.slhdsa", "default_key_slhdsa", "SLH-DSA:SLH-DSA-SHA2-256s"},
	{"newkey.group.composite", "default_key_composite", "Composite:MLDSA65-ECDSA-P384-SHA512"},
	{"newkey.group.ecdh", "default_key_ecdh", "X25519"},
	{"newkey.group.mlkem", "default_key_mlkem", "ML-KEM:ML-KEM-768"},
	{"newkey.group.compositekem", "default_key_compositekem", "CompositeKEM:MLKEM768-ECDH-P384-SHA3-256"},
}

// groupChoices are the variants of a keyGroups family.
func groupChoices(label string) []keyChoice {
	for _, g := range keyGroups {
		if g.Label == label {
			return g.Choices
		}
	}
	return nil
}

// defaultKey is the database's default variant of a key family: its
// option when that names one of the family's variants, else the built-in
// default.
func defaultKey(settings map[string]string, group string) string {
	for _, d := range keyDefaults {
		if d.Group != group {
			continue
		}
		v := settings[d.Option]
		if slices.ContainsFunc(groupChoices(group), func(c keyChoice) bool { return c.Value == v }) {
			return v
		}
		return d.Default
	}
	return ""
}

// presetFamilies are the key families the certificate presets offer, one
// variant each (the database's default).
var presetFamilies = []string{"newkey.group.rsa", "newkey.group.ec", "newkey.group.mldsa"}

// presetKeys are the new-key choices of the presets.
func presetKeys(settings map[string]string) []keyChoice {
	var out []keyChoice
	for _, g := range presetFamilies {
		v := defaultKey(settings, g)
		out = append(out, keyChoice{v, keyLabel(v)})
	}
	return out
}

// offeredKey reports whether a value is one of keyGroups.
func offeredKey(v string) bool {
	for _, g := range keyGroups {
		if slices.ContainsFunc(g.Choices, func(c keyChoice) bool { return c.Value == v }) {
			return true
		}
	}
	return false
}

// parseKeyChoice reads a key choice ("RSA:2048", "EC:P-256", "Ed25519",
// "ML-DSA:ML-DSA-65", "Composite:MLDSA65-Ed25519-SHA512", ...).
func parseKeyChoice(s string) (*pki.KeySpec, error) {
	typ, arg, _ := strings.Cut(s, ":")
	switch typ {
	case "RSA", "RSA-PSS":
		bits, err := strconv.Atoi(arg)
		if err != nil {
			return nil, err
		}
		return &pki.KeySpec{Type: typ, Bits: bits}, nil
	case "EC":
		return &pki.KeySpec{Type: "EC", Curve: arg}, nil
	case "Ed25519", "Ed448", "X25519", "X448":
		if arg == "" {
			return &pki.KeySpec{Type: typ}, nil
		}
	case "ML-DSA", "SLH-DSA", "ML-KEM", "Composite", "CompositeKEM":
		if arg != "" {
			return &pki.KeySpec{Type: typ, Param: arg}, nil
		}
	}
	return nil, fmt.Errorf("unknown key type %q", s)
}

// recommendedKey is one of the key types the picker offers first: a key
// family, shown with the database's default variant of it (see
// pickerSpec.withDefaults).
type recommendedKey struct {
	Value, Label string
	Group        string // the family, a keyGroups label
	Note, Works  string // message keys: about the family, and what reads the variant
}

// recommendedKeys are the families offered first for certificate keys.
var recommendedKeys = []recommendedKey{
	{"EC:P-256", "ECDSA P-256", "newkey.group.ec", "keypick.note.ec", "keypick.works.p256"},
	{"Ed25519", "Ed25519", "newkey.group.edwards", "keypick.note.edwards", "keypick.works.ed25519"},
	{"RSA:3072", "RSA 3072", "newkey.group.rsa", "keypick.note.rsa", "keypick.works.rsa3072"},
}

// certWorks says what reads each certificate key variant a recommended
// family can show; a variant not listed keeps its family's own text.
var certWorks = map[string]string{
	"EC:P-256": "keypick.works.p256", "EC:P-384": "keypick.works.p256", "EC:P-521": "keypick.works.p521",
	"EC:brainpoolP256r1": "keypick.works.brainpool", "EC:brainpoolP384r1": "keypick.works.brainpool",
	"EC:brainpoolP512r1": "keypick.works.brainpool", "EC:secp256k1": "keypick.works.secp256k1",
	"Ed25519": "keypick.works.ed25519", "Ed448": "keypick.works.ed448",
}

// pickerGroup is a folded family of further key types.
type pickerGroup struct {
	Label   string // message key
	Expert  bool   // shown with expert fields only
	Draft   bool   // encoding from an Internet-Draft, may change
	Open    bool   // holds the selected type
	Summary string
	Choices []keyChoice
}

// keyPicker is the data of the "keypicker" template: the recommended key
// types, then the other families. Families for experts (post-quantum,
// RSA-PSS, key agreement only) are left out unless expert fields are on
// or they hold the selected type.
type keyPicker struct {
	Name, Value string // form field and selected value
	DB          string // database name, for the options link
	Expert      bool
	Recommended []recommendedKey
	Groups      []pickerGroup
}

var expertGroups = map[string]bool{"newkey.group.rsapss": true, "newkey.group.mldsa": true, "newkey.group.slhdsa": true,
	"newkey.group.composite": true, "newkey.group.ecdh": true, "newkey.group.mlkem": true, "newkey.group.compositekem": true}

var draftGroups = map[string]bool{"newkey.group.composite": true, "newkey.group.compositekem": true}

// pickerSpec is what a key picker offers: the recommended key types first,
// then families of further types; Expert and Draft mark families by label.
type pickerSpec struct {
	Recommended   []recommendedKey
	Groups        []keyGroup
	Expert, Draft map[string]bool
	Works         map[string]string // "works with" text of variants a recommended family can show
}

// certKeys are the key types for certificates and requests.
var certKeys = pickerSpec{recommendedKeys, keyGroups, expertGroups, draftGroups, certWorks}

// offers reports whether v is one of the spec's key types.
func (ps pickerSpec) offers(v string) bool {
	if slices.ContainsFunc(ps.Recommended, func(r recommendedKey) bool { return r.Value == v }) {
		return true
	}
	for _, g := range ps.Groups {
		if slices.ContainsFunc(g.Choices, func(c keyChoice) bool { return c.Value == v }) {
			return true
		}
	}
	return false
}

// choice finds a key type among the spec's families: its label and
// whether its family is for experts.
func (ps pickerSpec) choice(v string) (label string, expert, ok bool) {
	for _, g := range ps.Groups {
		for _, c := range g.Choices {
			if c.Value == v {
				return c.Label, ps.Expert[g.Label], true
			}
		}
	}
	return "", false, false
}

// withDefaults shows each recommended family with the database's default
// variant of it (options default_key_*), where the spec offers that
// variant outside the families for experts; otherwise the card keeps its
// own variant (OpenSSH has no Ed448, for one).
func (ps pickerSpec) withDefaults(settings map[string]string) pickerSpec {
	out := ps
	out.Recommended = slices.Clone(ps.Recommended)
	for i, k := range out.Recommended {
		if k.Group == "" {
			continue
		}
		v := defaultKey(settings, k.Group)
		if v == "" || v == k.Value {
			continue
		}
		label, expert, ok := ps.choice(v)
		if !ok || expert {
			continue
		}
		out.Recommended[i].Value, out.Recommended[i].Label = v, label
		if w, ok := ps.Works[v]; ok {
			out.Recommended[i].Works = w
		}
	}
	return out
}

// preselected is the key type a new key form starts with: the first
// recommended family's default variant.
func (ps pickerSpec) preselected(settings map[string]string) string {
	return ps.withDefaults(settings).Recommended[0].Value
}

// summary lists the recommended families as the database shows them
// ("ECDSA P-384 · Ed448 · RSA 3072").
func (ps pickerSpec) summary(settings map[string]string) string {
	var labels []string
	for _, k := range ps.withDefaults(settings).Recommended {
		labels = append(labels, k.Label)
	}
	return strings.Join(labels, " · ")
}

func newKeyPicker(name, value, db string, settings map[string]string, expert bool) keyPicker {
	return newPicker(certKeys, name, value, db, settings, expert)
}

// newPicker builds the picker of a spec, its recommended families showing
// the database's defaults. Families for experts are left out unless expert
// fields are on or they hold the selected type.
func newPicker(ps pickerSpec, name, value, db string, settings map[string]string, expert bool) keyPicker {
	ps = ps.withDefaults(settings)
	kp := keyPicker{Name: name, Value: value, DB: db, Expert: expert, Recommended: ps.Recommended}
	recommended := func(v string) bool {
		return slices.ContainsFunc(ps.Recommended, func(r recommendedKey) bool { return r.Value == v })
	}
	for _, g := range ps.Groups {
		pg := pickerGroup{Label: g.Label, Expert: ps.Expert[g.Label], Draft: ps.Draft[g.Label]}
		var labels []string
		for _, c := range g.Choices {
			if recommended(c.Value) {
				continue
			}
			pg.Choices = append(pg.Choices, c)
			labels = append(labels, c.Label)
			pg.Open = pg.Open || c.Value == value
		}
		if len(pg.Choices) == 0 {
			continue
		}
		if pg.Expert && !expert && !pg.Open {
			continue
		}
		labels = trimCommonWord(labels)
		if len(labels) > 6 {
			labels = append(labels[:5], "…")
		}
		pg.Summary = strings.Join(labels, " · ")
		kp.Groups = append(kp.Groups, pg)
	}
	return kp
}

// trimCommonWord drops the first words all labels share ("ECDSA P-384",
// "ECDSA P-521" → "P-384", "P-521"; "ECDSA / ECDH P-384", "ECDSA / ECDH
// P-521" → "P-384", "P-521"), keeping at least one word of each.
func trimCommonWord(labels []string) []string {
	if len(labels) < 2 {
		return labels
	}
	words := make([][]string, len(labels))
	for i, l := range labels {
		words[i] = strings.Fields(l)
	}
	n := 0
	for {
		if n >= len(words[0])-1 {
			break
		}
		same := true
		for _, w := range words[1:] {
			if n >= len(w)-1 || w[n] != words[0][n] {
				same = false
				break
			}
		}
		if !same {
			break
		}
		n++
	}
	if n == 0 {
		return labels
	}
	out := make([]string, len(labels))
	for i, w := range words {
		out[i] = strings.Join(w[n:], " ")
	}
	return out
}
