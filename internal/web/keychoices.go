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

// offeredKey reports whether a value is one of the certificate key types.
func offeredKey(v string) bool { return certKeys.offers(v) }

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

// pickFamily is a family of key types as a picker offers it: shown as a
// card with one variant (the database's default) or, with expert fields,
// folded with all its variants below the cards.
type pickFamily struct {
	Label    string // message key, a keyGroups label or the format's own
	Note     string // message key: what the family is
	Works    string // message key: what reads it, for variants without their own
	Fallback string // the card's variant when the database's default is not offered
	Choices  []keyChoice
	Draft    bool // encoding from an Internet-Draft, may change
}

// pickerSpec is what a key picker offers for one kind of key: three
// families as cards, every family below them with expert fields.
type pickerSpec struct {
	Cards    []string          // family labels shown as cards, in order
	Families []pickFamily      // every family, in the order listed for experts
	NoCard   map[string]bool   // variants never shown on a card
	Works    map[string]string // "works with" text of single variants
}

// certFamily is a keyGroups family with its description keys
// (keyfam.note.<short>, keyfam.works.<short>).
func certFamily(short, fallback string, draft bool) pickFamily {
	label := "newkey.group." + short
	return pickFamily{Label: label, Note: "keyfam.note." + short, Works: "keyfam.works." + short,
		Fallback: fallback, Choices: groupChoices(label), Draft: draft}
}

// certKeys are the key types for certificates and requests.
var certKeys = pickerSpec{
	Cards: []string{"newkey.group.ec", "newkey.group.rsa", "newkey.group.mldsa"},
	Families: []pickFamily{
		certFamily("ec", "EC:P-384", false),
		certFamily("rsa", "RSA:3072", false),
		certFamily("mldsa", "ML-DSA:ML-DSA-65", false),
		certFamily("edwards", "Ed25519", false),
		certFamily("rsapss", "RSA-PSS:3072", false),
		certFamily("slhdsa", "SLH-DSA:SLH-DSA-SHA2-256s", false),
		certFamily("composite", "Composite:MLDSA65-ECDSA-P384-SHA512", false),
		certFamily("ecdh", "X25519", false),
		certFamily("mlkem", "ML-KEM:ML-KEM-768", false),
		certFamily("compositekem", "CompositeKEM:MLKEM768-ECDH-P384-SHA3-256", true),
	},
	Works: map[string]string{
		"EC:P-521": "keypick.works.p521", "EC:brainpoolP256r1": "keypick.works.brainpool",
		"EC:brainpoolP384r1": "keypick.works.brainpool", "EC:brainpoolP512r1": "keypick.works.brainpool",
		"EC:secp256k1": "keypick.works.secp256k1", "Ed448": "keypick.works.ed448",
	},
}

// family finds a family of the spec by label.
func (ps pickerSpec) family(label string) *pickFamily {
	for i := range ps.Families {
		if ps.Families[i].Label == label {
			return &ps.Families[i]
		}
	}
	return nil
}

// offers reports whether v is one of the spec's key types.
func (ps pickerSpec) offers(v string) bool {
	for _, f := range ps.Families {
		if slices.ContainsFunc(f.Choices, func(c keyChoice) bool { return c.Value == v }) {
			return true
		}
	}
	return false
}

// keyCard is a family shown as a card, with the variant it offers.
type keyCard struct {
	Value, Label string
	Note, Works  string // message keys
}

// cards are the spec's card families, each with the database's default
// variant (options default_key_*) where the family offers it and it may
// be shown on a card, else the family's fallback.
func (ps pickerSpec) cards(settings map[string]string) []keyCard {
	var out []keyCard
	for _, label := range ps.Cards {
		f := ps.family(label)
		if f == nil {
			continue
		}
		v := defaultKey(settings, label)
		i := slices.IndexFunc(f.Choices, func(c keyChoice) bool { return c.Value == v })
		if i < 0 || ps.NoCard[v] {
			i = slices.IndexFunc(f.Choices, func(c keyChoice) bool { return c.Value == f.Fallback })
		}
		if i < 0 {
			i = 0
		}
		c := f.Choices[i]
		k := keyCard{Value: c.Value, Label: c.Label, Note: f.Note, Works: f.Works}
		if w, ok := ps.Works[c.Value]; ok {
			k.Works = w
		}
		out = append(out, k)
	}
	return out
}

// preselected is the key type a new key form starts with: the first
// card's variant.
func (ps pickerSpec) preselected(settings map[string]string) string {
	return ps.cards(settings)[0].Value
}

// summary lists the cards as the database shows them ("ECDSA P-384 ·
// RSA 3072 · ML-DSA-65").
func (ps pickerSpec) summary(settings map[string]string) string {
	var labels []string
	for _, k := range ps.cards(settings) {
		labels = append(labels, k.Label)
	}
	return strings.Join(labels, " · ")
}

// presetKeys are the new-key choices of the certificate presets: the
// cards of certificate keys.
func presetKeys(settings map[string]string) []keyChoice {
	var out []keyChoice
	for _, k := range certKeys.cards(settings) {
		out = append(out, keyChoice{k.Value, k.Label})
	}
	return out
}

// pickerGroup is a folded family below the cards.
type pickerGroup struct {
	Label   string // message key
	Note    string // message key
	Draft   bool   // encoding from an Internet-Draft, may change
	Open    bool   // holds the selected type
	Summary string
	Choices []keyChoice
}

// keyPicker is the data of the "keypicker" template: three families as
// cards, then, with expert fields, every family with all its variants.
type keyPicker struct {
	Name, Value string // form field and selected value
	Cards       []keyCard
	Groups      []pickerGroup
}

func newKeyPicker(name, value string, settings map[string]string, expert bool) keyPicker {
	return newPicker(certKeys, name, value, settings, expert)
}

// newPicker builds the picker of a spec. Without expert fields only the
// cards are shown, and the family of a selected type that is not on a
// card, so that it is not lost; with them every family follows, without
// the variants already on a card.
func newPicker(ps pickerSpec, name, value string, settings map[string]string, expert bool) keyPicker {
	kp := keyPicker{Name: name, Value: value, Cards: ps.cards(settings)}
	onCard := func(v string) bool {
		return slices.ContainsFunc(kp.Cards, func(k keyCard) bool { return k.Value == v })
	}
	for _, f := range ps.Families {
		pg := pickerGroup{Label: f.Label, Note: f.Note, Draft: f.Draft}
		var labels []string
		for _, c := range f.Choices {
			if onCard(c.Value) {
				continue
			}
			pg.Choices = append(pg.Choices, c)
			labels = append(labels, c.Label)
			pg.Open = pg.Open || c.Value == value
		}
		if len(pg.Choices) == 0 || (!expert && !pg.Open) {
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
