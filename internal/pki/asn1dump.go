package pki

import (
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// ASN1Node is one element of a parsed ASN.1 (BER or DER) structure, for
// display in the style of openssl asn1parse.
type ASN1Node struct {
	Offset      int // of the tag, from the start of the data
	HeaderLen   int
	Length      int // of the content; for indefinite lengths up to the end-of-contents octets
	Class       int // 0 universal, 1 application, 2 context-specific, 3 private
	Tag         int
	Constructed bool
	Indefinite  bool
	Name        string // SEQUENCE, INTEGER, [0], …
	Value       string // the decoded value of a primitive element
	OID         string
	OIDName     string
	// Encapsulated: the children were found inside a primitive BIT STRING
	// or OCTET STRING.
	Encapsulated bool
	// Secret: the value is private key material.
	Secret    bool
	Truncated bool // more children than the limit allows were left out
	Children  []*ASN1Node
}

// ASN1Tree is the result of ParseASN1.
type ASN1Tree struct {
	Root     *ASN1Node
	Nodes    int
	Trailing int // bytes after the first element
}

// Limits of ParseASN1.
const (
	asn1MaxDepth    = 64
	asn1MaxNodes    = 50_000
	asn1MaxValueLen = 256
)

var errASN1 = errors.New("asn1: malformed data")

// ParseASN1 parses the first ASN.1 element of data, BER (with indefinite
// lengths) or DER. Primitive BIT and OCTET STRINGs that hold a complete
// ASN.1 structure are parsed further and marked Encapsulated.
func ParseASN1(data []byte) (*ASN1Tree, error) {
	p := &asn1Parser{data: data}
	n, end, err := p.parse(0, len(data), 0)
	if err != nil {
		return nil, err
	}
	return &ASN1Tree{Root: n, Nodes: p.nodes, Trailing: len(data) - end}, nil
}

type asn1Parser struct {
	data  []byte
	nodes int
}

// header reads a tag and length at off; length is -1 when indefinite.
func (p *asn1Parser) header(off, end int) (class, tag int, constructed bool, hl, length int, err error) {
	i := off
	if i >= end {
		return 0, 0, false, 0, 0, errASN1
	}
	b := p.data[i]
	i++
	class, constructed, tag = int(b>>6), b&0x20 != 0, int(b&0x1f)
	if tag == 0x1f {
		tag = 0
		for n := 0; ; n++ {
			if i >= end || n == 4 {
				return 0, 0, false, 0, 0, errASN1
			}
			c := p.data[i]
			i++
			tag = tag<<7 | int(c&0x7f)
			if c&0x80 == 0 {
				break
			}
		}
	}
	if i >= end {
		return 0, 0, false, 0, 0, errASN1
	}
	l := p.data[i]
	i++
	switch {
	case l < 0x80:
		length = int(l)
	case l == 0x80:
		if !constructed {
			return 0, 0, false, 0, 0, errASN1
		}
		length = -1
	default:
		n := int(l & 0x7f)
		if n > 4 || i+n > end {
			return 0, 0, false, 0, 0, errASN1
		}
		for range n {
			length = length<<8 | int(p.data[i])
			i++
		}
	}
	if length > end-i {
		return 0, 0, false, 0, 0, fmt.Errorf("asn1: element at offset %d is longer than the data", off)
	}
	return class, tag, constructed, i - off, length, nil
}

// parse reads the element at off and returns it with the offset after it.
func (p *asn1Parser) parse(off, end, depth int) (*ASN1Node, int, error) {
	if depth > asn1MaxDepth {
		return nil, 0, errors.New("asn1: nested too deeply")
	}
	class, tag, constructed, hl, length, err := p.header(off, end)
	if err != nil {
		return nil, 0, err
	}
	p.nodes++
	n := &ASN1Node{Offset: off, HeaderLen: hl, Length: length, Class: class, Tag: tag, Constructed: constructed,
		Indefinite: length < 0}
	n.Name = asn1TagName(class, tag)
	start := off + hl
	if constructed {
		stop := end
		if length >= 0 {
			stop = start + length
		}
		i := start
		for {
			if length >= 0 && i >= stop {
				break
			}
			if length < 0 && i+1 < end && p.data[i] == 0 && p.data[i+1] == 0 {
				n.Length = i - start
				i += 2
				break
			}
			if p.nodes >= asn1MaxNodes {
				if length < 0 {
					return nil, 0, errors.New("asn1: too many elements")
				}
				n.Truncated = true
				i = stop
				break
			}
			c, next, err := p.parse(i, stop, depth+1)
			if err != nil {
				return nil, 0, err
			}
			n.Children = append(n.Children, c)
			i = next
		}
		if length >= 0 && i != stop {
			return nil, 0, errASN1
		}
		return n, i, nil
	}
	content := p.data[start : start+length]
	n.Value = p.value(n, content)
	if class == 0 && (tag == asn1.TagOctetString || tag == asn1.TagBitString) {
		p.encapsulated(n, start, length, depth)
	}
	return n, start + length, nil
}

// encapsulated parses the content of a BIT or OCTET STRING as ASN.1 when
// all of it is one or more well-formed elements.
func (p *asn1Parser) encapsulated(n *ASN1Node, start, length, depth int) {
	if n.Tag == asn1.TagBitString {
		if length < 1 || p.data[start] != 0 {
			return
		}
		start, length = start+1, length-1
	}
	if length < 2 {
		return
	}
	switch first := p.data[start]; {
	case first == 0x30 || first == 0x31: // SEQUENCE, SET
	case first == 0x02 || first == 0x03 || first == 0x04 || first == 0x06: // INTEGER, BIT/OCTET STRING, OID
	case first&0xe0 == 0xa0: // constructed context-specific
	default:
		return
	}
	saved := p.nodes
	var kids []*ASN1Node
	for i := start; i < start+length; {
		c, next, err := p.parse(i, start+length, depth+1)
		if err != nil || c.Indefinite {
			p.nodes = saved
			return
		}
		kids = append(kids, c)
		i = next
	}
	n.Children, n.Encapsulated, n.Value = kids, true, ""
}

func (p *asn1Parser) value(n *ASN1Node, c []byte) string {
	if n.Class != 0 {
		if printable(c) {
			return strconv.Quote(string(c))
		}
		return asn1Hex(c)
	}
	switch n.Tag {
	case asn1.TagBoolean:
		if len(c) == 1 && c[0] == 0 {
			return "FALSE"
		}
		return "TRUE"
	case asn1.TagInteger, asn1.TagEnum:
		if len(c) == 0 {
			return ""
		}
		v := new(big.Int).SetBytes(c)
		if c[0]&0x80 != 0 {
			v.Sub(v, new(big.Int).Lsh(big.NewInt(1), uint(8*len(c))))
		}
		if v.BitLen() <= 64 {
			return v.String()
		}
		return asn1Hex(c) + fmt.Sprintf(" (%d bit)", v.BitLen())
	case asn1.TagBitString:
		if len(c) == 0 {
			return ""
		}
		s := asn1Hex(c[1:])
		if c[0] != 0 {
			s += fmt.Sprintf(" (%d unused bits)", c[0])
		}
		return s
	case asn1.TagNull:
		return ""
	case asn1.TagOID:
		full := p.data[n.Offset : n.Offset+n.HeaderLen+len(c)]
		var oid asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(full, &oid); err != nil {
			return asn1Hex(c)
		}
		n.OID = oid.String()
		if name := OIDDisplayName(n.OID); name != n.OID {
			n.OIDName = name
		}
		return n.OID
	case asn1.TagUTCTime, asn1.TagGeneralizedTime:
		full := p.data[n.Offset : n.Offset+n.HeaderLen+len(c)]
		var t time.Time
		if _, err := asn1.Unmarshal(full, &t); err == nil {
			return t.UTC().Format("2006-01-02 15:04:05 MST")
		}
		return string(c)
	case 30: // BMPString
		u := make([]uint16, len(c)/2)
		for i := range u {
			u[i] = uint16(c[2*i])<<8 | uint16(c[2*i+1])
		}
		return strconv.Quote(string(utf16.Decode(u)))
	case asn1.TagT61String:
		return strconv.Quote(latin1(c))
	case asn1.TagUTF8String, asn1.TagNumericString, asn1.TagPrintableString, asn1.TagIA5String,
		21, 25, 26, 27, 28: // Videotex, Graphic, Visible, General, Universal
		if utf8.Valid(c) {
			return strconv.Quote(string(c))
		}
	}
	return asn1Hex(c)
}

func printable(c []byte) bool {
	if len(c) == 0 {
		return false
	}
	for _, b := range c {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

// asn1Hex is a colon-separated hex dump, cut after asn1MaxValueLen bytes.
func asn1Hex(b []byte) string {
	if len(b) > asn1MaxValueLen {
		return hexDump(b[:asn1MaxValueLen]) + fmt.Sprintf(" … (%d bytes)", len(b))
	}
	return hexDump(b)
}

var asn1Universal = map[int]string{
	0: "EOC", 1: "BOOLEAN", 2: "INTEGER", 3: "BIT STRING", 4: "OCTET STRING", 5: "NULL",
	6: "OBJECT IDENTIFIER", 7: "ObjectDescriptor", 8: "EXTERNAL", 9: "REAL", 10: "ENUMERATED",
	12: "UTF8String", 13: "RELATIVE-OID", 16: "SEQUENCE", 17: "SET", 18: "NumericString",
	19: "PrintableString", 20: "T61String", 21: "VideotexString", 22: "IA5String", 23: "UTCTime",
	24: "GeneralizedTime", 25: "GraphicString", 26: "VisibleString", 27: "GeneralString",
	28: "UniversalString", 30: "BMPString",
}

func asn1TagName(class, tag int) string {
	switch class {
	case 0:
		if n, ok := asn1Universal[tag]; ok {
			return n
		}
		return fmt.Sprintf("[UNIVERSAL %d]", tag)
	case 1:
		return fmt.Sprintf("[APPLICATION %d]", tag)
	case 2:
		return fmt.Sprintf("[%d]", tag)
	}
	return fmt.Sprintf("[PRIVATE %d]", tag)
}

// MarkSecrets flags the private key material in a parsed private key of
// the given format: PKCS#8 (also encrypted PKCS#8 after decryption),
// PKCS#1, SEC1 or DSA; for PKCS#12 the unencrypted key bags in it.
func MarkSecrets(root *ASN1Node, format string) {
	if root == nil || len(root.Children) == 0 {
		return
	}
	switch format {
	case "PKCS#12":
		// SafeBag ::= SEQUENCE { bagId OID, bagValue [0] EXPLICIT ANY, … }
		if len(root.Children) >= 2 && root.Children[0].OID == "1.2.840.113549.1.12.10.1.1" {
			if v := root.Children[1]; v.Class == 2 && len(v.Children) == 1 {
				MarkSecrets(v.Children[0], "PKCS#8")
			}
			return
		}
		for _, c := range root.Children {
			MarkSecrets(c, format)
		}
	case "PKCS#1":
		for i := 3; i < len(root.Children) && i <= 8; i++ {
			markAll(root.Children[i])
		}
	case "SEC1":
		if len(root.Children) > 1 {
			markAll(root.Children[1])
		}
	case "DSA":
		if len(root.Children) > 5 {
			markAll(root.Children[5])
		}
	case "PKCS#8":
		if len(root.Children) < 3 {
			return
		}
		key := root.Children[2]
		alg := ""
		if a := root.Children[1]; len(a.Children) > 0 {
			alg = a.Children[0].OID
		}
		inner := (*ASN1Node)(nil)
		if key.Encapsulated && len(key.Children) == 1 {
			inner = key.Children[0]
		}
		switch {
		case inner != nil && (alg == "1.2.840.113549.1.1.1" || alg == "1.2.840.113549.1.1.10") && inner.Constructed:
			MarkSecrets(inner, "PKCS#1")
		case inner != nil && alg == "1.2.840.10045.2.1" && inner.Constructed:
			MarkSecrets(inner, "SEC1")
		default:
			markAll(key)
		}
	}
}

func markAll(n *ASN1Node) {
	if len(n.Children) == 0 {
		n.Secret = true
	}
	for _, c := range n.Children {
		markAll(c)
	}
}

// String renders the tree like openssl asn1parse, for tests and logs.
func (t *ASN1Tree) String() string {
	var b strings.Builder
	var walk func(n *ASN1Node, depth int)
	walk = func(n *ASN1Node, depth int) {
		fmt.Fprintf(&b, "%5d:d=%d hl=%d l=%4d %s %s", n.Offset, depth, n.HeaderLen, n.Length,
			map[bool]string{true: "cons:", false: "prim:"}[n.Constructed], n.Name)
		if n.Value != "" {
			v := n.Value
			if n.Secret {
				v = "<secret>"
			}
			b.WriteString(" :" + v)
		}
		if n.OIDName != "" {
			b.WriteString(" (" + n.OIDName + ")")
		}
		b.WriteByte('\n')
		for _, c := range n.Children {
			walk(c, depth+1)
		}
	}
	walk(t.Root, 0)
	return b.String()
}
