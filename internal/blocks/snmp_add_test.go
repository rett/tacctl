package blocks

import (
	"strings"
	"testing"
)

// The add line of the Junos snmp block: one client of a community the block
// does not own (D336).

const addBlock = `# a poller of the management network
add snmp community example-ro clients 192.0.2.10/32
add snmp community example-ro clients 198.51.100.0/24 restrict
add snmp community example-rw clients 2001:db8::10/128
`

func TestParseAddLines(t *testing.T) {
	b, fs := Lint(addBlock, LayerScope)
	if HasErrors(fs) {
		t.Fatalf("errors:\n%s", dump(fs))
	}
	if len(b.Communities) != 2 {
		t.Fatalf("communities: %+v", b.Communities)
	}
	c := b.Communities[0]
	if !c.Added || c.String != "example-ro" || len(c.Clients) != 2 {
		t.Fatalf("community 1: %+v", c)
	}
	if c.Clients[0].Restrict || !c.Clients[1].Restrict {
		t.Errorf("flags: %+v", c.Clients)
	}
	if !b.Communities[1].Added || b.Communities[1].Clients[0].Prefix.String() != "2001:db8::10/128" {
		t.Errorf("community 2: %+v", b.Communities[1])
	}
	if got := lineList(c.Lines); got != "lines 2, 3" {
		t.Errorf("lines: %s", got)
	}
	// the notes: added to, not owned; never "becomes owned"
	if !hasFinding(fs, SevNote, 2, "added to, not owned") {
		t.Errorf("no note of an added community:\n%s", dump(fs))
	}
	for _, f := range fs {
		if strings.Contains(f.Text, "becomes owned") {
			t.Errorf("an add line is owned: %s", f)
		}
		if strings.Contains(f.Text, "example-r") {
			t.Errorf("a finding holds a string: %s", f)
		}
	}
	if !hasFinding(fs, SevNote, 2, "carries a community string, a secret") {
		t.Errorf("no note of the secret:\n%s", dump(fs))
	}
}

func TestAddRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		text string
		line int
		frag string
	}{
		{"set and add", "set snmp community example-ro clients 192.0.2.0/24\nadd snmp community example-ro clients 192.0.2.10/32\n", 2, "stated with set (line 1) and with add (line 2)"},
		{"add and set", "add snmp community example-ro clients 192.0.2.10/32\nset snmp community example-ro authorization read-only\n", 2, "stated with add (line 1) and with set (line 2)"},
		{"authorization", "add snmp community example-ro authorization read-only\n", 1, "add takes 'snmp community <string> clients <prefix> [restrict]' only"},
		{"client list", "add snmp community example-ro client-list-name POLLERS\n", 1, "word 5 is not clients"},
		{"trap group", "add snmp trap-group example-traps targets 192.0.2.50\n", 1, "add takes 'snmp community"},
		{"other hierarchy", "add system host-name x\n", 1, "only 'add snmp community"},
		{"bare", "add\n", 1, "only 'add snmp community"},
		{"no string", "add snmp community\n", 1, "needs a community string"},
		{"no leaf", "add snmp community example-ro\n", 1, "needs clients"},
		{"no prefix", "add snmp community example-ro clients\n", 1, "clients takes an address with a prefix length"},
		{"two prefixes", "add snmp community example-ro clients 192.0.2.1/32 192.0.2.2/32\n", 1, "clients takes an address with a prefix length"},
		{"no length", "add snmp community example-ro clients 192.0.2.10\n", 1, "needs a prefix length"},
		{"host bits", "add snmp community example-ro clients 192.0.2.10/24\n", 1, "has host bits set (write the network: 192.0.2.0/24)"},
		{"not canonical", "add snmp community example-ro clients 2001:DB8::10/128\n", 1, "canonical form"},
		{"zero", "add snmp community example-ro clients 0.0.0.0/0\n", 1, "a /0 is refused"},
		{"zero restrict", "add snmp community example-ro clients 0.0.0.0/0 restrict\n", 1, "a /0 is refused"},
		{"zero v6", "add snmp community example-ro clients ::/0\n", 1, "a /0 is refused"},
		{"placeholder", "add snmp community example-ro clients <prefix>\n", 1, "placeholder"},
		{"twice", "add snmp community example-ro clients 192.0.2.10/32\nadd snmp community example-ro clients 192.0.2.10/32 restrict\n", 2, "is listed twice"},
		{"own name", "add snmp community TACCTL-SNMP clients 192.0.2.10/32\n", 1, "a name tacctl renders itself"},
		{"bad string", "add snmp community \"a;b\" clients 192.0.2.10/32\n", 1, "the community string"},
		{"flag", "add snmp community example-ro clients 192.0.2.10/32 permit\n", 1, "clients takes an address with a prefix length"},
		{"quoted add", "\"add\" snmp community example-ro clients 192.0.2.10/32\n", 1, "'set', 'add', 'absent' and 'delete' statements only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, fs := Lint(tc.text, LayerScope)
			if !hasFinding(fs, SevError, tc.line, tc.frag) {
				t.Errorf("want an error on line %d with %q, got:\n%s", tc.line, tc.frag, dump(fs))
			}
			for _, f := range fs {
				if strings.Contains(f.String(), "example-ro") || strings.Contains(f.String(), "example-rw") {
					t.Errorf("%q holds a string", f)
				}
			}
		})
	}
}

// A /0 stays what it was for set: a restricted any-client is the idiom of a
// community that is owned, and an add line refuses it.
func TestSetStillTakesAZeroPrefix(t *testing.T) {
	if _, fs := Lint("set snmp community example-ro clients 0.0.0.0/0 restrict\nset snmp community example-ro clients 192.0.2.0/24\n", LayerScope); HasErrors(fs) {
		t.Errorf("set refuses what it took:\n%s", dump(fs))
	}
}

func TestAddInTheDefaultBlock(t *testing.T) {
	_, fs := Lint("add snmp community example-ro clients 192.0.2.10/32\n", LayerDefault)
	if !hasFinding(fs, SevError, 1, "the default block names no client") {
		t.Errorf("a default block that adds a client:\n%s", dump(fs))
	}
}

func TestAddTextRoundTripAndStatements(t *testing.T) {
	text := "add snmp community example-ro clients 192.0.2.10/32\nset snmp community example-rw authorization read-write\nset snmp community example-rw clients 203.0.113.0/24\nadd snmp community example-ro clients 198.51.100.0/24 restrict\n"
	b, fs := Parse(text)
	if HasErrors(fs) {
		t.Fatal(dump(fs))
	}
	// the written form keeps the verb, the rendered form is a set per client
	want := "add snmp community example-ro clients 192.0.2.10/32\nadd snmp community example-ro clients 198.51.100.0/24 restrict\n" +
		"set snmp community example-rw authorization read-write\nset snmp community example-rw clients 203.0.113.0/24\n"
	if got := b.String(false); got != want {
		t.Errorf("text:\n%s\nwant:\n%s", got, want)
	}
	b2, fs := Parse(b.String(false))
	if HasErrors(fs) || b2.String(false) != want {
		t.Errorf("the text does not read back the same: %s\n%s", dump(fs), b2.String(false))
	}
	st := strings.Join(Statements(b), "\n")
	wantSt := "set snmp community example-ro clients 192.0.2.10/32\nset snmp community example-ro clients 198.51.100.0/24 restrict\n" +
		"set snmp community example-rw authorization read-write\nset snmp community example-rw clients 203.0.113.0/24"
	if st != wantSt {
		t.Errorf("statements:\n%s\nwant:\n%s", st, wantSt)
	}
	// elided: no string in what a read prints
	shown := b.Shown()
	if strings.Contains(shown, "example-r") {
		t.Errorf("shown holds a string:\n%s", shown)
	}
	if !strings.Contains(shown, "add snmp community <secret:1> clients 192.0.2.10/32\n") ||
		!strings.Contains(shown, "set snmp community <secret:2> authorization read-write\n") {
		t.Errorf("shown:\n%s", shown)
	}
	if !b.Communities[0].Added || b.Communities[1].Added {
		t.Errorf("flags: %v %v", b.Communities[0].Added, b.Communities[1].Added)
	}
	if e := Elide(b); !e.Communities[0].Added {
		t.Error("the elided copy lost the flag")
	}
}

func TestResolveAddLayers(t *testing.T) {
	parse := func(s string) *SNMPBlock {
		t.Helper()
		b, fs := Parse(s)
		if HasErrors(fs) {
			t.Fatal(dump(fs))
		}
		return b
	}
	text := func(b *SNMPBlock) string { return b.String(false) }

	// add over a scope's set: the client joins the owned set
	r := Resolve(nil, parse("set snmp community example-ro authorization read-only\nset snmp community example-ro clients 192.0.2.0/24\n"),
		parse("add snmp community example-ro clients 192.0.2.10/32\n"))
	if want := "set snmp community example-ro authorization read-only\nset snmp community example-ro clients 192.0.2.0/24\nset snmp community example-ro clients 192.0.2.10/32\n"; text(r) != want || r.Communities[0].Added {
		t.Errorf("add over set:\n%s", text(r))
	}
	// add over add: the union, still only added to
	r = Resolve(nil, parse("add snmp community example-ro clients 192.0.2.10/32\n"), parse("add snmp community example-ro clients 192.0.2.11/32\nadd snmp community example-ro clients 192.0.2.10/32 restrict\n"))
	if want := "add snmp community example-ro clients 192.0.2.10/32 restrict\nadd snmp community example-ro clients 192.0.2.11/32\n"; text(r) != want || !r.Communities[0].Added {
		t.Errorf("add over add:\n%s", text(r))
	}
	// the device's set replaces the scope's object whole, add lines included
	r = Resolve(nil, parse("add snmp community example-ro clients 192.0.2.10/32\n"), parse("set snmp community example-ro clients 203.0.113.0/24\n"))
	if want := "set snmp community example-ro clients 203.0.113.0/24\n"; text(r) != want || r.Communities[0].Added {
		t.Errorf("set over add:\n%s", text(r))
	}
	// the scope's set, the device's other community
	r = Resolve(nil, parse("set snmp community example-ro clients 192.0.2.0/24\n"), parse("add snmp community example-rw clients 192.0.2.10/32\n"))
	if len(r.Communities) != 2 || r.Communities[0].Added || !r.Communities[1].Added {
		t.Errorf("two communities:\n%s", text(r))
	}
	// a delete line keeps its meaning: the less specific layer's object goes,
	// then the layer's own add stands alone
	r = Resolve(nil, parse("set snmp community example-ro clients 192.0.2.0/24\n"), parse("delete snmp community example-ro\nadd snmp community example-ro clients 192.0.2.10/32\n"))
	if want := "add snmp community example-ro clients 192.0.2.10/32\ndelete snmp community example-ro\n"; text(r) != want {
		t.Errorf("delete then add:\n%s", text(r))
	}
	r = Resolve(nil, parse("add snmp community example-ro clients 192.0.2.10/32\n"), parse("delete snmp community example-ro\n"))
	if len(r.Communities) != 0 {
		t.Errorf("delete over add:\n%s", text(r))
	}
	// the layers are not changed
	a := parse("add snmp community example-ro clients 192.0.2.10/32\n")
	Resolve(nil, a, parse("add snmp community example-ro clients 192.0.2.11/32\n"))
	if text(a) != "add snmp community example-ro clients 192.0.2.10/32\n" {
		t.Errorf("a layer was changed:\n%s", text(a))
	}
}

// A block of set lines alone is the block it was: no flag, the same text, the
// same statements.
func TestSetBlocksAreUnchanged(t *testing.T) {
	b, _ := Parse(goodBlock)
	for _, c := range b.Communities {
		if c.Added {
			t.Errorf("a set community is flagged: %+v", c)
		}
	}
	if got := b.String(false); strings.Contains(got, "add ") {
		t.Errorf("an add line in a set block:\n%s", got)
	}
}

func TestAddTemplateMentionsTheForm(t *testing.T) {
	tpl := Template(BlockSNMP, LayerScope)
	if !strings.Contains(tpl, "add snmp community <string> clients <address/length> [restrict]") {
		t.Errorf("the template does not state the add line:\n%s", tpl)
	}
	// still a block that states nothing
	if b, fs := Parse(tpl); HasErrors(fs) || !b.Empty() {
		t.Errorf("the template states something: %v\n%s", b, dump(fs))
	}
}

// A community string with a blank is one quoted word of an add line: it parses
// as one string, is written back quoted by both forms, and the elided form
// names nothing of it.
func TestAddCommunityStringWithABlank(t *testing.T) {
	text := "add snmp community \"poller one-two\" clients 192.0.2.60/32\nadd snmp community poller clients 192.0.2.61/32 restrict\n"
	b, fs := Parse(text)
	for _, f := range fs {
		if f.Severity == SevError {
			t.Fatalf("finding: %v", f)
		}
	}
	if len(b.Communities) != 2 || b.Communities[0].String != "poller one-two" || b.Communities[1].String != "poller" {
		t.Fatalf("communities: %+v", b.Communities)
	}
	if got := b.String(false); got != text {
		t.Errorf("String:\n%q", got)
	}
	for _, s := range Statements(b) {
		if !strings.HasPrefix(s, "set snmp community \"poller one-two\" ") && !strings.HasPrefix(s, "set snmp community poller ") {
			t.Errorf("statement: %q", s)
		}
	}
	el := Elide(b).String(true)
	if strings.Contains(el, "poller") || strings.Contains(el, "one-two") || strings.Contains(el, `"`) {
		t.Errorf("Elide shows a string:\n%s", el)
	}
}

// SplitLine gives the words as the grammar reads them: a quoted string with a
// blank is one word, an unquoted and a quoted spelling of one string are the
// same word, and a line the grammar cannot split gives no word.
func TestSplitLine(t *testing.T) {
	w, ok := SplitLine(`  add snmp community "a b" clients 192.0.2.1/32 `)
	if !ok || strings.Join(w, "|") != "add|snmp|community|a b|clients|192.0.2.1/32" {
		t.Errorf("%q %v", w, ok)
	}
	if w, ok := SplitLine(`set snmp community "x" clients 192.0.2.1/32`); !ok || w[3] != "x" {
		t.Errorf("%q %v", w, ok)
	}
	for _, bad := range []string{`add snmp community "open clients 192.0.2.1/32`, `add snmp community a"b clients 192.0.2.1/32`, `add snmp community "a\b" clients 192.0.2.1/32`} {
		if w, ok := SplitLine(bad); ok || w != nil {
			t.Errorf("%q split: %q", bad, w)
		}
	}
}
