package blocks

import (
	"fmt"
	"strings"
	"testing"
)

func findingTexts(fs []Finding) string {
	var s []string
	for _, f := range fs {
		s = append(s, f.String())
	}
	return strings.Join(s, "\n")
}

func TestParsePolicyOptionsAcceptsListsAndEntries(t *testing.T) {
	text := `# the managers
set policy-options prefix-list mgmt-hosts 192.0.2.50/32
set policy-options prefix-list mgmt-hosts 198.51.100.0/24

set policy-options prefix-list mgmt-hosts6 2001:db8:10::/48
set policy-options prefix-list mgmt-hosts 203.0.113.7/32
`
	b, fs := ParsePolicyOptions(text)
	if len(fs) != 0 {
		t.Fatalf("findings: %v", findingTexts(fs))
	}
	if got := strings.Join(b.ListNames(), ","); got != "mgmt-hosts,mgmt-hosts6" {
		t.Errorf("lists = %q", got)
	}
	want := []string{
		"set policy-options prefix-list mgmt-hosts 192.0.2.50/32",
		"set policy-options prefix-list mgmt-hosts 198.51.100.0/24",
		"set policy-options prefix-list mgmt-hosts 203.0.113.7/32",
		"set policy-options prefix-list mgmt-hosts6 2001:db8:10::/48",
	}
	if got := PolicyOptionsStatements(b); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("statements:\n%s", strings.Join(got, "\n"))
	}
	if b.Lists[0].Entries[2].Line != 6 {
		t.Errorf("line of the third entry = %d", b.Lists[0].Entries[2].Line)
	}
	if b.Empty() {
		t.Error("Empty")
	}
}

// Each refusal names its line, and the text never needs a secret elided.
func TestParsePolicyOptionsRefusals(t *testing.T) {
	cases := []struct{ name, line, want string }{
		{"host bits", "set policy-options prefix-list m 192.0.2.50/24", "line 2: error: the prefix has host bits set"},
		{"no length", "set policy-options prefix-list m 192.0.2.50", "line 2: error: the prefix needs a prefix length"},
		{"v4 default", "set policy-options prefix-list m 0.0.0.0/0", "line 2: error: the prefix matches every address"},
		{"v6 default", "set policy-options prefix-list m ::/0", "line 2: error: the prefix matches every address"},
		{"v6 host bits", "set policy-options prefix-list m 2001:db8::1/32", "host bits set"},
		{"v6 case", "set policy-options prefix-list m 2001:DB8::/32", "canonical form 2001:db8::/32"},
		{"no prefix", "set policy-options prefix-list m", "needs a prefix"},
		{"two prefixes", "set policy-options prefix-list m 192.0.2.1/32 192.0.2.2/32", "takes one prefix"},
		{"no name", "set policy-options prefix-list", "needs the name of a list"},
		{"bad name", "set policy-options prefix-list a/b 192.0.2.1/32", "the list name is not a name this block takes"},
		{"long name", "set policy-options prefix-list " + strings.Repeat("a", 65) + " 192.0.2.1/32", "1 to 64 characters"},
		{"policy-statement", "set policy-options policy-statement P term t then accept", "takes 'set policy-options prefix-list <name> <prefix>'"},
		{"community", "set policy-options community C members 65000:1", "takes 'set policy-options prefix-list"},
		{"other hierarchy", "set system host-name a", "only 'set policy-options ...' statements"},
		{"apply-path", "set policy-options prefix-list m apply-path \"x\"", "a quote is not accepted"},
		{"apply-path bare", "set policy-options prefix-list m apply-path", "the prefix"},
		{"verb", "activate policy-options prefix-list m", "'set', 'absent' and 'delete' statements only"},
		{"placeholder", "set policy-options prefix-list m <192.0.2.1/32>", "placeholder"},
		{"tab", "set policy-options prefix-list m\t192.0.2.1/32", "a tab at column"},
		{"delete other", "delete policy-options policy-statement P", "takes 'set policy-options prefix-list"},
		{"delete bad prefix", "delete policy-options prefix-list m 192.0.2.1", "needs a prefix length"},
		{"delete extra", "delete policy-options prefix-list m 192.0.2.1/32 x", "takes a prefix or nothing"},
	}
	for _, c := range cases {
		_, fs := ParsePolicyOptions("# one\n" + c.line + "\n")
		if !HasErrors(fs) {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		got := findingTexts(fs)
		if !strings.Contains(got, "line 2:") && c.name != "tab" {
			t.Errorf("%s: no line number: %s", c.name, got)
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: %q lacks %q", c.name, got, c.want)
		}
	}
}

func TestParsePolicyOptionsNames(t *testing.T) {
	for _, n := range []string{"a", "mgmt-hosts", "Mgmt_IP.1", strings.Repeat("a", 64), "9lives"} {
		if _, fs := ParsePolicyOptions("set policy-options prefix-list " + n + " 192.0.2.1/32\n"); HasErrors(fs) {
			t.Errorf("%q: %s", n, findingTexts(fs))
		}
	}
	for _, n := range []string{"a:b", "a b", "a;", "a[", "{a}", "é"} {
		if _, fs := ParsePolicyOptions("set policy-options prefix-list " + n + " 192.0.2.1/32\n"); !HasErrors(fs) {
			t.Errorf("%q accepted", n)
		}
	}
}

func TestParsePolicyOptionsDuplicateIsANote(t *testing.T) {
	b, fs := ParsePolicyOptions("set policy-options prefix-list m 192.0.2.1/32\nset policy-options prefix-list m 192.0.2.1/32\n")
	if HasErrors(fs) || len(fs) != 1 || fs[0].Severity != SevNote || fs[0].Line != 2 {
		t.Fatalf("findings: %v", findingTexts(fs))
	}
	if n := len(b.Lists[0].Entries); n != 1 {
		t.Errorf("entries = %d", n)
	}
}

func TestPolicyOptionsDeleteLinesAreKeptNotRendered(t *testing.T) {
	b, fs := LintPolicyOptions("set policy-options prefix-list m 192.0.2.1/32\ndelete policy-options prefix-list old\ndelete policy-options prefix-list m 192.0.2.9/32\n", LayerDevice)
	if HasErrors(fs) || len(fs) != 2 {
		t.Fatalf("findings: %v", findingTexts(fs))
	}
	if got := PolicyOptionsStatements(b); len(got) != 1 {
		t.Errorf("statements = %v", got)
	}
	want := "set policy-options prefix-list m 192.0.2.1/32\ndelete policy-options prefix-list old\ndelete policy-options prefix-list m 192.0.2.9/32\n"
	if got := b.String(false); got != want {
		t.Errorf("String = %q", got)
	}
	again, fs2 := ParsePolicyOptions(b.String(false))
	if len(fs2) != 0 || again.String(false) != want {
		t.Errorf("round trip: %v %q", fs2, again.String(false))
	}
	if b.Shown() != want {
		t.Error("Shown is the text as it is")
	}
}

func TestResolvePolicyOptionsAddsAndDeletes(t *testing.T) {
	scope, _ := ParsePolicyOptions("set policy-options prefix-list m 192.0.2.1/32\nset policy-options prefix-list m 192.0.2.2/32\nset policy-options prefix-list other 198.51.100.0/24\n")
	dev, _ := ParsePolicyOptions("set policy-options prefix-list m 192.0.2.2/32\nset policy-options prefix-list m 192.0.2.3/32\nset policy-options prefix-list own 203.0.113.0/24\n")
	r := ResolvePolicyOptions(nil, scope, dev)
	want := "set policy-options prefix-list m 192.0.2.1/32\nset policy-options prefix-list m 192.0.2.2/32\nset policy-options prefix-list m 192.0.2.3/32\n" +
		"set policy-options prefix-list other 198.51.100.0/24\nset policy-options prefix-list own 203.0.113.0/24\n"
	if got := r.String(false); got != want {
		t.Errorf("resolved:\n%s", got)
	}
	// the exact duplicate is a note, once
	fs := PolicyOptionsOverlap(scope, dev)
	if len(fs) != 1 || fs[0].Severity != SevNote || fs[0].Line != 1 || !strings.Contains(fs[0].Text, "192.0.2.2/32") {
		t.Errorf("overlap: %v", findingTexts(fs))
	}
	// a device's delete line takes the scope's list or entry out for it
	dev2, _ := ParsePolicyOptions("delete policy-options prefix-list other\ndelete policy-options prefix-list m 192.0.2.1/32\n")
	r2 := ResolvePolicyOptions(nil, scope, dev2)
	if got := r2.String(false); !strings.HasPrefix(got, "set policy-options prefix-list m 192.0.2.2/32\ndelete policy-options prefix-list other") || strings.Contains(got, "198.51.100") {
		t.Errorf("after deletes:\n%s", got)
	}
	if got := len(PolicyOptionsStatements(r2)); got != 1 {
		t.Errorf("statements = %d", got)
	}
	// the last entry out takes the list
	dev3, _ := ParsePolicyOptions("delete policy-options prefix-list m 192.0.2.1/32\ndelete policy-options prefix-list m 192.0.2.2/32\n")
	if r3 := ResolvePolicyOptions(nil, scope, dev3); r3.List("m") != nil {
		t.Error("an emptied list is gone")
	}
	// a device's own statement after its delete wins
	dev4, _ := ParsePolicyOptions("delete policy-options prefix-list m\nset policy-options prefix-list m 192.0.2.77/32\n")
	if r4 := ResolvePolicyOptions(nil, scope, dev4); len(r4.List("m").Entries) != 1 {
		t.Errorf("own statement after the delete: %v", r4.List("m"))
	}
	// nothing resolves to nothing
	if r5 := ResolvePolicyOptions(nil, nil, nil); !r5.Empty() {
		t.Error("nil layers")
	}
}

func TestPolicyOptionsIsKnownForJuniperOnly(t *testing.T) {
	if !KnownFor(VendorJuniper, BlockPolicyOptions) || KnownFor(VendorCisco, BlockPolicyOptions) {
		t.Fatal("KnownFor")
	}
	if got := strings.Join(KnownBlocksFor(VendorJuniper), ","); got != "snmp,system,policy-options,firewall" {
		t.Errorf("juniper: %s", got)
	}
	if got := strings.Join(KnownBlocksFor(VendorCisco), ","); got != "snmp,system" {
		t.Errorf("cisco: %s", got)
	}
	s := NewStore(t.TempDir())
	if err := s.Write(ScopeLevel("lab"), VendorCisco, BlockPolicyOptions, []byte("x\n")); err == nil || !strings.Contains(err.Error(), "not available for vendor cisco") {
		t.Errorf("cisco write: %v", err)
	}
	if err := s.Write(ScopeLevel("lab"), VendorJuniper, BlockPolicyOptions, []byte("set policy-options prefix-list m 192.0.2.1/32\n")); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Read(ScopeLevel("lab"), VendorJuniper, BlockPolicyOptions); !strings.HasPrefix(string(got), "set policy-options") {
		t.Errorf("read: %q", got)
	}
	if _, err := s.Read(ScopeLevel("lab"), VendorCisco, BlockPolicyOptions); err == nil || strings.Contains(err.Error(), "no such block") {
		t.Errorf("cisco read: %v", err)
	}
	if _, _, err := LintFor(VendorCisco, BlockPolicyOptions, "", LayerScope); err == nil {
		t.Error("LintFor cisco")
	}
	d, fs, err := LintFor(VendorJuniper, BlockPolicyOptions, "set policy-options prefix-list m 192.0.2.1/32\n", LayerScope)
	if err != nil || len(fs) != 0 || len(StatementsOf(d)) != 1 {
		t.Errorf("LintFor juniper: %v %v", err, fs)
	}
}

func TestAdoptPolicyOptions(t *testing.T) {
	raw := `set policy-options prefix-list mgmt-hosts 192.0.2.50/32
set policy-options prefix-list mgmt-hosts 198.51.100.0/24
set policy-options prefix-list mgmt-hosts 192.0.2.77/24
set policy-options prefix-list mgmt-hosts 0.0.0.0/0
set policy-options prefix-list dead 203.0.113.1/32
set policy-options prefix-list v6 2001:db8::/32
set policy-options prefix-list dyn apply-path "system syslog host <*>"
set policy-options policy-statement P term t then accept
set policy-options policy-statement P term u then reject
set policy-options community C members 65000:1
deactivate policy-options prefix-list dead 203.0.113.1/32
set system host-name x
`
	same, _ := ParsePolicyOptions("set policy-options prefix-list mgmt-hosts 198.51.100.0/24\n")
	res := AdoptPolicyOptions(raw, same, nil, LayerScope)
	want := "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\nset policy-options prefix-list v6 2001:db8::/32\n"
	if res.Text != want {
		t.Errorf("draft:\n%s", res.Text)
	}
	if res.Statements != 2 || res.Objects != 2 {
		t.Errorf("counts: %d %d", res.Statements, res.Objects)
	}
	notes := strings.Join(res.Notes, "\n")
	for _, w := range []string{"community 1, policy-statement 2", "grammar refuses", ": 2,", "inactive on the device", "stated already"} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %q:\n%s", w, notes)
		}
	}
	// the other statements are named by kind, never one line each
	if strings.Contains(notes, "65000:1") || strings.Contains(notes, "term t") {
		t.Errorf("notes flood:\n%s", notes)
	}
	// a draft is a block
	if _, fs := ParsePolicyOptions(res.Text); HasErrors(fs) {
		t.Errorf("draft does not lint: %v", findingTexts(fs))
	}
	// a whole-hierarchy deactivate makes everything inactive
	res = AdoptPolicyOptions("set policy-options prefix-list m 192.0.2.1/32\ndeactivate policy-options\n", nil, nil, LayerScope)
	if res.Text != "" || !strings.Contains(strings.Join(res.Notes, "\n"), "inactive") {
		t.Errorf("inactive hierarchy: %q %v", res.Text, res.Notes)
	}
}

func TestPolicyOptionsTemplateIsCommentsOnly(t *testing.T) {
	for _, layer := range []Layer{LayerScope, LayerDevice} {
		tpl := Template(BlockPolicyOptions, layer)
		if tpl == "\n" || !strings.Contains(tpl, fmt.Sprintf("this %s", map[Layer]string{LayerScope: "scope", LayerDevice: "device"}[layer])) {
			t.Errorf("template: %q", tpl)
		}
	}
}

// A device with several lists: every list is adopted, each under its own name
// and with its own entries, for the owner to prune; in a device's block what
// the scope's block states is left out entry by entry, and a list the scope
// states in part is kept for the rest.
func TestAdoptPolicyOptionsTakesEveryList(t *testing.T) {
	raw := `set policy-options prefix-list voice-nets 203.0.113.0/24
set policy-options prefix-list mgmt-hosts 192.0.2.50/32
set policy-options prefix-list mgmt-hosts 192.0.2.51/32
set policy-options prefix-list snmp-pollers 198.51.100.0/24
set policy-options prefix-list a.b_c-9 2001:db8:20::/48
set policy-options prefix-list lab-own 192.0.2.0/24
`
	res := AdoptPolicyOptions(raw, nil, nil, LayerScope)
	if res.Objects != 5 || res.Statements != 6 {
		t.Errorf("counts: %d lists, %d entries", res.Objects, res.Statements)
	}
	b, fs := ParsePolicyOptions(res.Text)
	if HasErrors(fs) || len(b.Lists) != 5 {
		t.Fatalf("draft: %v\n%s", findingTexts(fs), res.Text)
	}
	for _, n := range []string{"voice-nets", "mgmt-hosts", "snmp-pollers", "a.b_c-9", "lab-own"} {
		if b.List(n) == nil {
			t.Errorf("the list %s is not in the draft:\n%s", n, res.Text)
		}
	}
	if l := b.List("mgmt-hosts"); l == nil || len(l.Entries) != 2 {
		t.Errorf("mgmt-hosts: %+v", l)
	}
	// in a device's block the scope's entries are not repeated
	same, _ := ParsePolicyOptions("set policy-options prefix-list mgmt-hosts 192.0.2.50/32\nset policy-options prefix-list snmp-pollers 198.51.100.0/24\n")
	res = AdoptPolicyOptions(raw, nil, same, LayerDevice)
	b, _ = ParsePolicyOptions(res.Text)
	if b.List("snmp-pollers") != nil || b.List("mgmt-hosts") == nil || len(b.List("mgmt-hosts").Entries) != 1 ||
		b.List("mgmt-hosts").Entries[0].Prefix.String() != "192.0.2.51/32" || b.List("voice-nets") == nil || b.List("lab-own") == nil {
		t.Errorf("device draft:\n%s", res.Text)
	}
}

// A block that states a list or an entry and also deletes it contradicts
// itself: the check is no note that says it is "never rendered" while the plan
// types it. At a device a whole-list delete beside entries of the list is the
// way to leave the scope's entries out, and the note says so.
func TestCheckPolicyOptionsStatesAndUnmanagesTheSame(t *testing.T) {
	const (
		listAndSet  = "set policy-options prefix-list m 192.0.2.1/32\ndelete policy-options prefix-list m\n"
		entryAndSet = "set policy-options prefix-list m 192.0.2.1/32\ndelete policy-options prefix-list m 192.0.2.1/32\n"
		otherEntry  = "set policy-options prefix-list m 192.0.2.1/32\ndelete policy-options prefix-list m 192.0.2.9/32\n"
		deleteFirst = "delete policy-options prefix-list m\nset policy-options prefix-list m 192.0.2.1/32\n"
	)
	for _, c := range []struct {
		name  string
		text  string
		layer Layer
		err   string
		note  string
	}{
		{"scope, list", listAndSet, LayerScope, "states the list m and un-manages it", ""},
		{"scope, list, delete first", deleteFirst, LayerScope, "states the list m and un-manages it", ""},
		{"scope, entry", entryAndSet, LayerScope, "192.0.2.1/32 of list m", ""},
		{"default, list", listAndSet, LayerDefault, "states the list m and un-manages it", ""},
		{"device, entry", entryAndSet, LayerDevice, "192.0.2.1/32 of list m", ""},
		{"device, list", listAndSet, LayerDevice, "", "the scope's entries of list m are left out on this device"},
		{"device, list, delete first", deleteFirst, LayerDevice, "", "the scope's entries of list m are left out on this device"},
		{"scope, another entry", otherEntry, LayerScope, "", "is not managed on this device"},
		{"device, another entry", otherEntry, LayerDevice, "", "is not managed on this device"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, fs := LintPolicyOptions(c.text, c.layer)
			texts := findingTexts(fs)
			switch {
			case c.err != "":
				if !HasErrors(fs) || !strings.Contains(texts, c.err) {
					t.Errorf("no error naming %q:\n%s", c.err, texts)
				}
				if strings.Contains(texts, "never rendered") {
					t.Errorf("a contradiction called never rendered:\n%s", texts)
				}
			default:
				if HasErrors(fs) || !strings.Contains(texts, c.note) {
					t.Errorf("want a note with %q, no error:\n%s", c.note, texts)
				}
			}
		})
	}
	// a delete of a list the block does not state stays as it was
	_, fs := LintPolicyOptions("delete policy-options prefix-list old\n", LayerScope)
	if HasErrors(fs) || !strings.Contains(findingTexts(fs), "is not managed on this device") {
		t.Errorf("a plain delete: %s", findingTexts(fs))
	}
}

// The delete note of the snmp and system blocks does not say the line makes
// what it names "never rendered": a statement of the same block that states
// the object is rendered all the same, so the note says that too. No block
// becomes invalid by it: the note is a note.
func TestDeleteNotesOfTheSNMPAndSystemBlocksSayWhatTheyDo(t *testing.T) {
	_, snmp := Lint("delete snmp community old-string\n", LayerDevice)
	_, sys := LintSystem("delete system domain-search old.example.net\n", LayerDevice)
	for name, fs := range map[string][]Finding{"snmp": snmp, "system": sys} {
		if HasErrors(fs) {
			t.Errorf("%s: %s", name, findingTexts(fs))
		}
		if txt := findingTexts(fs); !strings.Contains(txt, "a statement of this block that states the same object is rendered all the same") {
			t.Errorf("%s: %s", name, txt)
		}
	}
}
