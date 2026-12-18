package blocks

import (
	"strings"
	"testing"
)

// An absent line names one entry of one list, and the block reads it back
// the same.
func TestParsePolicyOptionsAbsent(t *testing.T) {
	text := `set policy-options prefix-list mgmt-hosts 192.0.2.50/32
absent policy-options prefix-list mgmt-hosts 198.51.100.0/24
absent policy-options prefix-list snmp-pollers 2001:db8:10::/48
`
	b, fs := LintPolicyOptions(text, LayerScope)
	if HasErrors(fs) {
		t.Fatalf("findings: %s", findingTexts(fs))
	}
	if got := strings.Join(PolicyOptionsAbsent(b), "\n"); got != "policy-options prefix-list mgmt-hosts 198.51.100.0/24\npolicy-options prefix-list snmp-pollers 2001:db8:10::/48" {
		t.Errorf("absent:\n%s", got)
	}
	if got := b.String(false); got != text {
		t.Errorf("String:\n%s\nwant\n%s", got, text)
	}
	if b2, fs := ParsePolicyOptions(b.String(false)); len(fs) != 0 || b2.String(false) != text {
		t.Errorf("round trip: %v", findingTexts(fs))
	}
	// an absent line alone is a block
	only, _ := ParsePolicyOptions("absent policy-options prefix-list mgmt-hosts 198.51.100.0/24\n")
	if only.Empty() {
		t.Error("a block of absent lines is empty")
	}
	if len(PolicyOptionsStatements(only)) != 0 {
		t.Error("an absent line is a set statement")
	}
	// the finding says what the plan does
	_, ls := LintPolicyOptions("absent policy-options prefix-list mgmt-hosts 198.51.100.0/24\n", LayerScope)
	if HasErrors(ls) || !strings.Contains(findingTexts(ls), "the plan deletes 198.51.100.0/24 of list mgmt-hosts from each device that has it") {
		t.Errorf("note: %s", findingTexts(ls))
	}
}

func TestParsePolicyOptionsAbsentRefusals(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{"whole list", "absent policy-options prefix-list mgmt-hosts", "never a whole list"},
		{"host bits", "absent policy-options prefix-list mgmt-hosts 192.0.2.50/24", "host bits set"},
		{"no length", "absent policy-options prefix-list mgmt-hosts 192.0.2.50", "needs a prefix length"},
		{"default", "absent policy-options prefix-list mgmt-hosts 0.0.0.0/0", "matches every address"},
		{"two", "absent policy-options prefix-list mgmt-hosts 192.0.2.1/32 192.0.2.2/32", "takes one prefix"},
		{"twice", "absent policy-options prefix-list mgmt-hosts 192.0.2.1/32\nabsent policy-options prefix-list mgmt-hosts 192.0.2.1/32", "stated twice (line 1)"},
		{"no name", "absent policy-options prefix-list", "needs the name of a list"},
		{"other statement", "absent policy-options policy-statement x", "takes 'set policy-options prefix-list"},
		{"other hierarchy", "absent system services telnet", "only 'absent policy-options ...'"},
		{"quote", `absent policy-options prefix-list "m" 192.0.2.1/32`, "a quote is not accepted"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, fs := ParsePolicyOptions(c.text + "\n")
			if !HasErrors(fs) || !strings.Contains(findingTexts(fs), c.want) {
				t.Errorf("findings %q, want one with %q", findingTexts(fs), c.want)
			}
		})
	}
}

// A block that states an entry and requires it absent, or un-manages an
// entry it requires absent, contradicts itself.
func TestCheckPolicyOptionsAbsentContradictions(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{"set and absent", "set policy-options prefix-list m 192.0.2.1/32\nabsent policy-options prefix-list m 192.0.2.1/32\n", "states 192.0.2.1/32 of list m and requires it absent"},
		{"delete entry", "absent policy-options prefix-list m 192.0.2.1/32\ndelete policy-options prefix-list m 192.0.2.1/32\n", "un-manages it with a delete line"},
		{"delete list", "absent policy-options prefix-list m 192.0.2.1/32\ndelete policy-options prefix-list m\n", "un-manages it with a delete line"},
	}
	for _, layer := range []Layer{LayerScope, LayerDevice} {
		for _, c := range cases {
			_, fs := LintPolicyOptions(c.text, layer)
			if !HasErrors(fs) || !strings.Contains(findingTexts(fs), c.want) {
				t.Errorf("%s (layer %d): %q", c.name, layer, findingTexts(fs))
			}
		}
	}
	// another entry of the same list is no contradiction
	_, fs := LintPolicyOptions("set policy-options prefix-list m 192.0.2.2/32\nabsent policy-options prefix-list m 192.0.2.1/32\n", LayerScope)
	if HasErrors(fs) {
		t.Errorf("another entry: %s", findingTexts(fs))
	}
}

// The device's layer wins over the scope's, both ways, and a delete line of
// the more specific layer takes the less specific layer's absent line out.
func TestResolvePolicyOptionsAbsentLayers(t *testing.T) {
	parse := func(s string) *PolicyOptionsBlock {
		b, fs := LintPolicyOptions(s, LayerScope)
		if HasErrors(fs) {
			t.Fatalf("%q: %s", s, findingTexts(fs))
		}
		return b
	}
	scope := parse("set policy-options prefix-list m 192.0.2.1/32\nset policy-options prefix-list m 192.0.2.2/32\nabsent policy-options prefix-list m 198.51.100.0/24\n")
	cases := []struct {
		name, dev, sets, absent string
	}{
		{"no device block", "", "m 192.0.2.1/32,m 192.0.2.2/32", "m 198.51.100.0/24"},
		{"device keeps what the scope retires", "set policy-options prefix-list m 198.51.100.0/24\n", "m 192.0.2.1/32,m 192.0.2.2/32,m 198.51.100.0/24", ""},
		{"device retires what the scope states", "absent policy-options prefix-list m 192.0.2.1/32\n", "m 192.0.2.2/32", "m 198.51.100.0/24,m 192.0.2.1/32"},
		{"device retires the scope's last entry", "absent policy-options prefix-list m 192.0.2.1/32\nabsent policy-options prefix-list m 192.0.2.2/32\n", "", "m 198.51.100.0/24,m 192.0.2.1/32,m 192.0.2.2/32"},
		{"both retire one entry", "absent policy-options prefix-list m 198.51.100.0/24\n", "m 192.0.2.1/32,m 192.0.2.2/32", "m 198.51.100.0/24"},
		{"device un-manages the entry", "delete policy-options prefix-list m 198.51.100.0/24\n", "m 192.0.2.1/32,m 192.0.2.2/32", ""},
		{"device un-manages the list", "delete policy-options prefix-list m\n", "", ""},
	}
	for _, c := range cases {
		var dev *PolicyOptionsBlock
		if c.dev != "" {
			dev = parse(c.dev)
		}
		r := ResolvePolicyOptions(nil, scope, dev)
		var sets, absent []string
		for _, l := range r.Lists {
			for _, e := range l.Entries {
				sets = append(sets, l.Name+" "+e.Prefix.String())
			}
		}
		for _, a := range r.Absent {
			absent = append(absent, a.List+" "+a.Prefix.String())
		}
		if strings.Join(sets, ",") != c.sets || strings.Join(absent, ",") != c.absent {
			t.Errorf("%s: sets %q absent %q, want %q and %q", c.name, strings.Join(sets, ","), strings.Join(absent, ","), c.sets, c.absent)
		}
	}
	// the inputs are not changed by the resolution
	if len(scope.Absent) != 1 || len(scope.Lists[0].Entries) != 2 {
		t.Errorf("the scope's block was changed: %s", scope.String(false))
	}
}
