package blocks

import (
	"math/rand"
	"slices"
	"strings"
	"testing"
)

// The insert lines say places, in any order: every set of places that can hold
// together is taken, and every one holds in the order of the statements.
func TestFirewallOrderIsThePlacesWhateverTheOrderOfTheLines(t *testing.T) {
	const pre = "firewall family inet filter F term "
	for _, ins := range [][]string{
		{"n1 before term end", "n2 before term n1", "n3 after term n2", "n4 after term n1", "n5 before term n3"},
		{"a before term b", "b after term a", "c after term b"}, // a ring that holds
		{"x after term elsewhere", "y before term x"},
	} {
		r := rand.New(rand.NewSource(3))
		for range 50 {
			text := ""
			for _, i := range r.Perm(len(ins)) {
				text += "set " + pre + strings.Fields(ins[i])[0] + " then accept\n"
			}
			for _, i := range r.Perm(len(ins)) {
				text += "insert " + pre + ins[i] + "\n"
			}
			b, fs := LintFirewall(text, LayerScope)
			if HasErrors(fs) {
				t.Fatalf("refused: %s\n%s", findingTexts(fs), text)
			}
			order, _ := FirewallOrder(b.Filter("inet", "F"))
			if len(order) != len(ins) {
				t.Fatalf("order %v of\n%s", order, text)
			}
			for _, s := range ins {
				w := strings.Fields(s)
				at, ref := slices.Index(order, w[0]), slices.Index(order, w[3])
				if ref >= 0 && (w[1] == "before") != (at < ref) {
					t.Errorf("%s does not hold in %v of\n%s", s, order, text)
				}
			}
			st := FirewallStatements(b)
			if !strings.Contains(st[0], " term "+order[0]+" ") || !strings.Contains(st[len(st)-1], " term "+order[len(order)-1]+" ") {
				t.Errorf("the statements %q are not in the order %v", st, order)
			}
		}
	}
	for _, text := range []string{
		"a before term b|b before term a",
		"a after term b|b after term c|c after term a",
	} {
		lines := ""
		for _, s := range strings.Split(text, "|") {
			lines += "set " + pre + strings.Fields(s)[0] + " then accept\ninsert " + pre + s + "\n"
		}
		if _, fs := LintFirewall(lines, LayerScope); !strings.Contains(findingTexts(fs), "go round") {
			t.Errorf("%s: %s", text, findingTexts(fs))
		}
	}
}

// The whole range is a match Junos takes in a term ('from source-address
// 0.0.0.0/0' beside an 'except'); in a prefix list it is refused, since a list
// is read by filters the block does not show.
func TestFirewallTakesTheWholeRangeInATerm(t *testing.T) {
	for _, l := range []string{
		"set firewall family inet filter F term T from source-address 0.0.0.0/0",
		"set firewall family inet filter F term T from address 0.0.0.0/0 except",
		"set firewall family inet6 filter F term T from destination-address ::/0",
	} {
		if b, fs := ParseFirewall(l + "\n"); HasErrors(fs) || len(FirewallStatements(b)) != 1 || FirewallStatements(b)[0] != l {
			t.Errorf("%q: %s", l, findingTexts(fs))
		}
	}
	if _, fs := ParsePolicyOptions("set policy-options prefix-list mgmt-hosts 0.0.0.0/0\n"); !HasErrors(fs) {
		t.Error("a prefix list takes the whole range")
	}
}
