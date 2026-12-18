package plan

// Every statement of the snmp, system, policy-options and firewall sections
// that is not typed for a reason is in Delta.Held as well as in
// Delta.Withheld: the line, the summary and the JSON of an apply read Held
// alone, so one that is only in Withheld is reported as a bare "no change".

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devices"
)

// heldStems are the statements of the groups, without their verb.
func heldStems(d Delta) []string {
	var out []string
	for _, h := range d.Held {
		for _, s := range h.Statements {
			_, rest, _ := strings.Cut(s, " ")
			out = append(out, rest)
		}
	}
	return out
}

// everyWithheldIsHeld fails for a Withheld entry no group names, and for a
// group that names one of the strings.
func everyWithheldIsHeld(t *testing.T, name string, d Delta, secrets ...string) {
	t.Helper()
	if len(d.Withheld) == 0 {
		t.Errorf("%s: nothing is withheld, the case shows nothing", name)
	}
	stems := heldStems(d)
	for _, w := range d.Withheld {
		if !slices.ContainsFunc(stems, func(s string) bool { return strings.HasSuffix(w, s) }) {
			t.Errorf("%s: withheld and in no group: %q\ngroups: %+v", name, w, d.Held)
		}
	}
	for _, h := range d.Held {
		if h.Subject == "" || h.Why == "" || strings.Contains(h.Why, "not typed") {
			t.Errorf("%s: a group with no subject or reason, or one that says 'not typed' twice: %+v", name, h)
		}
		for _, s := range secrets {
			if strings.Contains(h.Subject+h.Why+strings.Join(h.Statements, " "), s) {
				t.Errorf("%s: a group shows the string %q: %+v", name, s, h)
			}
		}
	}
}

func TestEveryWithheldStatementIsHeld(t *testing.T) {
	strs := []string{"open-example", "list-example", "restrict-example", "other-example", "nms-ro"}
	for _, c := range []struct {
		name string
		mut  func(c *JunosConfig)
	}{
		{"open, client list, other flag", nil},
		{"a deactivated community", func(c *JunosConfig) { c.Add("deactivate snmp community other-example") }},
		{"snmp deactivated", func(c *JunosConfig) { c.Add("deactivate snmp") }},
	} {
		everyWithheldIsHeld(t, c.name, addPlan(t, c.mut, Options{}), strs...)
	}

	// the snmp section read masked, and a community a group supplies
	one := devices.Section{Name: devconf.SectionSNMP, Lines: []string{"set snmp community example-ro clients 198.51.100.7/32"},
		Secret: []bool{true}, Block: []bool{true}, Added: []bool{true}}
	cur, err := devconf.Extract("juniper", absBase+snmpTwo, one)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := devconf.Extract("juniper", absBase, one)
	if err != nil {
		t.Fatal(err)
	}
	everyWithheldIsHeld(t, "a group", absPlanFrom(t, cur, plain, Options{}, one), "example-ro")
	cur.SecretsVisible = false
	everyWithheldIsHeld(t, "masked", absPlanFrom(t, cur, cur, Options{}, one), "example-ro")

	// an entry of a list the device holds deactivated
	lists := poRendering([]string{"pollers 192.0.2.60/32", "pollers 192.0.2.1/32"})
	for _, off := range []string{"", " prefix-list pollers", " prefix-list pollers 192.0.2.60/32"} {
		d := absPlan(t, "set policy-options prefix-list pollers 192.0.2.60/32\ndeactivate policy-options"+off+"\n", Options{}, lists)
		everyWithheldIsHeld(t, "deactivate policy-options"+off, d)
		if len(d.Held) != 1 || d.Held[0].Subject != "the prefix list pollers" {
			t.Errorf("deactivate policy-options%s: %+v", off, d.Held)
		}
	}

	// what the login's class cannot see, a removal included
	ro := &Class{Name: "RO-CLASS", Permissions: []string{"view", "view-configuration"}}
	msg := devices.Section{Name: devconf.SectionSystem, Lines: []string{`set system login announcement "Example"`}, Secret: []bool{false}, Block: []bool{true}}
	d := absPlan(t, snmpTwo, Options{Class: ro}, snmpRendering(snmpRem("example-ro", "192.0.2.11/32")), lists, msg)
	everyWithheldIsHeld(t, "a class", d, "example-ro")
	for _, want := range []string{"the snmp section", "the policy-options section", "the system section"} {
		if !slices.ContainsFunc(d.Held, func(h Held) bool {
			return h.Subject == want && strings.Contains(h.Why, "not visible to class RO-CLASS")
		}) {
			t.Errorf("no group of %s: %+v", want, d.Held)
		}
	}
	if !slices.ContainsFunc(d.Held, func(h Held) bool {
		return slices.ContainsFunc(h.Statements, func(s string) bool { return strings.HasPrefix(s, "delete snmp community ") })
	}) {
		t.Errorf("the removal is not named as a delete: %+v", d.Held)
	}
}

// The code itself: wherever the planner of these sections appends to the
// withheld list, the same block of statements adds to the groups. A new reason
// that forgets it fails here whether or not a case above reaches it.
func TestEveryWithheldAppendHasItsHeld(t *testing.T) {
	// what is not of these sections: the IOS planner, the NETCONF service, and
	// the merge of a section's output, which copies both lists
	exempt := []string{"ios.go", "netconf.go", "plan.go"}
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	assigns := func(list []ast.Stmt, field string) bool {
		found := false
		for _, s := range list {
			ast.Inspect(s, func(n ast.Node) bool {
				if as, ok := n.(*ast.AssignStmt); ok {
					for _, l := range as.Lhs {
						if sel, ok := l.(*ast.SelectorExpr); ok && strings.EqualFold(sel.Sel.Name, field) {
							found = true
						}
					}
				}
				return true
			})
		}
		return found
	}
	seen := 0
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") || slices.Contains(exempt, e.Name()) {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			var list []ast.Stmt
			switch b := n.(type) {
			case *ast.BlockStmt:
				list = b.List
			case *ast.CaseClause:
				list = b.Body
			default:
				return true
			}
			for _, s := range list {
				as, ok := s.(*ast.AssignStmt)
				if !ok || !assigns([]ast.Stmt{as}, "withheld") {
					continue
				}
				seen++
				if !assigns(list, "held") {
					t.Errorf("%s: a statement is withheld and the same block adds nothing to held: add it with addHeld (subject, reason, statement)", fset.Position(as.Pos()))
				}
			}
			return true
		})
	}
	if seen < 6 {
		t.Errorf("only %d places withhold a statement: the test does not see them any more", seen)
	}
}
