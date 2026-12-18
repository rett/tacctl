package blocks

// The examples that 'edit' opens a new block with follow the advice of
// docs/devices/junos-management-access.md: uncommented, they pass the check of
// their block, state more than one list, accept a protocol and a port beside a
// source, end the filter in a term that discards, and read the SNMP clients from
// the list the filter reads.

import (
	"strings"
	"testing"
)

// templateExample is the example of a template with its '# ' taken off: the
// lines after "Example (remove" that are statements.
func templateExample(t *testing.T, block string) string {
	t.Helper()
	var out []string
	in := false
	for _, l := range strings.Split(Template(block, LayerScope), "\n") {
		if strings.HasPrefix(l, "# Example (remove") {
			in = true
			continue
		}
		if !in {
			continue
		}
		for _, verb := range []string{"set ", "add ", "absent ", "insert "} {
			if strings.HasPrefix(l, "# "+verb) {
				out = append(out, strings.TrimPrefix(l, "# "))
			}
		}
	}
	if len(out) == 0 {
		t.Fatalf("the %s template has no example", block)
	}
	return strings.Join(out, "\n") + "\n"
}

func TestTemplateExamplesFollowTheAdvice(t *testing.T) {
	// policy-options: several lists, each for a purpose
	po := templateExample(t, BlockPolicyOptions)
	b, fs := ParsePolicyOptions(po)
	if HasErrors(fs) {
		t.Fatalf("policy-options example: %s\n%s", findingTexts(fs), po)
	}
	if len(b.ListNames()) < 3 || b.List("mgmt-hosts") == nil || b.List("snmp-pollers") == nil {
		t.Errorf("policy-options example lists %v", b.ListNames())
	}

	// firewall: protocol and port beside every source, a last term that counts,
	// logs and discards
	fw := templateExample(t, BlockFirewall)
	if _, fs := LintFirewall(fw, LayerScope); HasErrors(fs) {
		t.Fatalf("firewall example: %s\n%s", findingTexts(fs), fw)
	}
	terms := map[string][]string{}
	var order []string
	for _, l := range strings.Split(fw, "\n") {
		f := strings.Fields(l)
		if len(f) < 9 || f[0] != "set" {
			continue
		}
		if _, ok := terms[f[7]]; !ok {
			order = append(order, f[7])
		}
		terms[f[7]] = append(terms[f[7]], strings.Join(f[8:], " "))
	}
	for _, n := range order {
		all := strings.Join(terms[n], " | ")
		if strings.Contains(all, "then accept") && !strings.Contains(all, "from protocol") {
			t.Errorf("the accept term %s of the firewall example is source only: %s", n, all)
		}
	}
	last := strings.Join(terms[order[len(order)-1]], " | ")
	for _, want := range []string{"then count", "then log", "then discard"} {
		if !strings.Contains(last, want) {
			t.Errorf("the last term of the firewall example lacks %q: %s", want, last)
		}
	}
	if strings.Contains(fw, "MGMT-ACL") {
		t.Errorf("the firewall example names the management filter:\n%s", fw)
	}

	// snmp: a client list, and the one the filter reads. The names are the
	// template's placeholders (change-me-...), which say they are to be
	// replaced: no example string is one someone may keep as it is.
	sn := templateExample(t, BlockSNMP)
	if _, fs := Parse(sn); HasErrors(fs) {
		t.Fatalf("snmp example: %s\n%s", findingTexts(fs), sn)
	}
	if !strings.Contains(sn, "client-list-name snmp-pollers") || !strings.Contains(po, "prefix-list snmp-pollers") {
		t.Errorf("the snmp example does not read the list the policy-options example states:\n%s", sn)
	}
	for _, name := range []string{"change-me-community", "change-me-other-community", "change-me-traps"} {
		if !strings.Contains(sn, name) {
			t.Errorf("the snmp example lacks the placeholder %s:\n%s", name, sn)
		}
	}
	if strings.Contains(sn, "example-ro") || strings.Contains(sn, "example-other") || strings.Contains(sn, "example-traps") {
		t.Errorf("the snmp example holds a string someone may keep as it is:\n%s", sn)
	}
}
