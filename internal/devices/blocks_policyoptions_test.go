package devices

// The scope's policy-options configuration block in the walkthrough and in
// the managed sections: its prefix list entries follow the system block as the
// live lines of a section of their own, rendered only where a block is in
// force, and Managed and the walkthrough stay one renderer.

import (
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/blocks"
)

const policyOptionsText = `# the lab's managers
set policy-options prefix-list manager-ip 192.0.2.50/32
set policy-options prefix-list manager-ip 198.51.100.0/24
set policy-options prefix-list manager-ip6 2001:db8:10::/48
`

func parsedPolicyOptions(t *testing.T, text string) *blocks.PolicyOptionsBlock {
	t.Helper()
	b, fs := blocks.LintPolicyOptions(text, blocks.LayerScope)
	if blocks.HasErrors(fs) {
		t.Fatalf("the block: %v", fs)
	}
	return blocks.ResolvePolicyOptions(nil, b, nil)
}

func policyOptionsInput(t *testing.T, profile managedProfile, v variant, text string) (Request, Data) {
	t.Helper()
	m, c := managedWorld(t)
	req, d := profile.input(m, c, v)
	if text != "" {
		d.Blocks = Blocks{Scope: profile.scope, PolicyOptions: parsedPolicyOptions(t, text)}
	}
	return req, d
}

func TestPolicyOptionsBlockInTheWalkthroughAndManaged(t *testing.T) {
	lab := managedProfiles()[0]
	for _, v := range []variant{variants[3], variants[4]} {
		req, d := policyOptionsInput(t, lab, v, policyOptionsText)
		_, plain := policyOptionsInput(t, lab, v, "")
		want := blocks.PolicyOptionsStatements(d.Blocks.PolicyOptions)
		if len(want) != 3 {
			t.Fatalf("statements: %q", want)
		}
		secs := mustManaged(t, req, d)
		noBlock := mustManaged(t, req, plain)

		var names []string
		for _, s := range secs {
			names = append(names, s.Name)
			if s.Name == "policy-options" {
				continue
			}
			if o, ok := sectionOf(noBlock, s.Name); !ok || !sectionEqual(s, o) {
				t.Errorf("%s: section %s changed", v.name, s.Name)
			}
		}
		if i := slices.Index(names, "policy-options"); i < 0 || names[i-1] != "snmp" {
			t.Errorf("%s: sections %v", v.name, names)
		}
		for _, s := range noBlock {
			if s.Name == "policy-options" {
				t.Errorf("%s: a scope with no block has a policy-options section", v.name)
			}
		}
		sec, ok := sectionOf(secs, "policy-options")
		if !ok {
			t.Fatalf("%s: no policy-options section", v.name)
		}
		if !slices.Equal(sec.Lines, want) {
			t.Errorf("%s: the lines:\n%s", v.name, strings.Join(sec.Lines, "\n"))
		}
		for i := range sec.Lines {
			if !sec.Block[i] || sec.Secret[i] {
				t.Errorf("%s: %q: Block %v Secret %v", v.name, sec.Lines[i], sec.Block[i], sec.Secret[i])
			}
		}
		text := renderText(t, req, d)
		live, commented := walkBody(t, text)
		for _, l := range sec.Lines {
			if !live[l] {
				t.Errorf("%s: %q is not a live line of the walkthrough", v.name, l)
			}
		}
		head := "The policy-options block of scope 'lab' (tacctl scope block lab juniper show policy-options): prefix list entries, added where the device lacks them (nothing is removed)."
		if !commented[head] {
			t.Errorf("%s: no comment names the block", v.name)
		}
		for _, h := range []string{"show configuration policy-options prefix-list manager-ip", "show configuration policy-options prefix-list manager-ip6"} {
			if !strings.Contains(text, h) {
				t.Errorf("%s: the verify commands lack %q", v.name, h)
			}
		}
		if strings.Index(text, "# Step 6: (optional) NETCONF") < strings.Index(text, "The policy-options block of scope 'lab'") {
			t.Errorf("%s: the block is after Step 6", v.name)
		}
		if plainText := renderText(t, req, plain); plainText == text || strings.Contains(plainText, "policy-options") {
			t.Errorf("%s: the walkthrough with no block", v.name)
		}
	}
}

// The layers: the scope's entries and the device's own, each comment naming
// the block that stated it, and the three blocks side by side.
func TestPolicyOptionsBlockLayersAndBesideTheOthers(t *testing.T) {
	lab := managedProfiles()[0]
	req, d := policyOptionsInput(t, lab, variants[3], "")
	sc, _ := blocks.ParsePolicyOptions("set policy-options prefix-list manager-ip 192.0.2.50/32\n")
	dv, _ := blocks.ParsePolicyOptions("set policy-options prefix-list manager-ip 192.0.2.51/32\n")
	d.Blocks = Blocks{Scope: "lab", Device: "jsw1", PolicyOptions: blocks.ResolvePolicyOptions(nil, sc, dv),
		ScopePolicyOptions: sc, DevicePolicyOptions: dv,
		Layers: map[string]BlockLayer{blocks.BlockPolicyOptions: LayerScopeDevice},
		System: parsedSystemBlock(t, "set system time-zone UTC\n"), SNMP: parsedBlock(t, blockText)}
	secs := mustManaged(t, req, d)
	sec, _ := sectionOf(secs, "policy-options")
	if len(sec.Lines) != 2 || len(sec.Origin) != 2 ||
		sec.Origin[0] != "scope block lab juniper policy-options" || sec.Origin[1] != "device block jsw1 policy-options" {
		t.Errorf("origins: %q %q", sec.Lines, sec.Origin)
	}
	for _, name := range []string{"snmp", "system"} {
		other, _ := sectionOf(secs, name)
		for _, l := range other.Lines {
			if strings.Contains(l, "policy-options") {
				t.Errorf("a policy-options statement in the %s section: %q", name, l)
			}
		}
	}
	text := renderText(t, req, d)
	if !strings.Contains(text, "# from scope block lab juniper policy-options") || !strings.Contains(text, "# from device block jsw1 policy-options") {
		t.Errorf("the origin comments:\n%s", text)
	}
}

// IOS has no policy-options block: a Cisco request ignores it.
func TestCiscoIgnoresThePolicyOptionsBlock(t *testing.T) {
	lab := managedProfiles()[0]
	for _, v := range variants[:3] {
		m, c := managedWorld(t)
		req, d := lab.input(m, c, v)
		want := mustManaged(t, req, d)
		wantText := renderText(t, req, d)
		d.Blocks = Blocks{Scope: "lab", PolicyOptions: parsedPolicyOptions(t, policyOptionsText)}
		if got := mustManaged(t, req, d); !slices.EqualFunc(want, got, sectionEqual) {
			t.Errorf("%s: Managed changed", v.name)
		}
		if renderText(t, req, d) != wantText {
			t.Errorf("%s: the walkthrough changed", v.name)
		}
	}
}

// A block of delete lines only renders no statement: no section.
func TestPolicyOptionsBlockOfDeleteLinesOnly(t *testing.T) {
	lab := managedProfiles()[0]
	req, d := policyOptionsInput(t, lab, variants[3], "delete policy-options prefix-list manager-ip\n")
	for _, s := range mustManaged(t, req, d) {
		if s.Name == "policy-options" {
			t.Error("a policy-options section for a block with no statement")
		}
	}
}
