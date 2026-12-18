package devices

// The scope's firewall configuration block in the walkthrough and in the
// managed sections: its statements follow the policy-options lines as the live
// lines of a section of their own, rendered only where a block is in force,
// with the places its terms go to beside them, and a filter tacctl renders
// itself is refused.

import (
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/blocks"
)

const firewallText = `set firewall family inet filter edge-in term allow-mgmt from source-prefix-list mgmt-hosts
set firewall family inet filter edge-in term allow-mgmt then accept
insert firewall family inet filter edge-in term allow-mgmt before term deny-rest
set firewall family inet filter edge-in term allow-snmp from source-prefix-list snmp-pollers
set firewall family inet filter edge-in term allow-snmp from protocol udp
set firewall family inet filter edge-in term allow-snmp from destination-port snmp
set firewall family inet filter edge-in term allow-snmp then accept
insert firewall family inet filter edge-in term allow-snmp after term allow-mgmt
`

func parsedFirewall(t *testing.T, text string) *blocks.FirewallBlock {
	t.Helper()
	b, fs := blocks.LintFirewall(text, blocks.LayerScope)
	if blocks.HasErrors(fs) {
		t.Fatalf("the block: %v", fs)
	}
	return blocks.ResolveFirewall(nil, b, nil)
}

func firewallInput(t *testing.T, profile managedProfile, v variant, text string) (Request, Data) {
	t.Helper()
	m, c := managedWorld(t)
	req, d := profile.input(m, c, v)
	if text != "" {
		d.Blocks = Blocks{Scope: profile.scope, Firewall: parsedFirewall(t, text)}
	}
	return req, d
}

func TestFirewallBlockInTheWalkthroughAndManaged(t *testing.T) {
	lab := managedProfiles()[0]
	for _, v := range []variant{variants[3], variants[4]} {
		req, d := firewallInput(t, lab, v, firewallText)
		_, plain := firewallInput(t, lab, v, "")
		want := blocks.FirewallStatements(d.Blocks.Firewall)
		if len(want) != 6 {
			t.Fatalf("statements: %q", want)
		}
		secs := mustManaged(t, req, d)
		noBlock := mustManaged(t, req, plain)
		for _, s := range secs {
			if s.Name == "firewall" {
				continue
			}
			if o, ok := sectionOf(noBlock, s.Name); !ok || !sectionEqual(s, o) {
				t.Errorf("%s: section %s changed", v.name, s.Name)
			}
		}
		for _, s := range noBlock {
			if s.Name == "firewall" {
				t.Errorf("%s: a scope with no block has a firewall section", v.name)
			}
		}
		sec, ok := sectionOf(secs, "firewall")
		if !ok {
			t.Fatalf("%s: no firewall section", v.name)
		}
		if !slices.Equal(sec.Lines, want) {
			t.Errorf("%s: the lines:\n%s", v.name, strings.Join(sec.Lines, "\n"))
		}
		for i := range sec.Lines {
			if !sec.Block[i] || sec.Secret[i] {
				t.Errorf("%s: %q: Block %v Secret %v", v.name, sec.Lines[i], sec.Block[i], sec.Secret[i])
			}
		}
		if len(sec.Inserts) != 2 || sec.Inserts[0].Text() != "insert firewall family inet filter edge-in term allow-mgmt before term deny-rest" ||
			sec.Inserts[1].Text() != "insert firewall family inet filter edge-in term allow-snmp after term allow-mgmt" {
			t.Errorf("%s: inserts %+v", v.name, sec.Inserts)
		}
		for _, line := range sec.Lines {
			if strings.HasPrefix(line, "insert ") {
				t.Errorf("%s: an insert line among the statements", v.name)
			}
		}
		text := renderText(t, req, d)
		live, commented := walkBody(t, text)
		for _, l := range sec.Lines {
			if !live[l] {
				t.Errorf("%s: %q is not a live line of the walkthrough", v.name, l)
			}
		}
		for _, i := range sec.Inserts {
			if !live[i.Text()] {
				t.Errorf("%s: %q is not a live line of the walkthrough", v.name, i.Text())
			}
		}
		head := "The firewall block of scope 'lab' (tacctl scope block lab juniper show firewall): the terms of filters that are not tacctl's, added where the device lacks them (nothing is removed, and no filter is attached)."
		if !commented[head] {
			t.Errorf("%s: no comment names the block", v.name)
		}
		if !strings.Contains(text, "show configuration firewall family inet filter edge-in") {
			t.Errorf("%s: the verify commands lack the filter", v.name)
		}
		if plainText := renderText(t, req, plain); plainText == text || strings.Contains(plainText, "edge-in") {
			t.Errorf("%s: the walkthrough with no block", v.name)
		}
	}
}

// The two layers: each statement's comment names the block that stated it.
func TestFirewallBlockLayers(t *testing.T) {
	lab := managedProfiles()[0]
	req, d := firewallInput(t, lab, variants[3], "")
	sc, _ := blocks.ParseFirewall("set firewall family inet filter F term a from protocol tcp\nset firewall family inet filter F term a then accept\n")
	dv, _ := blocks.ParseFirewall("set firewall family inet filter F term a from destination-port ssh\n")
	d.Blocks = Blocks{Scope: "lab", Device: "jsw1", Firewall: blocks.ResolveFirewall(nil, sc, dv),
		ScopeFirewall: sc, DeviceFirewall: dv, Layers: map[string]BlockLayer{blocks.BlockFirewall: LayerScopeDevice}}
	sec, _ := sectionOf(mustManaged(t, req, d), "firewall")
	if len(sec.Lines) != 3 || sec.Origin == nil {
		t.Fatalf("section: %+v", sec)
	}
	want := []string{"scope block lab juniper firewall", "device block jsw1 firewall", "scope block lab juniper firewall"}
	if !slices.Equal(sec.Origin, want) {
		t.Errorf("origins %q, want %q", sec.Origin, want)
	}
	if text := renderText(t, req, d); !strings.Contains(text, "# from device block jsw1 firewall") {
		t.Errorf("the walkthrough does not say where the device's own statement is from")
	}
}

// A filter the management ACL renders is tacctl's: the block's statements of it
// are left out of the rendering, with the names the rendering has, whatever
// they are, and the block's other filters stay. The rendering is not refused: a
// store that already has such a block must not make every device of the scope
// unpullable.
func TestFirewallBlockLeavesOutTheManagementFilter(t *testing.T) {
	lab := managedProfiles()[0]
	req, d := firewallInput(t, lab, variants[3], "")
	secs := mustManaged(t, req, d)
	mgmt, ok := sectionOf(secs, "mgmt-acl")
	if !ok {
		t.Skip("the profile renders no management filter")
	}
	name := ""
	for _, l := range mgmt.Lines {
		if f := strings.Fields(l); len(f) >= 6 && f[1] == "firewall" {
			name = f[5]
		}
	}
	if name == "" {
		t.Fatalf("no filter name in %q", mgmt.Lines)
	}
	own := "set firewall family inet filter other-" + name + " term t from protocol tcp\nset firewall family inet filter other-" + name + " term t then accept\n"
	clash := "set firewall family inet filter " + name + " term t from protocol tcp\nset firewall family inet filter " + name + " term t then accept\n"
	block := parsedFirewall(t, clash+own)
	d.Blocks = Blocks{Scope: "lab", Firewall: block, ScopeFirewall: block}
	if got := FirewallClash(req, d); !slices.Equal(got, []string{name}) {
		t.Errorf("FirewallClash = %q, want [%s]", got, name)
	}
	secs, err := Managed(req, d)
	if err != nil {
		t.Fatalf("a block that names the management filter makes the rendering fail: %v", err)
	}
	fw, _ := sectionOf(secs, "firewall")
	if len(fw.Lines) != 2 || strings.Contains(strings.Join(fw.Lines, "\n"), "filter "+name+" ") || !strings.Contains(strings.Join(fw.Lines, "\n"), "other-"+name) {
		t.Errorf("the firewall section holds the management filter's terms, or lacks the block's other filter: %q", fw.Lines)
	}
	if m2, _ := sectionOf(secs, "mgmt-acl"); !slices.Equal(m2.Lines, mgmt.Lines) {
		t.Errorf("the management filter changed: %q, want %q", m2.Lines, mgmt.Lines)
	}
	if text := renderText(t, req, d); !strings.Contains(text, "left out of the plan") || strings.Contains(text, "filter "+name+" term t from protocol tcp") {
		t.Errorf("the walkthrough does not leave the filter out and say so")
	}
	// a block with nothing else has no firewall section at all
	only := parsedFirewall(t, clash)
	d.Blocks = Blocks{Scope: "lab", Firewall: only, ScopeFirewall: only}
	secs, err = Managed(req, d)
	if _, ok := sectionOf(secs, "firewall"); err != nil || ok {
		t.Errorf("a block of the management filter alone: err %v, firewall section %v", err, ok)
	}
	// any other name is the owner's own
	other := parsedFirewall(t, own)
	d.Blocks = Blocks{Scope: "lab", Firewall: other, ScopeFirewall: other}
	if got := FirewallClash(req, d); len(got) != 0 {
		t.Errorf("another name clashes: %q", got)
	}
	if _, err := Managed(req, d); err != nil {
		t.Errorf("another name: %v", err)
	}
}
