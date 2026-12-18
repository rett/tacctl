package devices

// The absent lines of the Junos policy-options and snmp blocks in the managed
// sections (D337): a section holds the entries the block requires absent as
// removals beside its lines, with the block that states each, and the
// walkthrough states nothing of them.

import (
	"strings"
	"testing"
)

const policyAbsentText = `set policy-options prefix-list mgmt-hosts 192.0.2.50/32
absent policy-options prefix-list mgmt-hosts 192.0.2.51/32
absent policy-options prefix-list snmp-pollers 203.0.113.9/32
`

func TestPolicyOptionsRemovalsAreInTheManagedSection(t *testing.T) {
	lab := managedProfiles()[0]
	for _, v := range []variant{variants[3], variants[4]} {
		req, d := policyOptionsInput(t, lab, v, policyAbsentText)
		sec, ok := sectionOf(mustManaged(t, req, d), "policy-options")
		if !ok {
			t.Fatalf("%s: no policy-options section", v.name)
		}
		if len(sec.Lines) != 1 || len(sec.Removals) != 2 {
			t.Fatalf("%s: %d lines, %d removals", v.name, len(sec.Lines), len(sec.Removals))
		}
		r := sec.Removals[0]
		if r.Text() != "policy-options prefix-list mgmt-hosts 192.0.2.51/32" || r.Secret {
			t.Errorf("%s: removal %+v", v.name, r)
		}
		for _, l := range sec.Lines {
			if strings.Contains(l, "192.0.2.51") {
				t.Errorf("%s: the walkthrough's line states the removed entry: %q", v.name, l)
			}
		}
	}
}

func TestPolicyOptionsOnlyRemovalsHaveASection(t *testing.T) {
	lab := managedProfiles()[0]
	req, d := policyOptionsInput(t, lab, variants[3], "absent policy-options prefix-list mgmt-hosts 192.0.2.51/32\n")
	sec, ok := sectionOf(mustManaged(t, req, d), "policy-options")
	if !ok || len(sec.Lines) != 0 || len(sec.Removals) != 1 {
		t.Fatalf("a block with only an absent line: %v %+v", ok, sec)
	}
}

func TestSNMPRemovalsKeepTheStringAsASecret(t *testing.T) {
	lab := managedProfiles()[0]
	text := "set snmp community nms-ro clients 192.0.2.50/32\nabsent snmp community nms-ro clients 192.0.2.51/32\n" +
		"absent snmp community other-ro clients 198.51.100.0/24\n"
	for _, v := range []variant{variants[3], variants[4]} {
		req, d := juniperInput(t, lab, v, text)
		sec, ok := sectionOf(mustManaged(t, req, d), "snmp")
		if !ok || len(sec.Removals) != 2 {
			t.Fatalf("%s: %v %+v", v.name, ok, sec.Removals)
		}
		for _, r := range sec.Removals {
			if !r.Secret || len(r.Words) != 5 || r.Words[0] != "snmp" || r.Words[3] != "clients" {
				t.Errorf("%s: removal %+v", v.name, r)
			}
		}
		// the walkthrough text holds neither the strings nor the removed clients
		out := renderText(t, req, d)
		for _, s := range []string{"other-ro", "192.0.2.51"} {
			if strings.Contains(out, s) {
				t.Errorf("%s: the walkthrough holds %q", v.name, s)
			}
		}
	}
}
