package plan

// The poller warning (pollers.go): one rule for every Junos plan, with or
// without --blocks, for the SNMP clients of the rendering (tacctl's client
// list TACCTL-SNMP holds 192.0.2.10/32 and 198.51.100.0/24 on the synthetic
// device) and the blocks'. Nothing is held for SNMP.

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devices"
)

// snmpTerm is a term of the owner's filter Deny that accepts udp port 161
// from the list snmp-pollers.
const snmpTerm = `set firewall family inet filter Deny term snmp from source-prefix-list snmp-pollers
set firewall family inet filter Deny term snmp from protocol udp
set firewall family inet filter Deny term snmp from destination-port snmp
set firewall family inet filter Deny term snmp then accept
`

// warnedOf are the poller warnings that name the filter and the client.
func warnedOf(d Delta, filter, client string) []string {
	var out []string
	for _, w := range pollerWarned(d) {
		if strings.Contains(w, "the filter "+filter+" (applied on ") && strings.Contains(w, "udp port 161 from "+client+",") {
			out = append(out, w)
		}
	}
	return out
}

// tacctl's own poller loses the entry the filter accepts it by, or a discard
// of udp goes ahead of the term: the lines are typed (nothing is held for
// SNMP), and the plan warns once per filter and client, with and without
// --blocks.
func TestPollerWarningForAClientThePlanCutsOff(t *testing.T) {
	dev := fwDevice(t, ownerDeny+snmpTerm+"set policy-options prefix-list snmp-pollers 192.0.2.10/32\n")
	rms := []devices.Removal{poRemoval("snmp-pollers", "192.0.2.10/32")}
	udp := "set firewall family inet filter Deny term no-udp from protocol udp\nset firewall family inet filter Deny term no-udp then discard\n" +
		"insert firewall family inet filter Deny term no-udp before term snmp\n"
	for _, blocks := range []bool{false, true} {
		o := jointOpt
		o.Blocks = blocks
		d := jointPlan(t, dev, "", "", fwLists, fwLists, rms, o)
		if got := removalLines(d); len(got) != 1 {
			t.Errorf("blocks %v: the removal is not typed: %q, withheld %q", blocks, got, d.Withheld)
		}
		w := warnedOf(d, "Deny", "192.0.2.10/32")
		if len(w) != 1 || !strings.Contains(w[0], "an SNMP client of the device, and would not certainly accept it after this plan") ||
			!strings.Contains(w[0], "lo0 unit 0 family inet input") {
			t.Errorf("blocks %v: warnings %q", blocks, d.Warnings)
		}
		// the other client was not accepted by the filter before: its answer
		// does not change
		if w := warnedOf(d, "Deny", "198.51.100.0/24"); len(w) != 0 {
			t.Errorf("blocks %v: a client the filter did not accept: %q", blocks, w)
		}
		d = jointPlan(t, dev, udp, udp, fwLists, fwLists, nil, o)
		if got := lines(d, "firewall"); len(got) != 3 {
			t.Errorf("blocks %v: the discard is not typed: %q, withheld %q", blocks, got, d.Withheld)
		}
		if w := warnedOf(d, "Deny", "192.0.2.10/32"); len(w) != 1 {
			t.Errorf("blocks %v: a discard ahead of the term: %q", blocks, d.Warnings)
		}
	}
}

// A plan that touches neither the client nor the filter or its lists says
// nothing: the owner's entry added to the managers' list, and a plan with no
// line at all, of a device whose filter turns tacctl's pollers away today.
func TestPollerWarningNotWhenNothingOfItChanges(t *testing.T) {
	dev := fwDevice(t, ownerDeny)
	add := fwLists + "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n"
	for _, blocks := range []bool{false, true} {
		o := jointOpt
		o.Blocks = blocks
		if d := jointPlan(t, dev, "", "", fwLists, add, nil, o); len(pollerWarned(d)) != 0 || len(typedLines(d)) != 1 {
			t.Errorf("blocks %v: an entry added: typed %q, warnings %q", blocks, typedLines(d), d.Warnings)
		}
		if d := jointPlan(t, dev, "", "", fwLists, fwLists, nil, o); len(pollerWarned(d)) != 0 {
			t.Errorf("blocks %v: no change: %q", blocks, d.Warnings)
		}
	}
}

// A client prefix is judged whole: the filter accepts 198.51.100.0/24 (the
// list mgmt-hosts), so of the /23 only a half, and the plan warns that the
// poller may be turned away for some of its addresses.
func TestPollerWarningJudgesAPrefixWhole(t *testing.T) {
	for _, o := range []Options{fwOpt, {Scope: "lab", Device: "jsw1", From: "198.51.100.7", Blocks: true}} {
		d := pollerPlan(t, []string{"198.51.100.0/23"}, fwLists, o)
		w := warnedOf(d, "edge-in", "198.51.100.0/23")
		if len(w) != 1 || !strings.Contains(w[0], "for some or all of its addresses") {
			t.Errorf("blocks %v: a /23 half accepted: %q", o.Blocks, d.Warnings)
		}
		if w := warnedOf(pollerPlan(t, []string{"198.51.100.64/26"}, fwLists, o), "edge-in", "198.51.100.64/26"); len(w) != 0 {
			t.Errorf("blocks %v: a /26 inside the list warns: %q", o.Blocks, w)
		}
	}
}

// The clients the device lets poll: a live client with no restrict flag in
// force, an entry of a client list a live community names; never a
// restricted, deactivated or unnamed one, nor one the rendering does not have.
func TestPollersOn(t *testing.T) {
	cands := []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("192.0.2.11/32"), netip.MustParsePrefix("192.0.2.12/32"),
		netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("203.0.113.9/32")}
	stmts := statementsOf([]string{
		"set snmp community c1 clients 192.0.2.10/32",
		"set snmp community c1 clients 192.0.2.11/32 restrict",
		"set snmp community c1 clients 192.0.2.12/32",
		"deactivate snmp community c1 clients 192.0.2.12/32",
		"set snmp community c1 clients 192.0.2.13/32",
		"set snmp client-list L1 198.51.100.0/24",
		"set snmp community c2 client-list-name L1",
		"set snmp client-list L2 203.0.113.0/24",
		"set snmp community c3 clients 203.0.113.9/32",
		"deactivate snmp community c3",
	})
	got := pollersOn(stmts, cands)
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("198.51.100.0/24")}
	if !slices.Equal(got, want) {
		t.Errorf("pollers %v, want %v", got, want)
	}
}
