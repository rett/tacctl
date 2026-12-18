package plan

// Two things a set line of a firewall term cannot do on a device that already
// holds the term: take the 'except' flag off a match (the same address with the
// other sense) and go beside a three-color policer. The plan holds the line
// back, with the reason, and types nothing for it.

import (
	"strings"
	"testing"
)

// The block states 'source-address X' and the device's term has 'X except':
// a set of the same match does not take the flag off (the model of a device
// says it changes nothing, and the proof of an apply would not find the
// statement), so the plan types no line for it and says why. The other way
// round, the block's 'except' is typed (it puts the flag on the device's
// entry), and a term whose match is the same on both sides is not touched.
func TestFirewallPlanHoldsAMatchTheDeviceHasWithExcept(t *testing.T) {
	const pre = "set firewall family inet filter edge-in term icmp "
	device := fwDevice(t, fwReal+pre+"from source-address 192.0.2.0/24 except\n"+fwLo0)
	d := fwPlan(t, device, pre+"from source-address 192.0.2.0/24\n", fwOpt)
	if got := lines(d, "firewall"); len(got) != 0 {
		t.Errorf("a line is typed for a match whose set changes nothing: %q", got)
	}
	want := "the term icmp of the firewall filter edge-in (inet) has 'from source-address 192.0.2.0/24 except' on the device, and a set of the same match without 'except' does not take the flag off (it changes nothing)"
	if !fwHas(d.Withheld, want) {
		t.Errorf("withheld %q lacks %q", d.Withheld, want)
	}
	if !strings.Contains(strings.Join(d.Withheld, "\n"), pre+"from source-address 192.0.2.0/24") {
		t.Errorf("the held line is not named: %q", d.Withheld)
	}

	// the block states the flag, the device does not: typed
	device = fwDevice(t, fwReal+pre+"from source-address 192.0.2.0/24\n"+fwLo0)
	d = fwPlan(t, device, pre+"from source-address 192.0.2.0/24 except\n", fwOpt)
	if got := lines(d, "firewall"); len(got) != 1 || got[0] != pre+"from source-address 192.0.2.0/24 except" {
		t.Errorf("the block's except is not typed: %q (withheld %q)", got, d.Withheld)
	}

	// the same on both sides: nothing to do, nothing held
	device = fwDevice(t, fwReal+pre+"from source-address 192.0.2.0/24 except\n"+fwLo0)
	d = fwPlan(t, device, pre+"from source-address 192.0.2.0/24 except\n", fwOpt)
	if got := lines(d, "firewall"); len(got) != 0 || len(d.Withheld) != 0 {
		t.Errorf("the same match: lines %q withheld %q", got, d.Withheld)
	}
}

// A policer the block states beside the device's three-color policer is held
// back: a term takes one policer action, so it would go beside the device's or
// over it (on a vMX with Junos 14.1R1.10 in a lab a three-color-policer
// replaced a policer; the plan stays conservative and says so). A term with a
// plain policer is replaced as before.
func TestFirewallPlanHoldsAPolicerBesideAThreeColorPolicer(t *testing.T) {
	const pre = "set firewall family inet filter edge-in term icmp then "
	const pol = "set firewall policer slow if-exceeding bandwidth-limit 1m\nset firewall policer slow then discard\n"
	device := fwDevice(t, fwReal+pre+"three-color-policer single-rate tc1\n"+fwLo0+pol)
	d := fwPlan(t, device, pre+"policer slow\n", fwOpt)
	if got := lines(d, "firewall"); len(got) != 0 {
		t.Errorf("a policer is typed beside a three-color policer: %q", got)
	}
	want := "has 'three-color-policer single-rate tc1' on the device, and the block's 'policer slow' does not go beside it or over it (a term holds one policer action)"
	if !fwHas(d.Withheld, want) {
		t.Errorf("withheld %q lacks %q", d.Withheld, want)
	}
	if fwHas(d.Warnings, "replaces it") {
		t.Errorf("the plan says it replaces the three-color policer: %q", d.Warnings)
	}
	kept := false
	for _, k := range d.Kept {
		kept = kept || k.Text == pre+"three-color-policer single-rate tc1"
	}
	if !kept {
		t.Errorf("the device's three-color policer is not kept: %+v", d.Kept)
	}
}
