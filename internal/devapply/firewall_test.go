package devapply

// The firewall block (the terms of the owner's own Junos filters) through the
// driver, on both transports: the new term lands where its insert line puts
// it, a changed terminating action is the delete of the device's and the set of
// the block's, what the device held stays, and a statement the rendering does
// not state, a delete of anything else and an insert it does not state are
// refused before a session opens.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf/plan"
	"github.com/rett/tacctl/internal/devices"
)

const (
	fwPre     = "set firewall family inet filter edge-in term "
	fwAllow   = fwPre + "allow-snmp"
	fwDelete  = "delete firewall family inet filter edge-in term icmp then accept"
	fwDiscard = fwPre + "icmp then discard"
	fwPlace   = "insert firewall family inet filter edge-in term allow-snmp before term deny-rest"
)

// fwKnobs is the fixture's configuration with a realistic filter of the
// device's own, applied on lo0 (a prefix list the new term reads included).
func fwKnobs(t *testing.T) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtureDir, "config.set"))
	if err != nil {
		t.Fatal(err)
	}
	set := strings.TrimRight(string(b), "\n") + "\n" +
		fwPre + "allow-mgmt from source-address 192.0.2.0/24\n" +
		fwPre + "allow-mgmt then accept\n" +
		fwPre + "icmp from protocol icmp\n" +
		fwPre + "icmp then accept\n" +
		fwPre + "deny-rest then discard\n" +
		"set policy-options prefix-list snmp-pollers 198.51.100.0/24\n"
	return map[string]string{"config.set": set}
}

func fwLines() []plan.Line {
	return []plan.Line{
		{Section: "firewall", Op: plan.OpSet, Text: fwAllow + " from source-prefix-list snmp-pollers"},
		{Section: "firewall", Op: plan.OpSet, Text: fwAllow + " from protocol udp"},
		{Section: "firewall", Op: plan.OpSet, Text: fwAllow + " from destination-port snmp"},
		{Section: "firewall", Op: plan.OpSet, Text: fwAllow + " then accept"},
		{Section: "firewall", Op: plan.OpInsert, Text: fwPlace},
		{Section: "firewall", Op: plan.OpDelete, Text: fwDelete},
		{Section: "firewall", Op: plan.OpSet, Text: fwDiscard},
	}
}

func fwRendering() []devices.Section {
	var lines []string
	for _, l := range fwLines() {
		if l.Op == plan.OpSet {
			lines = append(lines, l.Text)
		}
	}
	return []devices.Section{{Name: "firewall", Lines: lines, Secret: make([]bool, len(lines)), Block: boolsOf(len(lines)),
		Inserts: []devices.Insert{{Family: "inet", Filter: "edge-in", Term: "allow-snmp", Before: true, Ref: "deny-rest"}}}}
}

func boolsOf(n int) []bool {
	out := make([]bool, n)
	for i := range out {
		out[i] = true
	}
	return out
}

// fwApply is apply with the allow-list holding the firewall rendering.
func fwApply(t *testing.T, d *device, p *planner) Outcome {
	t.Helper()
	return apply(t, d, p, func(in *Input) { in.Allow.Expected = append(in.Allow.Expected, fwRendering()...) })
}

func TestBothFirewallApplied(t *testing.T) {
	t.Parallel()
	both(t, fwKnobs(t), func(t *testing.T, d *device) {
		before := d.srv.Committed()
		p := &planner{desired: fwLines()}
		o := fwApply(t, d, p)
		wantExit(t, o, ExitApplied, ResultApplied)
		if strings.Join(o.Sections, ",") != "firewall" || o.Counts != (Counts{Set: 5, Delete: 1, Insert: 1}) {
			t.Errorf("counts %+v sections %v", o.Counts, o.Sections)
		}
		after := d.srv.Committed()
		for _, want := range []string{fwAllow + " from source-prefix-list snmp-pollers", fwAllow + " then accept", fwDiscard,
			// what the device had stays
			fwPre + "allow-mgmt from source-address 192.0.2.0/24", fwPre + "icmp from protocol icmp", fwPre + "deny-rest then discard"} {
			if !strings.Contains(after, want+"\n") {
				t.Errorf("the committed configuration lacks %q:\n%s", want, after)
			}
		}
		if strings.Contains(after, fwPre+"icmp then accept\n") {
			t.Errorf("the replaced action is still there:\n%s", after)
		}
		// the new term stands before the discard that ends the filter
		if strings.Index(after, fwAllow) > strings.Index(after, fwPre+"deny-rest") || strings.Index(after, fwPre+"allow-mgmt") > strings.Index(after, fwAllow) {
			t.Errorf("the order of the terms:\n%s", after)
		}
		if before == after {
			t.Error("nothing committed")
		}
		// a second apply has nothing to do
		wantExit(t, fwApply(t, d, p), ExitNoChange, ResultNoChange)
	})
}

// Only what the rendering states may be typed, and the one delete of an
// action it replaces: the refusal comes before a session opens.
func TestBothFirewallAllowList(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]plan.Line{
		"a statement the block does not state": {Section: "firewall", Op: plan.OpSet, Text: fwAllow + " from protocol tcp"},
		"another filter":                       {Section: "firewall", Op: plan.OpSet, Text: "set firewall family inet filter other term t then accept"},
		"a delete of a term":                   {Section: "firewall", Op: plan.OpDelete, Text: "delete firewall family inet filter edge-in term icmp"},
		"a delete of a match":                  {Section: "firewall", Op: plan.OpDelete, Text: "delete firewall family inet filter edge-in term icmp from protocol icmp"},
		"a delete of the filter":               {Section: "firewall", Op: plan.OpDelete, Text: "delete firewall family inet filter edge-in"},
		"a delete of an action nothing replaces": {Section: "firewall", Op: plan.OpDelete,
			Text: "delete firewall family inet filter edge-in term allow-mgmt then accept"},
		"an insert the block does not state": {Section: "firewall", Op: plan.OpInsert, Text: "insert firewall family inet filter edge-in term icmp before term allow-mgmt"},
		"an attachment":                      {Section: "firewall", Op: plan.OpSet, Text: "set interfaces lo0 unit 0 family inet filter input edge-in"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			both(t, fwKnobs(t), func(t *testing.T, d *device) {
				before := d.srv.Committed()
				o := check(t, d, &planner{desired: desiredLines()}, func(in *Input) {
					in.Allow.Expected = append(in.Allow.Expected, fwRendering()...)
					in.Plan = func(context.Context, string, netIP) (plan.Delta, error) { return deltaOf(line), nil }
				})
				wantExit(t, o, ExitFailed, ResultFailed)
				if !strings.Contains(o.Reason, "statement outside the planner's domain") {
					t.Errorf("reason %q", o.Reason)
				}
				if indexOf(o.Log, plan.ApplyConfigureExclusive) >= 0 || d.srv.Committed() != before {
					t.Errorf("a session was opened or the device changed: %q", o.Log)
				}
			})
		})
	}
}
