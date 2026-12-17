package devapply

// The policy-options block (Junos prefix lists, add-only) through the driver,
// on both transports: the entries are typed under the allow-list, what landed
// is the delta's, the entries of the device's own and its other lists stay, a
// statement the rendering does not state or a delete is refused before a
// session opens, and two devices that hold different entries and lack the
// same one have one shape.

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
	poEntry = "set policy-options prefix-list mgmt-hosts 192.0.2.50/32"
	poNew   = "set policy-options prefix-list snmp-pollers 2001:db8:a::/48"
)

// poKnobs is the fixture's configuration with prefix lists of the device's
// own added: the config.set knob replaces it.
func poKnobs(t *testing.T, own ...string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtureDir, "config.set"))
	if err != nil {
		t.Fatal(err)
	}
	set := strings.TrimRight(string(b), "\n") + "\n" +
		"set policy-options prefix-list voice-nets 203.0.113.0/24\n" +
		"set policy-options policy-statement lab-export term 1 then accept\n"
	for _, l := range own {
		set += l + "\n"
	}
	return map[string]string{"config.set": set}
}

func poLines() []plan.Line {
	return []plan.Line{
		{Section: "policy-options", Op: plan.OpSet, Text: poEntry},
		{Section: "policy-options", Op: plan.OpSet, Text: poNew},
	}
}

func poRendering() []devices.Section {
	return []devices.Section{{Name: "policy-options", Lines: []string{poEntry, poNew}, Secret: []bool{false, false}, Block: []bool{true, true}}}
}

// poApply is apply with the allow-list holding the policy-options rendering.
func poApply(t *testing.T, d *device, p *planner) Outcome {
	t.Helper()
	return apply(t, d, p, func(in *Input) { in.Allow.Expected = append(in.Allow.Expected, poRendering()...) })
}

func TestBothPolicyOptionsApplied(t *testing.T) {
	t.Parallel()
	both(t, poKnobs(t, "set policy-options prefix-list mgmt-hosts 203.0.113.9/32"), func(t *testing.T, d *device) {
		before := d.srv.Committed()
		p := &planner{desired: poLines()}
		o := poApply(t, d, p)
		wantExit(t, o, ExitApplied, ResultApplied)
		if o.Counts != (Counts{Set: 2}) || strings.Join(o.Sections, ",") != "policy-options" {
			t.Errorf("counts %+v sections %v", o.Counts, o.Sections)
		}
		after := d.srv.Committed()
		for _, want := range []string{poEntry, poNew,
			// what the device had stays
			"set policy-options prefix-list mgmt-hosts 203.0.113.9/32", "set policy-options prefix-list voice-nets 203.0.113.0/24",
			"set policy-options policy-statement lab-export term 1 then accept"} {
			if !strings.Contains(after, want+"\n") {
				t.Errorf("the committed configuration lacks %q:\n%s", want, after)
			}
		}
		if before == after {
			t.Error("nothing committed")
		}
		// the landed compare and the read-back were run
		for _, w := range []string{plan.ApplyLandedCompare} {
			if indexOf(o.VerifyLog, w) < 0 {
				t.Errorf("the verification did not run %q: %q", w, o.VerifyLog)
			}
		}
		// a second apply has nothing to do
		wantExit(t, poApply(t, d, p), ExitNoChange, ResultNoChange)
	})
}

// Only what the rendering states may be typed, and never a delete: the
// refusal comes before a session opens.
func TestBothPolicyOptionsAllowList(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]plan.Line{
		"an entry the block does not state": {Section: "policy-options", Op: plan.OpSet, Text: "set policy-options prefix-list mgmt-hosts 203.0.113.77/32"},
		"another list":                      {Section: "policy-options", Op: plan.OpSet, Text: "set policy-options prefix-list voice-nets 192.0.2.50/32"},
		"a delete of an entry":              {Section: "policy-options", Op: plan.OpDelete, Text: "delete policy-options prefix-list mgmt-hosts 203.0.113.9/32"},
		"a delete of a list":                {Section: "policy-options", Op: plan.OpDelete, Text: "delete policy-options prefix-list voice-nets"},
		"another statement":                 {Section: "policy-options", Op: plan.OpSet, Text: "set policy-options policy-statement lab-export term 2 then reject"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			both(t, poKnobs(t, "set policy-options prefix-list mgmt-hosts 203.0.113.9/32"), func(t *testing.T, d *device) {
				before := d.srv.Committed()
				o := check(t, d, &planner{desired: desiredLines()}, func(in *Input) {
					in.Allow.Expected = append(in.Allow.Expected, poRendering()...)
					in.Plan = func(context.Context, string, netIP) (plan.Delta, error) { return deltaOf(line), nil }
				})
				wantExit(t, o, ExitFailed, ResultFailed)
				if !strings.Contains(o.Reason, "statement outside the planner's domain") {
					t.Errorf("reason %q", o.Reason)
				}
				if indexOf(o.Log, plan.ApplyConfigureExclusive) >= 0 || d.srv.Committed() != before {
					t.Errorf("a session was opened or the device changed: %q", o.Log)
				}
				for _, l := range o.Log {
					if strings.HasPrefix(l, "set ") || strings.HasPrefix(l, "delete ") {
						t.Errorf("a statement was sent: %q", l)
					}
				}
			})
		})
	}
}

// Two devices that hold different entries of the list and lack the same one
// have the same shape (the entries are the change, not a per-device value),
// so what one confirmed the other applies under --confirmed.
func TestBothPolicyOptionsOneShape(t *testing.T) {
	t.Parallel()
	for _, netconf := range []bool{false, true} {
		name := "cli"
		if netconf {
			name = "netconf"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newDevice(t, poKnobs(t, "set policy-options prefix-list mgmt-hosts 203.0.113.9/32"))
			b := newDevice(t, poKnobs(t, "set policy-options prefix-list mgmt-hosts 203.0.113.21/32", "set policy-options prefix-list mgmt-hosts 203.0.113.22/32",
				"set policy-options prefix-list lab-other 192.0.2.0/24"))
			store := t.TempDir()
			var shapes []string
			for _, d := range []*device{a, b} {
				d.netconf = netconf
				d.state = store
				// the shape comes from the plan of the device's own read: the
				// stand-in planner gives the same two lines for both
				o := poApply(t, d, &planner{desired: poLines()})
				wantExit(t, o, ExitApplied, ResultApplied)
				if o.Shape == "" {
					t.Fatalf("no shape: %+v", o)
				}
				shapes = append(shapes, o.Shape)
			}
			if shapes[0] != shapes[1] {
				t.Errorf("shapes %s and %s", shapes[0], shapes[1])
			}
			ok, err := OpenShapes(store).Confirmed(shapes[0])
			if err != nil || !ok {
				t.Errorf("the shape is not confirmed: %v %v", ok, err)
			}
			m, err := OpenShapes(store).Load()
			if err != nil || len(m[shapes[0]].Confirmed) != 2 {
				t.Errorf("the store: %+v %v", m, err)
			}
			for _, l := range m[shapes[0]].Lines {
				if strings.Contains(l, "203.0.113") || strings.Contains(l, "lab-other") {
					t.Errorf("the shape holds a statement of a device's own: %q", l)
				}
			}
		})
	}
}

// A block of several lists: each is typed on its own, the lists and the
// entries the device has stay, and a list the rendering does not name is
// neither typed nor touched, on both transports.
func TestBothPolicyOptionsSeveralLists(t *testing.T) {
	t.Parallel()
	const (
		pollers = "set policy-options prefix-list snmp-pollers 198.51.100.0/24"
		backup  = "set policy-options prefix-list backup-srv 2001:db8:20::/48"
		second  = "set policy-options prefix-list mgmt-hosts 192.0.2.51/32"
	)
	own := poKnobs(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32", "set policy-options prefix-list lab-own 192.0.2.0/24")
	rendering := []devices.Section{{Name: "policy-options", Lines: []string{poEntry, second, pollers, backup, "set policy-options prefix-list voice-nets 203.0.113.0/24"},
		Secret: []bool{false, false, false, false, false}, Block: []bool{true, true, true, true, true}}}
	lines := []plan.Line{
		{Section: "policy-options", Op: plan.OpSet, Text: second},
		{Section: "policy-options", Op: plan.OpSet, Text: pollers},
		{Section: "policy-options", Op: plan.OpSet, Text: backup},
	}
	both(t, own, func(t *testing.T, d *device) {
		o := apply(t, d, &planner{desired: lines}, func(in *Input) { in.Allow.Expected = append(in.Allow.Expected, rendering...) })
		wantExit(t, o, ExitApplied, ResultApplied)
		if o.Counts != (Counts{Set: 3}) {
			t.Errorf("counts %+v", o.Counts)
		}
		after := d.srv.Committed()
		for _, want := range []string{poEntry, second, pollers, backup,
			"set policy-options prefix-list lab-own 192.0.2.0/24", "set policy-options prefix-list voice-nets 203.0.113.0/24"} {
			if !strings.Contains(after, want+"\n") {
				t.Errorf("the committed configuration lacks %q:\n%s", want, after)
			}
		}
		// a list the rendering does not name is refused whole, before a session
		before := d.srv.Committed()
		o = check(t, d, &planner{desired: desiredLines()}, func(in *Input) {
			in.Allow.Expected = append(in.Allow.Expected, rendering[0])
			in.Allow.Expected[len(in.Allow.Expected)-1].Lines = []string{poEntry}
			in.Allow.Expected[len(in.Allow.Expected)-1].Secret = []bool{false}
			in.Allow.Expected[len(in.Allow.Expected)-1].Block = []bool{true}
			in.Plan = func(context.Context, string, netIP) (plan.Delta, error) {
				return deltaOf(plan.Line{Section: "policy-options", Op: plan.OpSet, Text: backup}), nil
			}
		})
		wantExit(t, o, ExitFailed, ResultFailed)
		if d.srv.Committed() != before || indexOf(o.Log, plan.ApplyConfigureExclusive) >= 0 {
			t.Errorf("a session was opened or the device changed: %q", o.Log)
		}
	})
}
