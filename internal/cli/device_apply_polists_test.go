package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/app"
	"github.com/rett/tacctl/internal/devapply"
	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/plan"
	"github.com/rett/tacctl/internal/execx"
	"github.com/rett/tacctl/internal/execx/fake"
	"github.com/rett/tacctl/internal/paths"
)

// 'device config apply' reads the device itself and plans from that read: the
// lists the block names are read in that very read, whatever an earlier pull
// recorded, so an apply is not held back by the record's lists.
func TestApplyPlansTheListsOfItsOwnRead(t *testing.T) {
	b := newApplyBox(t)
	b.register("example-sw1")
	b.sb.blk("", "lab", "juniper", "set", "policy-options", "--file", b.sb.blockFile("po.txt", poBlockBoth), "--yes")
	b.sb.expect(0, "", "")
	code, out, errs := b.apply("example-sw1", "--section", "policy-options", "--check")
	if code != 0 || !strings.Contains(out, "(policy-options: 2 set, 0 delete)") {
		t.Errorf("exit %d\n%s\n%s", code, out, errs)
	}
}

// An absent line of the policy-options block deletes exactly the entry on the
// device, through the apply's own read, the allow-list and the verification,
// and the entry is gone from the committed configuration with the device's
// other entries and the filter that uses the list untouched.
func TestApplyOfAnAbsentLine(t *testing.T) {
	b := newApplyBox(t)
	b.register("example-sw1")
	own := "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n" +
		"set policy-options prefix-list mgmt-hosts 192.0.2.51/32\n" +
		"set policy-options prefix-list mgmt-hosts 198.51.100.0/24\n" +
		"set firewall family inet filter protect-re term allow from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter protect-re term allow then accept\n" +
		"set firewall family inet filter protect-re term rest then discard\n" +
		"set interfaces ge-0/0/1 unit 0 family inet filter input protect-re\n"
	path := filepath.Join(b.dir, "config.set")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(text, []byte(own)...), 0o644); err != nil {
		t.Fatal(err)
	}
	b.sb.blk("", "lab", "juniper", "set", "policy-options", "--file", b.sb.blockFile("po.txt",
		"set policy-options prefix-list mgmt-hosts 192.0.2.50/32\nabsent policy-options prefix-list mgmt-hosts 192.0.2.51/32\n"), "--yes")
	b.sb.expect(0, "", "")
	code, out, errs := b.apply("example-sw1", "--section", "policy-options", "--check")
	if code != 0 || !strings.Contains(out, "(policy-options: 0 set, 1 delete)") {
		t.Fatalf("check: exit %d\n%s\n%s", code, out, errs)
	}
	// the check above is the one the shape is filed from
	b.sb.cfgRun("", []string{"device", "config", "shapes", "seed", "example-sw1", "--yes"}, nil, "SUDO_USER=alice")
	if b.sb.code != 0 {
		t.Fatalf("seed: %d %s", b.sb.code, b.sb.err.String())
	}
	code, out, errs = b.apply("example-sw1", "--section", "policy-options", "--confirmed", "--yes")
	if code != 0 {
		t.Fatalf("apply: exit %d\n%s\n%s", code, out, errs)
	}
	got := b.committed()
	if strings.Contains(got, "192.0.2.51/32") {
		t.Errorf("the entry is still on the device:\n%s", got)
	}
	for _, keep := range []string{"mgmt-hosts 192.0.2.50/32", "mgmt-hosts 198.51.100.0/24", "source-prefix-list mgmt-hosts"} {
		if !strings.Contains(got, keep) {
			t.Errorf("%q is gone:\n%s", keep, got)
		}
	}
}

// The apply knows the address it reaches the device from, and does not type
// the delete of the entry that is the only thing the attached filter accepts
// it by.
func TestApplyOfAnAbsentLineKeepsTheAddressItComesFrom(t *testing.T) {
	b := newApplyBox(t)
	b.register("example-sw1")
	own := "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n" +
		"set policy-options prefix-list mgmt-hosts 127.0.0.1/32\n" +
		"set firewall family inet filter protect-re term allow from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter protect-re term allow then accept\n" +
		"set firewall family inet filter protect-re term rest then discard\n" +
		"set interfaces ge-0/0/1 unit 0 family inet filter input protect-re\n"
	path := filepath.Join(b.dir, "config.set")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(text, []byte(own)...), 0o644); err != nil {
		t.Fatal(err)
	}
	b.sb.blk("", "lab", "juniper", "set", "policy-options", "--file", b.sb.blockFile("po.txt",
		"set policy-options prefix-list mgmt-hosts 192.0.2.50/32\nabsent policy-options prefix-list mgmt-hosts 127.0.0.1/32\n"), "--yes")
	b.sb.expect(0, "", "")
	code, out, errs := b.apply("example-sw1", "--section", "policy-options", "--check")
	if strings.Contains(out, "1 delete") || !strings.Contains(out, "no change; held back, not typed: the prefix list") || !strings.Contains(out, "protect-re") || !strings.Contains(out, "127.0.0.1") {
		t.Errorf("the delete is typed or the reason is not said: exit %d\n%s\n%s", code, out, errs)
	}
}

// The review lists the removals of a block under a heading of their own, with
// their count, after the section's other statements; the heading is not in a
// review that has none.
func TestApplyReviewListsRemovalsApart(t *testing.T) {
	sb := newSandbox(t, true)
	r := &fake.Runner{}
	r.On([]string{"logger"}, execx.Result{})
	var out bytes.Buffer
	a := app.New(nil, paths.NewEnv(append(append([]string(nil), sb.env...), "SUDO_USER=alice")), "/opt/x/dist/tacctl", 1000,
		app.Stdio{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out}, r)
	inv := &invocation{ctx: context.Background(), app: a, hooks: newTestHooks()}
	d := plan.Delta{Vendor: devconf.FamilyJunos, Lines: []plan.Line{
		{Section: "policy-options", Op: plan.OpDelete, Text: "delete policy-options prefix-list mgmt-hosts 192.0.2.51/32", Removal: true},
		{Section: "policy-options", Op: plan.OpSet, Text: "set policy-options prefix-list mgmt-hosts 192.0.2.60/32"},
		{Section: "policy-options", Op: plan.OpDelete, Text: "delete policy-options prefix-list snmp-pollers 203.0.113.9/32", Removal: true},
	}}
	h, _ := plan.Shape(d)
	o := &applyOutcome{Name: "rtr1", Out: &devapply.Outcome{Exit: devapply.ExitChecked, Shape: h}, Delta: d, HasDelta: true}
	ctl := &applyCtl{inv: inv, user: "alice", aa: applyArgs{yes: true, max: 10},
		run: &applyRun{shapes: devapply.OpenShapes(t.TempDir()), minutes: 10}, rows: []*applyOutcome{o}}
	ctl.reviewStatements(func(f string, a ...any) { fmt.Fprintf(&out, f, a...) }, &shapeGroup{hash: h, devices: []*applyOutcome{o}})
	want := "  policy-options\n    set policy-options prefix-list mgmt-hosts 192.0.2.60/32\n" +
		"    Removals (2), each one entry a block requires absent:\n" +
		"      delete policy-options prefix-list mgmt-hosts 192.0.2.51/32\n" +
		"      delete policy-options prefix-list snmp-pollers 203.0.113.9/32\n"
	if got := plain(out.String()); !strings.Contains(got, want) {
		t.Errorf("review:\n%s\nwant:\n%s", got, want)
	}
}

// A real routing-engine filter matches protocol and port. The apply, which
// knows the address of its connection, does not type the delete of the entry
// that is the only thing its ssh term accepts that address by, with another
// term for other traffic beside it, or with a second filter in the unit's list.
func TestApplyOfAnAbsentLineHoldsOnRealFilters(t *testing.T) {
	entries := "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n" +
		"set policy-options prefix-list mgmt-hosts 127.0.0.1/32\n"
	sshTerm := "set firewall family inet filter protect-re term ssh from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter protect-re term ssh from protocol tcp\n" +
		"set firewall family inet filter protect-re term ssh from destination-port ssh\n" +
		"set firewall family inet filter protect-re term ssh then accept\n"
	icmpTerm := "set firewall family inet filter protect-re term icmp from protocol icmp\n" +
		"set firewall family inet filter protect-re term icmp then accept\n"
	attach := "set interfaces ge-0/0/1 unit 0 family inet filter input protect-re\n"
	cases := map[string]string{
		"the ssh term and the implicit discard": entries + sshTerm + attach,
		"an icmp term beside it":                entries + sshTerm + icmpTerm + attach,
		"a second filter in the unit's list": entries + sshTerm + "set firewall family inet filter other term icmp from protocol icmp\n" +
			"set firewall family inet filter other term icmp then accept\n" +
			"set interfaces ge-0/0/1 unit 0 family inet filter input-list protect-re\n" +
			"set interfaces ge-0/0/1 unit 0 family inet filter input-list other\n",
	}
	for name, own := range cases {
		t.Run(name, func(t *testing.T) {
			b := newApplyBox(t)
			b.register("example-sw1")
			path := filepath.Join(b.dir, "config.set")
			text, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(text, []byte(own)...), 0o644); err != nil {
				t.Fatal(err)
			}
			b.sb.blk("", "lab", "juniper", "set", "policy-options", "--file", b.sb.blockFile("po.txt",
				"set policy-options prefix-list mgmt-hosts 192.0.2.50/32\nabsent policy-options prefix-list mgmt-hosts 127.0.0.1/32\n"), "--yes")
			b.sb.expect(0, "", "")
			code, out, errs := b.apply("example-sw1", "--section", "policy-options", "--check")
			if strings.Contains(out, "1 delete") || !strings.Contains(out, "no change; held back, not typed: the prefix list") || !strings.Contains(out, "protect-re") || !strings.Contains(out, "127.0.0.1") {
				t.Errorf("the delete is typed or the reason is not said: exit %d\n%s\n%s", code, out, errs)
			}
		})
	}
}
