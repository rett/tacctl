package cli

// The policy-options block (Junos prefix lists, add-only) through the verbs
// of 'scope block' and 'device block': the same verbs as the other blocks,
// the refusals for a vendor that has no such block (before any file is
// written), the adopt of a device's prefix lists, and the block's files
// following a scope's or a device's rename and removal.

import (
	"os"
	"strings"
	"testing"
)

const (
	poFile = "# the manager address every Junos device of the scope takes\n" +
		"set policy-options prefix-list manager-ip 192.0.2.50/32\n" +
		"set policy-options prefix-list manager-ip 2001:db8::/32\n" +
		"set policy-options prefix-list monitors 198.51.100.0/24\n"
	poDeviceFile = "set policy-options prefix-list manager-ip 203.0.113.9/32\n" +
		"set policy-options prefix-list lab-only 192.0.2.0/24\n"
	poAdoptCmd = "show configuration policy-options | display set"
	// the device's own lists: two the block may take, a policy statement and
	// an AS path that it cannot
	poAdoptDevice = `set policy-options prefix-list manager-ip 192.0.2.50/32
set policy-options prefix-list manager-ip 198.51.100.7/32
set policy-options prefix-list monitors 203.0.113.0/24
set policy-options policy-statement export-direct term t1 from protocol direct
set policy-options policy-statement export-direct term t1 then accept
set policy-options as-path via-example ".* 64500 .*"
`
)

// blockWrites is the files under state/blocks, none when it is not there.
func (sb *sandbox) blockWrites() []string {
	sb.t.Helper()
	return sb.leftovers("blocks/*")
}

func TestScopePolicyOptionsSetShowCheckListRemove(t *testing.T) {
	sb := newSandbox(t, true)
	f := sb.blockFile("po.txt", poFile)

	out := sb.blk("", "lab", "juniper", "check", "policy-options", "--file", f)
	for _, want := range []string{"2 prefix lists", "ok."} {
		if sb.code != 0 || !strings.Contains(out, want) {
			t.Errorf("check lacks %q (exit %d):\n%s", want, sb.code, out)
		}
	}
	if _, err := os.Stat(sb.path("state", "blocks")); !os.IsNotExist(err) {
		t.Errorf("check wrote the store: %v", err)
	}

	out = sb.blk("y\n", "lab", "juniper", "set", "policy-options", "--file", f)
	if sb.code != 0 || !strings.Contains(out, "The policy-options block of scope 'lab' is set (") {
		t.Fatalf("set: %d\n%s%s", sb.code, out, sb.stderr())
	}
	if got := sb.read("state/blocks/lab/juniper/policy-options"); got != poFile {
		t.Errorf("the file is not the text as given:\n%q", got)
	}
	if o := sb.overrides(); !strings.Contains(o, "blocks:\n  lab:\n    juniper:\n    - policy-options\n") {
		t.Errorf("the manifest:\n%s", o)
	}
	if sb.logged("block-set name=lab/juniper/policy-options bytes=") != 1 {
		t.Errorf("block-set not logged: %q", sb.runner.Argvs())
	}

	// nothing in it is secret: show prints the statements, and --reveal
	// asks for nothing more nor is logged as a secret read
	out = sb.blk("", "lab", "juniper", "show", "policy-options")
	if sb.code != 0 || !strings.Contains(out, "set policy-options prefix-list manager-ip 192.0.2.50/32\n") ||
		!strings.Contains(out, "set policy-options prefix-list manager-ip 2001:db8::/32\n") {
		t.Errorf("show: %d\n%s", sb.code, out)
	}
	sb.blk("", "lab", "juniper", "show", "policy-options", "--reveal")
	if sb.logged("secret-read") != 0 {
		t.Errorf("a secret read was logged for a block with no secret: %q", sb.runner.Argvs())
	}

	out = sb.blk("", "lab", "juniper", "list")
	for _, want := range []string{"policy-options", "in force", "2 prefix lists, 3 entries"} {
		if !strings.Contains(out, want) {
			t.Errorf("list lacks %q:\n%s", want, out)
		}
	}
	noneOf(t, "list", out, "192.0.2.50")

	// the same text again changes nothing
	n := sb.snapshots()
	sb.blk("", "lab", "juniper", "set", "policy-options", "--file", f, "--yes")
	sb.expect(0, "is this text already; nothing was changed", "")
	if sb.snapshots() != n {
		t.Errorf("a no-change set took a snapshot")
	}

	sb.blk("y\n", "lab", "juniper", "remove", "policy-options")
	sb.expect(0, "is removed", "")
	if _, err := os.Stat(sb.path("state/blocks/lab/juniper/policy-options")); !os.IsNotExist(err) {
		t.Errorf("the file is left: %v", err)
	}
}

// Each refusal names its line and what the block takes, and writes nothing.
func TestScopePolicyOptionsRefusals(t *testing.T) {
	sb := newSandbox(t, true)
	for _, c := range []struct{ name, text, err string }{
		{"host bits", "set policy-options prefix-list manager-ip 192.0.2.50/24\n", "line 1:"},
		{"no length", "# one\nset policy-options prefix-list manager-ip 192.0.2.50\n", "line 2:"},
		{"default v4", "set policy-options prefix-list any 0.0.0.0/0\n", "line 1:"},
		{"default v6", "set policy-options prefix-list any ::/0\n", "line 1:"},
		{"bad name", "set policy-options prefix-list bad/name 192.0.2.0/24\n", "line 1:"},
		{"other statement", "set policy-options policy-statement p term t then accept\n", "a policy-options block takes"},
		{"not a statement", "prefix-list manager-ip 192.0.2.0/24\n", "line 1:"},
	} {
		f := sb.blockFile("bad.txt", c.text)
		sb.blk("", "lab", "juniper", "set", "policy-options", "--file", f, "--yes")
		if sb.code != 1 || !strings.Contains(sb.stderr()+plain(sb.out.String()), c.err) {
			t.Errorf("%s: exit %d\nstdout %s\nstderr %s", c.name, sb.code, plain(sb.out.String()), sb.stderr())
		}
	}
	if _, err := os.Stat(sb.path("state", "blocks")); !os.IsNotExist(err) {
		t.Errorf("a refusal wrote the store: %v", err)
	}
}

// An IOS device or scope vendor has no policy-options block: every verb says
// so before a file is written, and tacctl.yaml is as it was.
func TestPolicyOptionsIsRefusedForCisco(t *testing.T) {
	sb := newSandbox(t, true)
	sb.dev("", "add", "sw-c", "192.168.1.5", "--vendor", "cisco", "--no-host-key", "--no-lookup")
	f := sb.blockFile("po.txt", poFile)
	before := sb.overrides()
	const want = "The policy-options block is not available for vendor cisco (its blocks: snmp, system)"
	for _, c := range []struct {
		name string
		run  func() string
	}{
		{"scope set", func() string { return sb.blk("", "lab", "cisco", "set", "policy-options", "--file", f, "--yes") }},
		{"scope check", func() string { return sb.blk("", "lab", "cisco", "check", "policy-options", "--file", f) }},
		{"scope show", func() string { return sb.blk("", "lab", "cisco", "show", "policy-options") }},
		{"scope remove", func() string { return sb.blk("", "lab", "cisco", "remove", "policy-options", "--yes") }},
		{"scope edit", func() string { return sb.blk("", "lab", "cisco", "edit", "policy-options") }},
		{"scope adopt", func() string { return sb.blk("", "lab", "cisco", "adopt", "sw-c", "policy-options") }},
		{"device set", func() string { return sb.devb("", "sw-c", "set", "policy-options", "--file", f, "--yes") }},
		{"device check", func() string { return sb.devb("", "sw-c", "check", "policy-options", "--file", f) }},
		{"device show", func() string { return sb.devb("", "sw-c", "show", "policy-options") }},
		{"device edit", func() string { return sb.devb("", "sw-c", "edit", "policy-options") }},
	} {
		c.run()
		if sb.code != 1 || !strings.Contains(sb.stderr()+plain(sb.out.String()), want) {
			t.Errorf("%s: exit %d\nstdout %s\nstderr %s", c.name, sb.code, plain(sb.out.String()), sb.stderr())
		}
	}
	if _, err := os.Stat(sb.path("state", "blocks")); !os.IsNotExist(err) {
		t.Errorf("a refusal wrote the store: %v", err)
	}
	if got := sb.overrides(); got != before {
		t.Errorf("tacctl.yaml changed:\n%s", got)
	}
	// the list of a Cisco scope does not name it
	out := sb.blk("", "lab", "cisco", "list")
	if strings.Contains(out, "policy-options") {
		t.Errorf("the Cisco list names the block:\n%s", out)
	}
}

func TestDevicePolicyOptionsEffectiveAddsTheDevicesEntries(t *testing.T) {
	sb := newSandbox(t, true)
	sb.dev("", "add", "jsw1.lab.example.net", "192.168.1.20", "--vendor", "juniper", "--no-host-key", "--no-lookup")
	sb.blk("", "lab", "juniper", "set", "policy-options", "--file", sb.blockFile("s.txt", poFile), "--yes")
	sb.expect(0, "is set", "")
	out := sb.devb("", "jsw1.lab.example.net", "set", "policy-options", "--file", sb.blockFile("d.txt", poDeviceFile), "--yes")
	if sb.code != 0 || !strings.Contains(out, "The policy-options block of device 'jsw1.lab.example.net' is set (") {
		t.Fatalf("device set: %d\n%s%s", sb.code, out, sb.stderr())
	}
	out = sb.devb("", "jsw1.lab.example.net", "show", "policy-options", "--effective")
	for _, want := range []string{
		"set policy-options prefix-list manager-ip 192.0.2.50/32",
		"set policy-options prefix-list manager-ip 203.0.113.9/32",
		"set policy-options prefix-list lab-only 192.0.2.0/24",
		"set policy-options prefix-list monitors 198.51.100.0/24",
	} {
		if sb.code != 0 || !strings.Contains(out, want) {
			t.Errorf("effective lacks %q (exit %d):\n%s", want, sb.code, out)
		}
	}
	// a delete line of the device says "not managed here"
	sb.devb("", "jsw1.lab.example.net", "set", "policy-options", "--file",
		sb.blockFile("d2.txt", "delete policy-options prefix-list monitors\n"), "--yes")
	sb.expect(0, "is set", "")
	out = sb.devb("", "jsw1.lab.example.net", "show", "policy-options", "--effective")
	if strings.Contains(out, "set policy-options prefix-list monitors") || !strings.Contains(out, "manager-ip 192.0.2.50/32") {
		t.Errorf("effective after a delete line:\n%s", out)
	}
}

func TestPolicyOptionsFilesFollowARenameAndARemoval(t *testing.T) {
	sb := newSandbox(t, true)
	sb.dev("", "add", "jsw1.lab.example.net", "192.168.1.20", "--vendor", "juniper", "--no-host-key", "--no-lookup")
	sb.blk("", "lab", "juniper", "set", "policy-options", "--file", sb.blockFile("s.txt", poFile), "--yes")
	sb.devb("", "jsw1.lab.example.net", "set", "policy-options", "--file", sb.blockFile("d.txt", poDeviceFile), "--yes")
	dir := "state/blocks/_devices/jsw1.lab.example.net/juniper/policy-options"

	sb.dev("", "rename", "jsw1.lab.example.net", "jsw2.lab.example.net")
	sb.expect(0, "", "")
	if got := sb.read("state/blocks/_devices/jsw2.lab.example.net/juniper/policy-options"); got != poDeviceFile {
		t.Errorf("the device's block did not follow the rename: %q", got)
	}
	if o := sb.overrides(); !strings.Contains(o, "jsw2~lab~example~net:\n    juniper:\n    - policy-options\n") {
		t.Errorf("manifest after the device rename:\n%s", o)
	}
	if _, err := os.Stat(sb.path(dir)); !os.IsNotExist(err) {
		t.Errorf("the old file is left: %v", err)
	}

	sb.run("", []string{"scope", "rename", "lab", "edge"})
	sb.expect(0, "Scope renamed: lab -> edge", "")
	if got := sb.read("state/blocks/edge/juniper/policy-options"); got != poFile {
		t.Errorf("the scope's block did not follow the rename: %q", got)
	}
	if o := sb.overrides(); !strings.Contains(o, "blocks:\n  edge:\n    juniper:\n    - policy-options\n") {
		t.Errorf("manifest after the scope rename:\n%s", o)
	}

	sb.dev("", "remove", "jsw2.lab.example.net", "--yes")
	if _, err := os.Stat(sb.path("state/blocks/_devices/jsw2.lab.example.net")); !os.IsNotExist(err) {
		t.Errorf("the removed device's block is left: %v", err)
	}
	if strings.Contains(sb.overrides(), "blocks_device") {
		t.Errorf("keys left after the device's removal:\n%s", sb.overrides())
	}
}

func TestEditPolicyOptionsFromTheTemplate(t *testing.T) {
	b := newEditBox(t)
	ed := b.editor("ed-po", "printf 'set policy-options prefix-list manager-ip 192.0.2.50/32\\n' >> \"$f\"")
	out := b.edit("y\n", ed, "policy-options")
	if b.sb.code != 0 || !strings.Contains(out, "The policy-options block of scope 'lab' is set (") {
		t.Fatalf("edit: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	}
	seed := b.recorded("seed1")
	if !strings.Contains(seed, "set policy-options prefix-list <name> <prefix>") {
		t.Errorf("seed:\n%s", seed)
	}
	for _, l := range strings.Split(strings.TrimSuffix(seed, "\n"), "\n") {
		if !strings.HasPrefix(l, "#") {
			t.Errorf("a line of the template is not a comment: %q", l)
		}
	}
	if got := b.sb.read("state/blocks/lab/juniper/policy-options"); !strings.HasSuffix(got, "set policy-options prefix-list manager-ip 192.0.2.50/32\n") {
		t.Errorf("stored:\n%s", got)
	}
	if b.sb.logged("secret-read") != 0 {
		t.Errorf("a secret read was logged: %q", b.sb.runner.Argvs())
	}
}

func TestAdoptPolicyOptionsDraft(t *testing.T) {
	a := newAdoptBox(t)
	a.serve(poAdoptCmd, poAdoptDevice)
	ed := a.e.editor("ed-keep", "true")
	out := a.adopt("y\n", ed, "jsw1.lab.example.net", "policy-options")
	if a.sb.code != 0 || !strings.Contains(out, "The policy-options block of scope 'lab' is set (") {
		t.Fatalf("%d\n%s%s", a.sb.code, out, a.sb.stderr())
	}
	seed := a.e.recorded("seed1")
	for _, want := range []string{
		"set policy-options prefix-list manager-ip 192.0.2.50/32\n",
		"set policy-options prefix-list manager-ip 198.51.100.7/32\n",
		"set policy-options prefix-list monitors 203.0.113.0/24\n",
	} {
		if !strings.Contains(seed, want) {
			t.Errorf("the draft lacks %q:\n%s", want, seed)
		}
	}
	// what the block does not take is named as left out, and not adopted
	for _, want := range []string{"outside what a policy-options block takes", "policy-statement 2", "as-path 1"} {
		if !strings.Contains(seed, want) {
			t.Errorf("the draft does not say %q:\n%s", want, seed)
		}
	}
	stored := a.sb.read("state/blocks/lab/juniper/policy-options")
	if strings.Contains(strings.ReplaceAll(stored, "\n#", "\n"), "set policy-options policy-statement") {
		t.Errorf("a policy statement was adopted:\n%s", stored)
	}
	if a.sb.logged("secret-read kind=block-adopt") != 0 {
		t.Errorf("a block with no secret logged a secret read: %q", a.sb.runner.Argvs())
	}
	if a.sb.logged("block adopt-read user=alice device=jsw1.lab.example.net transport=netconf result=ok") != 1 {
		t.Errorf("log: %q", a.sb.runner.Argvs())
	}
}

func TestAdoptPolicyOptionsOverTheCommandLine(t *testing.T) {
	a := newAdoptBox(t)
	a.serve(poAdoptCmd, poAdoptDevice)
	a.sb.write("state/tacctl.yaml", "device:\n  config:\n    transport: ssh\n", 0o640)
	ed := a.e.editor("ed-noop", "true")
	out := a.adopt("n\n", ed, "jsw1.lab.example.net", "policy-options")
	if a.sb.code != 0 || !strings.Contains(out, "read as alice over ssh") {
		t.Errorf("%d\n%s%s", a.sb.code, out, a.sb.stderr())
	}
	if a.sb.logged("block adopt-read user=alice device=jsw1.lab.example.net transport=ssh result=ok") != 1 {
		t.Errorf("log: %q", a.sb.runner.Argvs())
	}
}

// A login that may not see the hierarchy is told apart from a device that
// has no prefix list: the first is a failed read, the second nothing to
// adopt.
func TestAdoptPolicyOptionsRefusedAndEmpty(t *testing.T) {
	a := newAdoptBox(t)
	ed := a.e.editor("ed-keep", "true")

	a.serve(poAdoptCmd, "error: permission denied\n")
	a.adopt("y\n", ed, "jsw1.lab.example.net", "policy-options")
	if a.sb.code != 1 || !strings.Contains(a.sb.stderr(), "Cannot read jsw1.lab.example.net:") {
		t.Errorf("a refused hierarchy: %d %q", a.sb.code, a.sb.stderr())
	}
	if a.e.ran() != 0 {
		t.Error("the editor ran for a failed read")
	}
	if _, err := os.Stat(a.sb.path("state/blocks/lab/juniper/policy-options")); !os.IsNotExist(err) {
		t.Errorf("a failed read wrote a block: %v", err)
	}

	a.serve(poAdoptCmd, "")
	out := a.adopt("y\n", ed, "jsw1.lab.example.net", "policy-options")
	if a.sb.code != 0 || a.e.ran() != 0 || strings.Contains(a.sb.stderr(), "Cannot read") {
		t.Errorf("an empty hierarchy: %d ran %d\n%s%s", a.sb.code, a.e.ran(), out, a.sb.stderr())
	}

	// only other statements: nothing to adopt, and they are named
	a.serve(poAdoptCmd, "set policy-options policy-statement p term t then accept\n")
	out = a.adopt("y\n", ed, "jsw1.lab.example.net", "policy-options")
	if a.sb.code != 0 || a.e.ran() != 0 || !strings.Contains(out, "policy-statement") {
		t.Errorf("only other statements: %d ran %d\n%s%s", a.sb.code, a.e.ran(), out, a.sb.stderr())
	}
}

func TestAdoptPolicyOptionsIsRefusedForAnIOSDevice(t *testing.T) {
	a := newAdoptBox(t)
	ed := a.e.editor("ed-keep", "true")
	a.runAs("y\n", ed, "scope", "block", "lab", "juniper", "adopt", "lab-ios", "policy-options")
	if a.sb.code != 1 || a.e.ran() != 0 {
		t.Errorf("an IOS device: %d ran %d\n%s", a.sb.code, a.e.ran(), a.sb.stderr())
	}
	a.runAs("y\n", ed, "device", "block", "lab-ios", "adopt", "policy-options")
	if a.sb.code != 1 || !strings.Contains(a.sb.stderr(), "not available for vendor cisco") || a.e.ran() != 0 {
		t.Errorf("an IOS device's own block: %d ran %d\n%s", a.sb.code, a.e.ran(), a.sb.stderr())
	}
	if _, err := os.Stat(a.sb.path("state/blocks")); !os.IsNotExist(err) {
		t.Errorf("a refusal wrote the store: %v", err)
	}
}

// 'device config plan' adds the missing entries to the device's own list,
// names the block each statement comes from, never deletes what the device
// holds beyond them (--converge included), and backs out exactly what it
// added. --section policy-options takes the section alone.
func TestPlanPolicyOptionsOnlyAdds(t *testing.T) {
	b := newPullBox(t)
	b.devices([3]string{"lab-j", "192.168.1.20", "juniper"})
	base := b.expected("lab-j")
	have := base + "set policy-options prefix-list manager-ip 198.51.100.7/32\nset policy-options prefix-list other 203.0.113.0/24\n"
	b.serve("juniper", have)
	b.servePlain(have)
	b.sb.blk("", "lab", "juniper", "set", "policy-options", "--file", b.sb.blockFile("s.txt", poFile), "--yes")
	b.sb.expect(0, "", "")
	if out := b.run("device", "config", "pull", "lab-j"); b.sb.code != 0 {
		t.Fatalf("pull: %d %s %s", b.sb.code, out, b.sb.stderr())
	}
	for _, args := range [][]string{{"--section", "policy-options"}, {"--section", "policy-options", "--converge"}, {}} {
		out := unwrapPlan(b.run(append([]string{"device", "config", "plan", "lab-j"}, args...)...))
		if b.sb.code != 0 {
			t.Fatalf("plan %v: %d\n%s\n%s", args, b.sb.code, out, b.sb.stderr())
		}
		for _, want := range []string{
			"from scope block lab juniper policy-options",
			"set policy-options prefix-list manager-ip 192.0.2.50/32\n",
			"set policy-options prefix-list manager-ip 2001:db8::/32\n",
			"set policy-options prefix-list monitors 198.51.100.0/24\n",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("plan %v lacks %q:\n%s", args, want, out)
			}
		}
		// what is on the device already is not typed, and nothing is deleted
		if strings.Contains(out, "set policy-options prefix-list manager-ip 198.51.100.7/32") ||
			strings.Contains(out, "delete policy-options") {
			t.Errorf("plan %v types or deletes what the device holds:\n%s", args, out)
		}
	}
	out := b.run("device", "config", "plan", "lab-j", "--section", "policy-options", "--backout")
	if b.sb.code != 0 || !strings.Contains(out, "delete policy-options prefix-list manager-ip 192.0.2.50/32\n") ||
		!strings.Contains(out, "delete policy-options prefix-list monitors\n") ||
		strings.Contains(out, "delete policy-options prefix-list manager-ip\n") || strings.Contains(out, "prefix-list other") {
		t.Errorf("back-out: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	}
	// a device of a scope with no such block has no such section
	b.sb.blk("y\n", "lab", "juniper", "remove", "policy-options")
	b.sb.expect(0, "", "")
	out = b.run("device", "config", "plan", "lab-j", "--section", "policy-options")
	if strings.Contains(out, "set policy-options") {
		t.Errorf("a plan without the block types its statements:\n%s", out)
	}
}

// 'config validate' takes the policy-options block as valid for Junos, names
// one with errors, and refuses a tacctl.yaml that lists it for IOS.
func TestConfigValidateReportsPolicyOptions(t *testing.T) {
	sb := renderedSandbox(t)
	sb.run("", []string{"scope", "block", "lab", "juniper", "set", "policy-options", "--file", sb.blockFile("s.txt", poFile), "--yes"})
	sb.expect(0, "is set", "")
	out := plain(sb.run("", []string{"config", "validate"}))
	if sb.code != 0 || !strings.Contains(out, "Config blocks:        valid") {
		t.Errorf("valid: %d\n%s", sb.code, out)
	}
	// a block with a host-bits entry is an error
	sb.write("state/blocks/lab/juniper/policy-options", "set policy-options prefix-list manager-ip 192.0.2.50/24\n", 0o600)
	out = plain(sb.run("", []string{"config", "validate"}))
	if sb.code != 1 || !strings.Contains(out, "the policy-options block of scope lab has 1 error") {
		t.Errorf("errors: %d\n%s", sb.code, out)
	}
	// listed for IOS: the key is not a valid one
	sb.write("state/tacctl.yaml", "blocks:\n  lab:\n    cisco:\n    - policy-options\n", 0o640)
	out = plain(sb.run("", []string{"config", "validate"}))
	if sb.code != 1 || !strings.Contains(out, "'policy-options' is not a block (one of: snmp, system)") {
		t.Errorf("for IOS: %d\n%s", sb.code, out)
	}
}
