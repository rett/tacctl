package cli

// --blocks of 'device config diff', 'plan' and 'apply' (D342, 0.2.31), through
// the real commands: the device differs everywhere (its aaa, roles and
// structured snmp settings) and lacks statements of the scope's blocks. Each
// test fails without the part of the code it names.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	blocksSNMPBlock = "set snmp community nms-ro-secret authorization read-only\nset snmp community nms-ro-secret clients 192.0.2.50/32\n"
	blocksCommunity = "lab-snmp-community-1"
)

var otherLeft = regexp.MustCompile(`blocks only: (\d+) other differences left`)

// blocksBox is the apply box with a scope whose blocks the device lacks (the
// snmp and the policy-options block), tacctl's own snmp settings (a community
// and a location the device does not have) and the aaa and roles the device
// lacks.
func blocksBox(t *testing.T) *applyBox { return blocksBoxOn(t, false) }

// blocksBoxOn is blocksBox, and with onDevice the device holds the block's
// statements from the start (the fake device reads its text at its first
// use).
func blocksBoxOn(t *testing.T, onDevice bool) *applyBox {
	t.Helper()
	b := newApplyBox(t)
	if onDevice {
		b.blockStatementsOnDevice()
	}
	b.register("example-sw1")
	b.sb.blk("", "lab", "juniper", "set", "policy-options", "--file", b.sb.blockFile("po.txt", poBlockBoth), "--yes")
	b.sb.blk("", "lab", "juniper", "set", "snmp", "--file", b.sb.blockFile("snmp.txt", blocksSNMPBlock), "--yes")
	b.sb.expect(0, "", "")
	b.sb.cfgRun(blocksCommunity+"\n", []string{"scope", "snmp", "lab", "community", "--stdin"}, route, "SUDO_USER=alice")
	if b.sb.code != 0 {
		t.Fatalf("scope snmp community: %d %s", b.sb.code, b.sb.stderr())
	}
	b.sb.dev("", "location", "example-sw1", "Rack 4")
	return b
}

// blockStatementsOnDevice puts the block's statements on the fake device.
func (b *applyBox) blockStatementsOnDevice() {
	b.t.Helper()
	path := filepath.Join(b.dir, "config.set")
	text, err := os.ReadFile(path)
	if err != nil {
		b.t.Fatal(err)
	}
	own := blocksSNMPBlock + "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\nset policy-options prefix-list snmp-pollers 198.51.100.0/24\n"
	if err := os.WriteFile(path, append(text, []byte(own)...), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

// diff, plan and --differs of --blocks: the report says what the blocks lack
// and how much else differs; a device whose blocks are right is not one that
// differs, and says what is left.
func TestBlocksOnlyDiffAndPlan(t *testing.T) {
	b := blocksBox(t)
	if out := b.run("device", "config", "pull", "example-sw1"); b.sb.code != 0 {
		t.Fatalf("pull: %d %s", b.sb.code, out)
	}
	out := b.run("device", "config", "diff", "example-sw1", "--blocks")
	m := otherLeft.FindStringSubmatch(out)
	if b.sb.code != 0 || m == nil || !strings.Contains(out, "policy-options missing") || !strings.Contains(out, "snmp        differs") {
		t.Fatalf("diff: %d\n%s", b.sb.code, out)
	}
	for _, not := range []string{"accounting", "RO-CLASS", "Rack 4", "tacplus-server", "client-list"} {
		if strings.Contains(out, not) {
			t.Errorf("diff --blocks shows %q:\n%s", not, out)
		}
	}
	if wide := b.run("device", "config", "diff", "example-sw1"); !strings.Contains(wide, "aaa") || strings.Contains(wide, "blocks only") {
		t.Errorf("diff without --blocks:\n%s", wide)
	}
	out = b.run("device", "config", "diff", "example-sw1", "--blocks", "--json")
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out[:strings.LastIndex(out, "]")+1]), &rows); err != nil || b.sb.code != 0 || len(rows) != 1 ||
		rows[0]["blocks_only"] != true || rows[0]["other_differences"] == nil {
		t.Errorf("diff --json: %d %v %v\n%s", b.sb.code, rows, err, out)
	}
	// --section with no block is a usage error
	b.run("device", "config", "diff", "example-sw1", "--blocks", "--section", "aaa")
	if b.sb.code != 2 || !strings.Contains(b.sb.stderr(), "none of the sections named by --section has one") {
		t.Errorf("--section aaa: %d %q", b.sb.code, b.sb.stderr())
	}
	b.run("device", "config", "plan", "example-sw1", "--blocks", "--converge")
	if b.sb.code != 2 || !strings.Contains(b.sb.stderr(), "--converge") {
		t.Errorf("--converge: %d %q", b.sb.code, b.sb.stderr())
	}

	plan := b.run("device", "config", "plan", "example-sw1", "--blocks")
	if b.sb.code != 0 {
		t.Fatalf("plan: %d %s", b.sb.code, b.sb.stderr())
	}
	for _, want := range []string{"BLOCKS ONLY (--blocks)", m[0], "Not selected (--blocks): roles, aaa, mgmt-acl",
		"set snmp community nms-ro-secret clients 192.0.2.50/32", "set policy-options prefix-list snmp-pollers 198.51.100.0/24",
		"tacctl device config diff example-sw1 --blocks"} {
		if !strings.Contains(plan, want) {
			t.Errorf("the plan lacks %q:\n%s", want, plan)
		}
	}
	for _, not := range []string{"accounting destination", "set snmp location", "set system login class"} {
		if strings.Contains(plan, not) {
			t.Errorf("the plan types %q", not)
		}
	}
	// the back-out kept from it says it covers the blocks only
	bo := b.run("device", "config", "plan", "example-sw1", "--backout")
	if b.sb.code != 0 || !strings.Contains(bo, "blocks only") || !strings.Contains(bo, "delete policy-options prefix-list mgmt-hosts 192.0.2.50/32") {
		t.Errorf("back-out: %d\n%s", b.sb.code, bo)
	}
	if strings.Contains(bo, "delete system accounting") || strings.Contains(bo, "delete snmp location") {
		t.Errorf("the back-out undoes what the plan did not type:\n%s", bo)
	}
	b.run("device", "config", "plan", "example-sw1", "--blocks", "--backout")
	if b.sb.code != 2 {
		t.Errorf("--blocks --backout: %d", b.sb.code)
	}
}

// A device whose blocks are right and that differs elsewhere is not one the
// blocks differ on: --differs --blocks leaves it out, --differs keeps it, and
// the plan and the diff say what is left.
func TestBlocksOnlyDeviceWithRightBlocksDiffersElsewhere(t *testing.T) {
	b := blocksBoxOn(t, true)
	if out := b.run("device", "config", "pull", "example-sw1"); b.sb.code != 0 {
		t.Fatalf("pull: %d %s", b.sb.code, out)
	}
	if out := b.run("device", "config", "plan", "--differs"); b.sb.code != 0 || !strings.Contains(out, "example-sw1") {
		t.Errorf("--differs: %d\n%s", b.sb.code, out)
	}
	out := b.run("device", "config", "plan", "--differs", "--blocks")
	if strings.Contains(out, "example-sw1") || b.sb.code == 0 && !strings.Contains(out+b.sb.stderr(), "No device") && !strings.Contains(out+b.sb.stderr(), "Nothing") {
		t.Errorf("--differs --blocks selects a device whose blocks are right: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	}
	out = b.run("device", "config", "plan", "example-sw1", "--blocks")
	if b.sb.code != 0 || !strings.Contains(out, "CONSISTENT: nothing to paste; blocks only: ") {
		t.Errorf("plan: %d\n%s", b.sb.code, out)
	}
	out = b.run("device", "config", "diff", "example-sw1", "--blocks")
	if b.sb.code != 0 || !otherLeft.MatchString(out) || strings.Contains(out, "differ\n") && !strings.Contains(out, "0 differ") {
		t.Errorf("diff: %d\n%s", b.sb.code, out)
	}
	b.run("device", "config", "diff", "--differs", "--blocks")
	if strings.Contains(b.sb.out.String(), "example-sw1  ") && strings.Contains(plain(b.sb.out.String()), "differs") {
		t.Errorf("diff --differs --blocks: %s", b.sb.out.String())
	}
}

// A WTI unit has no configuration block: diff and plan refuse --blocks before
// anything is read.
func TestBlocksOnlyRefusesAWTIUnit(t *testing.T) {
	sb := newSandbox(t, true)
	sb.dev("", "add", "pdu-w", "192.168.1.7", "--vendor", "wti", "--no-host-key", "--no-lookup")
	sb.cfgRun("", []string{"device", "config", "plan", "pdu-w", "--blocks"}, nil, "SUDO_USER=alice")
	if sb.code != 2 || !strings.Contains(plain(sb.err.String()), "a WTI unit (pdu-w) has no configuration block") {
		t.Errorf("plan wti: %d %q", sb.code, sb.err.String())
	}
	sb.cfgRun("", []string{"device", "config", "diff", "pdu-w", "--blocks"}, nil, "SUDO_USER=alice")
	if sb.code != 2 || !strings.Contains(plain(sb.err.String()), "has no configuration block") {
		t.Errorf("diff wti: %d %q", sb.code, sb.err.String())
	}
}

// A block that gained a list or a filter after the pull is not a block known
// to be right: the pull has not read it, so --differs --blocks keeps the
// device (it does not leave it out as one whose blocks match), and the plan
// says to pull. The same device before the block grew is left out.
func TestBlocksOnlyDiffersKeepsABlockThePullHasNotRead(t *testing.T) {
	const firewall = "set firewall family inet filter protect-re term allow from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter protect-re term allow then accept\n"
	for _, tc := range []struct {
		name, block, text string
		before            bool // the block is set before the pull
	}{
		{"list", "policy-options", poBlockBoth + "set policy-options prefix-list ntp-peers 203.0.113.0/24\n", true},
		{"filter", "firewall", firewall + "set firewall family inet filter protect-re6 term allow then accept\n", true},
		{"section", "firewall", firewall, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := blocksBoxOn(t, true)
			if tc.block == "firewall" && tc.before {
				path := filepath.Join(b.dir, "config.set")
				text, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, append(text, []byte(firewall)...), 0o644); err != nil {
					t.Fatal(err)
				}
				b.sb.blk("", "lab", "juniper", "set", "firewall", "--file", b.sb.blockFile("fw.txt", firewall), "--yes")
				b.sb.expect(0, "", "")
			}
			if out := b.run("device", "config", "pull", "example-sw1"); b.sb.code != 0 {
				t.Fatalf("pull: %d %s", b.sb.code, out)
			}
			// before the block grows, the blocks are right
			for _, verb := range []string{"plan", "diff"} {
				if out := b.run("device", "config", verb, "--differs", "--blocks"); strings.Contains(out, "example-sw1") {
					t.Fatalf("%s --differs --blocks before the block grew selects the device:\n%s", verb, out)
				}
			}
			b.sb.blk("", "lab", "juniper", "set", tc.block, "--file", b.sb.blockFile("grown.txt", tc.text), "--yes")
			b.sb.expect(0, "", "")
			for _, verb := range []string{"plan", "diff"} {
				out := b.run("device", "config", verb, "--differs", "--blocks")
				// (a plan that cannot be made says so with exit 1: the device is in the output)
				if !strings.Contains(out, "example-sw1") {
					t.Errorf("%s --differs --blocks after the block grew leaves the device out: %d\n%s%s", verb, b.sb.code, out, b.sb.stderr())
				}
			}
			out := b.run("device", "config", "plan", "example-sw1", "--blocks")
			if !strings.Contains(out, "pull") {
				t.Errorf("plan --blocks does not say to pull:\n%s", out)
			}
		})
	}
}

// A device with no snmp statement at all, a scope with a policy-options
// block and no snmp block, and the block's entries on the device: the blocks
// are right, so diff --blocks --exit-code exits 0 and --differs --blocks
// leaves the device out (the snmp section is not "missing" under --blocks).
func TestBlocksOnlyDeviceWithNoSNMPAndNoSNMPBlock(t *testing.T) {
	b := newApplyBox(t)
	path := filepath.Join(b.dir, "config.set")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var keep []string
	for _, l := range strings.Split(string(text), "\n") {
		if !strings.HasPrefix(l, "set snmp ") {
			keep = append(keep, l)
		}
	}
	keep = append(keep, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32", "set policy-options prefix-list snmp-pollers 198.51.100.0/24", "")
	if err := os.WriteFile(path, []byte(strings.Join(keep, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	b.register("example-sw1")
	b.sb.blk("", "lab", "juniper", "set", "policy-options", "--file", b.sb.blockFile("po.txt", poBlockBoth), "--yes")
	b.sb.expect(0, "", "")
	b.sb.cfgRun(blocksCommunity+"\n", []string{"scope", "snmp", "lab", "community", "--stdin"}, route, "SUDO_USER=alice")
	if b.sb.code != 0 {
		t.Fatalf("scope snmp community: %d %s", b.sb.code, b.sb.stderr())
	}
	if out := b.run("device", "config", "pull", "example-sw1"); b.sb.code != 0 {
		t.Fatalf("pull: %d %s", b.sb.code, out)
	}
	if out := b.run("device", "config", "diff", "example-sw1"); !strings.Contains(plain(out), "snmp        missing") {
		t.Fatalf("the device has snmp statements: the test proves nothing:\n%s", out)
	}
	out := b.run("device", "config", "diff", "example-sw1", "--blocks", "--exit-code")
	if b.sb.code != 0 || strings.Contains(plain(out), "missing") {
		t.Errorf("diff --blocks --exit-code: %d\n%s", b.sb.code, out)
	}
	for _, verb := range []string{"plan", "diff"} {
		if out := b.run("device", "config", verb, "--differs", "--blocks"); strings.Contains(out, "example-sw1") {
			t.Errorf("%s --differs --blocks selects the device:\n%s", verb, out)
		}
	}
}
