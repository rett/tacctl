package cli

// --blocks of 'device config apply' (D342, 0.2.31), through the real command:
// the device differs everywhere (its aaa, roles and structured snmp settings)
// and lacks statements of the scope's blocks. Each test fails without the
// part of the code it names.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
)

// The check of an apply of --blocks types the block statements alone, and the
// apply is proved by a read of the device that judges the blocks alone and
// confirmed, over both transports, while the device still differs in its aaa,
// roles and structured snmp settings.
func TestBlocksOnlyApplyIsProvedAndConfirmed(t *testing.T) {
	for _, transport := range []string{"cli", "netconf"} {
		t.Run(transport, func(t *testing.T) {
			b := blocksBox(t)
			code, out, errs := b.apply("example-sw1", "--check", "--blocks", "--json", "--transport", transport)
			rows := jsonRows(t, out)
			if code != 0 || len(rows) != 1 {
				t.Fatalf("check: %d\n%s\n%s", code, out, errs)
			}
			lines, _ := rows[0]["lines"].([]any)
			if len(lines) != 4 || rows[0]["blocks_only"] != true || rows[0]["other_differences"] == nil {
				t.Fatalf("the check's lines: %v (blocks_only %v, other %v)", lines, rows[0]["blocks_only"], rows[0]["other_differences"])
			}
			for _, l := range lines {
				if s := l.(string); !strings.Contains(s, "snmp community") && !strings.Contains(s, "prefix-list") {
					t.Errorf("a line that is no block statement: %q", s)
				}
			}
			// the same shape is the shape of the apply: file it as confirmed, as
			// the first apply of a shape is reviewed by hand
			b.sb.cfgRun("", []string{"device", "config", "shapes", "seed", "example-sw1", "--yes"}, nil, "SUDO_USER=alice")
			if b.sb.code != 0 {
				t.Fatalf("seed: %d %s", b.sb.code, b.sb.stderr())
			}
			before := b.committed()
			code, out, errs = b.apply("example-sw1", "--blocks", "--confirmed", "--yes", "--transport", transport)
			m := otherLeft.FindStringSubmatch(out)
			if code != 0 || m == nil || !strings.Contains(out, "example-sw1  applied") {
				t.Fatalf("apply: %d\n%s\n%s", code, out, errs)
			}
			got := b.committed()
			for _, want := range []string{"nms-ro-secret clients 192.0.2.50/32", "prefix-list mgmt-hosts 192.0.2.50/32", "prefix-list snmp-pollers 198.51.100.0/24"} {
				if !strings.Contains(got, want) {
					t.Errorf("the device lacks %q:\n%s", want, got)
				}
			}
			for _, not := range []string{"accounting destination", "snmp location \"Rack 4\"", "RO-CLASS"} {
				if strings.Contains(got, not) {
					t.Errorf("the apply typed %q, which is no block statement", not)
				}
			}
			if a := b.applied("example-sw1"); a == nil || a.Result != devconf.AppliedApplied {
				t.Errorf("record: %+v", a)
			}
			_ = before
			// the device is right in its blocks and differs elsewhere: nothing
			// is left to type, and the line says what is left
			code, out, errs = b.apply("example-sw1", "--check", "--blocks", "--transport", transport)
			if code != 0 || !strings.Contains(out, "no change; blocks only: "+m[1]+" other differences left") {
				t.Errorf("second check: %d\n%s\n%s", code, out, errs)
			}
			if strings.Contains(out, "no change\n") {
				t.Errorf("a bare no change:\n%s", out)
			}
			// without --blocks the device still needs the rest
			code, out, _ = b.apply("example-sw1", "--check", "--transport", transport)
			if code != 0 || strings.Contains(out, "no change") || !strings.Contains(out, "roles, aaa") {
				t.Errorf("check without --blocks: %d\n%s", code, out)
			}
		})
	}
}

// The proof of an apply of --blocks fails, naming the block statement, when the
// device does not hold it after the commit, whatever else it holds or lacks;
// the change is rolled back.
func TestBlocksOnlyApplyProofFailsOnAMissingBlockStatement(t *testing.T) {
	b := blocksBox(t)
	if code, out, errs := b.apply("example-sw1", "--check", "--blocks"); code != 0 {
		t.Fatalf("check: %d\n%s\n%s", code, out, errs)
	}
	b.sb.cfgRun("", []string{"device", "config", "shapes", "seed", "example-sw1", "--yes"}, nil, "SUDO_USER=alice")
	b.sb.hooks.applyRead = func(_ string, n int, raw string) string {
		if n != 2 {
			return raw
		}
		var keep []string
		for _, l := range strings.Split(raw, "\n") {
			if !strings.Contains(l, "nms-ro-secret clients 192.0.2.50/32") {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n")
	}
	before := b.committed()
	code, out, errs := b.apply("example-sw1", "--blocks", "--confirmed", "--yes", "--transport", "cli")
	if code == 0 || !strings.Contains(out+errs, "snmp community") || !strings.Contains(out+errs, "192.0.2.50/32") ||
		strings.Contains(out, "example-sw1  applied") {
		t.Fatalf("the proof did not fail on the missing statement: %d\n%s\n%s", code, out, errs)
	}
	if strings.Contains(out+errs, "accounting") || strings.Contains(out+errs, "location") {
		t.Errorf("the proof names what --blocks does not judge:\n%s\n%s", out, errs)
	}
	if a := b.applied("example-sw1"); a == nil || a.Result == devconf.AppliedApplied {
		t.Errorf("record: %+v", a)
	}
	if b.committed() != before {
		t.Errorf("the change stayed:\n%s", b.committed())
	}
}

// The guards judge what --blocks types: the delete of the entry that is the
// only thing the attached filter accepts the login by is held back as without
// --blocks, with the device differing in its aaa and roles, and the line says
// both.
func TestBlocksOnlyApplyHoldsBackAsWithoutAndSaysWhatIsLeft(t *testing.T) {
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
	code, out, errs := b.apply("example-sw1", "--blocks", "--check")
	if strings.Contains(out, "1 delete") || !strings.Contains(out, "no change; held back, not typed: the prefix list") ||
		!strings.Contains(out, "protect-re") || !strings.Contains(out, "127.0.0.1") || !otherLeft.MatchString(out) ||
		!strings.Contains(out, "1 with changes held back") {
		t.Errorf("exit %d\n%s\n%s", code, out, errs)
	}
	// the roles and aaa the device lacks are typed without --blocks, and the
	// entry is held back all the same
	code, out, errs = b.apply("example-sw1", "--check")
	if code != 0 || !strings.Contains(out, "roles, aaa") || !strings.Contains(out, "held back, not typed: the prefix list") || strings.Contains(out, "blocks only") {
		t.Errorf("without --blocks: %d\n%s\n%s", code, out, errs)
	}
}

// The words of the verb: --section naming no section with a block is refused
// before anything is read, and apply stays refused for a Cisco device.
func TestBlocksOnlyApplyArgumentErrors(t *testing.T) {
	sb := newSandbox(t, true)
	sb.dev("", "add", "sw-j", "192.168.1.6", "--vendor", "juniper", "--no-host-key", "--no-lookup")
	sb.dev("", "add", "sw-c", "192.168.1.5", "--vendor", "cisco", "--no-host-key", "--no-lookup")
	sb.applyCmd("", "sw-j", "--check", "--blocks", "--section", "aaa,mgmt-acl")
	if sb.code != 2 || !strings.Contains(plain(sb.err.String()), "none of the sections named by --section has one") {
		t.Errorf("apply --section: %d %q", sb.code, sb.err.String())
	}
	out := sb.applyCmd("", "sw-c", "--check", "--blocks")
	if sb.code != 1 || !strings.Contains(out, "sw-c  failed: apply is not available for Cisco devices in this release") {
		t.Errorf("cisco: %d %q", sb.code, out)
	}
}

// The line after a block is set, edited, adopted or removed names the
// --blocks form of the check: the apply's check for Junos, the plan for Cisco,
// for a scope and for a device.
func TestBlockVerbsNameTheBlocksFormOfTheCheck(t *testing.T) {
	sb := newSandbox(t, true)
	sb.dev("", "add", "sw-j", "192.168.1.6", "--vendor", "juniper", "--no-host-key", "--no-lookup")
	out := sb.blk("", "lab", "juniper", "set", "policy-options", "--file", sb.blockFile("po.txt", poBlockBoth), "--yes")
	if want := "What the devices need: tacctl device config pull --scope lab, then tacctl device config apply --scope lab --check --blocks."; !strings.Contains(out, want) {
		t.Errorf("junos scope:\n%s", out)
	}
	out = sb.blk("", "lab", "cisco", "set", "system", "--file", sb.blockFile("sys.txt", "clock timezone UTC 0\nip domain name lab.example.net\n"), "--yes")
	if want := "What the devices need: tacctl device config pull --scope lab, then tacctl device config plan --scope lab --blocks."; !strings.Contains(out, want) {
		t.Errorf("cisco scope:\n%s", out)
	}
	out = plain(sb.cfgRun("", []string{"device", "block", "sw-j", "set", "policy-options", "--file", sb.blockFile("po2.txt", poBlockBoth), "--yes"}, nil, "SUDO_USER=alice"))
	if want := "then tacctl device config apply sw-j --check --blocks."; !strings.Contains(out, want) {
		t.Errorf("junos device (%d):\n%s%s", sb.code, out, sb.stderr())
	}
}

// --differs with --blocks, after --pull, keeps the devices whose blocks differ
// and leaves out the one whose blocks are right although it differs elsewhere.
func TestBlocksOnlyApplyPullDiffers(t *testing.T) {
	b := blocksBoxOn(t, true)
	code, out, errs := b.apply("--pull", "--differs", "--blocks", "--check")
	if code != 0 || !strings.Contains(out, "0 devices") || !strings.Contains(out, "skipped 1 (example-sw1)") || !strings.Contains(out, "the blocks of the fresh pull match what tacctl renders") || strings.Contains(out, "fresh pull matches") || strings.Contains(out, "checked:") {
		t.Errorf("blocks right: %d\n%s\n%s", code, out, errs)
	}
	code, out, errs = b.apply("--pull", "--differs", "--check")
	if code != 0 || !strings.Contains(out, "example-sw1  checked:") {
		t.Errorf("without --blocks: %d\n%s\n%s", code, out, errs)
	}
	b = blocksBox(t)
	code, out, errs = b.apply("--pull", "--differs", "--blocks", "--check")
	if code != 0 || !strings.Contains(out, "example-sw1  checked:") || !otherLeft.MatchString(out) {
		t.Errorf("blocks lack: %d\n%s\n%s", code, out, errs)
	}
}
