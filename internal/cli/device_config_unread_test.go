package cli

// A block the pull has not read is not a block the device holds (0.2.31 D344):
// a device whose last pull predates a block (a section set after the pull, a
// list or a filter the block gained, a hierarchy its login could not see) is
// not ok. Every reader of the staleness says so alike: 'device config list',
// 'device list --differs', the config report, and --differs and --stale of the
// plan and the apply. Through the real commands, with the project's fake
// device. A device with no block is the same as before.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const unreadFirewall = "set firewall family inet filter protect-re term allow from source-prefix-list mgmt-hosts\n" +
	"set firewall family inet filter protect-re term allow then accept\n"

// unreadBox is a box with one Junos device that agrees with what tacctl
// renders: the device holds the rendering of the scope as it is now (the
// policy-options block of before and the firewall block, when given), and the
// device is pulled.
func unreadBox(t *testing.T, policy, firewall string) *pullBox {
	t.Helper()
	b := newPullBox(t)
	b.devices([3]string{"lab-j", "192.168.1.20", "juniper"})
	if policy != "" {
		b.setPolicyBlock(policy)
	}
	if firewall != "" {
		b.sb.blk("", "lab", "juniper", "set", "firewall", "--file", b.sb.blockFile("fw.txt", firewall), "--yes")
		b.sb.expect(0, "", "")
	}
	text := b.expected("lab-j")
	b.serve("juniper", text)
	b.servePlain(text)
	b.mustRun("device", "config", "pull", "lab-j")
	return b
}

// unreadCommands are the readers of the staleness that select devices: each
// names the device when it differs.
var unreadCommands = [][]string{
	{"device", "config", "plan", "--scope", "lab", "--differs"},
	{"device", "config", "plan", "--scope", "lab", "--stale"},
	{"device", "config", "diff", "--scope", "lab", "--differs"},
	{"device", "config", "diff", "--scope", "lab", "--stale"},
	{"device", "config", "list", "--differs"},
	{"device", "config", "list", "--stale"},
	{"device", "list", "--differs"},
}

// atState checks the device is selected (or not) by each reader.
func (b *pullBox) atState(want bool, why string) {
	b.t.Helper()
	for _, args := range unreadCommands {
		out := b.run(args...)
		if got := strings.Contains(out, "lab-j"); got != want {
			b.t.Errorf("%s: %s selects the device: %v, want %v\n%s%s", why, strings.Join(args, " "), got, want, out, b.sb.stderr())
		}
	}
}

// configState is what 'device config list --json' says of the device.
func (b *pullBox) configJSON(name ...string) (state string, differs []string, unread map[string]string) {
	b.t.Helper()
	out := b.run(append([]string{"device", "config", "list", "--json"}, name...)...)
	var rows []struct {
		Name      string            `json:"name"`
		State     string            `json:"state"`
		DiffersIn []string          `json:"differs_in"`
		UnreadIn  map[string]string `json:"unread_in"`
	}
	if err := json.Unmarshal([]byte(out[:strings.LastIndex(out, "]")+1]), &rows); err != nil || len(rows) != 1 {
		b.t.Fatalf("config list --json: %v\n%s", err, out)
	}
	return rows[0].State, rows[0].DiffersIn, rows[0].UnreadIn
}

// reportState is the config report's word for the device.
func (b *pullBox) reportState() string {
	b.t.Helper()
	home := filepath.Join(b.sb.dir, "home")
	b.sb.hooks.sshAccountOf = func(name string) (sshAccount, error) {
		return sshAccount{UID: 1000, GID: 1000, Home: filepath.Join(home, name)}, nil
	}
	out := b.run("device", "reports", "generate", "--type", "config", "--format", "csv", "--stdout")
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "lab-j,") {
			return strings.Split(l, ",")[2]
		}
	}
	b.t.Fatalf("no row of lab-j in the config report: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	return ""
}

// A block set, grown by a list or by a filter after the pull: the device is
// not ok in any reader, says what the pull has not read, and is ok again after
// the next pull. Before the block grew the device is left out by every reader.
func TestStaleCountsABlockThePullHasNotRead(t *testing.T) {
	for _, tc := range []struct {
		name             string
		policy, firewall string // the blocks at the pull
		block            string // the block set after it
		text             string
		section, why     string // the section it is read in
	}{
		{"new section", "", "", "policy-options", poBlockOne, "policy-options", "not read"},
		{"grown list", poBlockOne, "", "policy-options", poBlockBoth, "policy-options", "not read"},
		{"new filter", poBlockOne, unreadFirewall, "firewall",
			unreadFirewall + "set firewall family inet filter protect-re6 term allow then accept\n", "firewall", "not read"},
		{"new firewall section", poBlockOne, "", "firewall", unreadFirewall, "firewall", "not read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := unreadBox(t, tc.policy, tc.firewall)
			b.atState(false, "before the block grew")
			if st, _, _ := b.configJSON(); st != "ok" {
				t.Fatalf("before: %s", st)
			}
			if st := b.reportState(); st != "ok" {
				t.Fatalf("the report before: %s", st)
			}
			b.sb.blk("", "lab", "juniper", "set", tc.block, "--file", b.sb.blockFile("grown.txt", tc.text), "--yes")
			b.sb.expect(0, "", "")

			b.atState(true, "after the block grew")
			st, in, unread := b.configJSON()
			if st != "differs" || len(in) != 1 || in[0] != tc.section || unread[tc.section] != tc.why {
				t.Errorf("config list --json: %s %v %v", st, in, unread)
			}
			if out := b.run("device", "config", "list"); !strings.Contains(out, tc.section+" ("+tc.why+")") {
				t.Errorf("the row does not say what was not read:\n%s", out)
			}
			if st := b.reportState(); st != "differs" {
				t.Errorf("the report after: %s", st)
			}
			// a pull reads it
			b.serve("juniper", b.expected("lab-j"))
			b.servePlain(b.expected("lab-j"))
			b.mustRun("device", "config", "pull", "lab-j")
			b.atState(false, "after the pull")
		})
	}
}

// A device with no block is unchanged: nothing is unread, so it is ok when
// it agrees, and differs, naming the section and no reason of "not read", when
// it does not.
func TestStaleWithoutBlocksIsUnchanged(t *testing.T) {
	b := unreadBox(t, "", "")
	b.atState(false, "no block")
	if st, in, un := b.configJSON(); st != "ok" || len(in) != 0 || len(un) != 0 {
		t.Errorf("%s %v %v", st, in, un)
	}
	var kept []string
	dropped := false
	for _, l := range strings.Split(strings.TrimSpace(b.expected("lab-j")), "\n") {
		if !dropped && strings.HasPrefix(l, "set system authentication-order") {
			dropped = true
			continue
		}
		kept = append(kept, l)
	}
	text := strings.Join(kept, "\n") + "\n"
	b.serve("juniper", text)
	b.servePlain(text)
	b.mustRun("device", "config", "pull", "lab-j")
	b.atState(true, "a device that differs")
	if st, in, un := b.configJSON(); st != "differs" || len(in) == 0 || len(un) != 0 {
		t.Errorf("%s %v %v", st, in, un)
	}
}

// A policy-options hierarchy the login of the pull could not see is read
// empty: the device is not known to agree, so it differs (not visible), until
// a pull by a login that sees it. A pull by that login again changes nothing:
// 'apply --pull --differs' therefore does not count it as a difference (it
// would select the device for ever) and does not call it a match either.
func TestStaleCountsAHierarchyTheLoginCouldNotSee(t *testing.T) {
	b := planBoxPolicy(t, poBlockOne, "")
	b.asLoginWithoutRouting()
	b.mustRun("device", "config", "pull", "lab-j")
	b.asSuperuser()
	b.atState(true, "hidden")
	st, in, unread := b.configJSON()
	if st != "differs" || len(in) != 1 || in[0] != "policy-options" || unread["policy-options"] != "not visible" {
		t.Errorf("config list --json: %s %v %v", st, in, unread)
	}
	if out := b.run("device", "config", "list"); !strings.Contains(out, "policy-options (not visible)") {
		t.Errorf("the row:\n%s", out)
	}
	// pulled by a login that sees it, the entry the device lacks is a
	// difference of the section, and nothing is unread
	b.mustRun("device", "config", "pull", "lab-j")
	if st, in, unread := b.configJSON(); st != "differs" || len(in) != 1 || in[0] != "policy-options" || len(unread) != 0 {
		t.Errorf("after a pull that sees it: %s %v %v", st, in, unread)
	}
}

// 'apply --pull --differs' pulls first and selects from the fresh records. A
// hierarchy the login of that pull cannot see is the same after any pull by
// the login: it does not select the device for ever, and the device is not
// reported as matching either: it was not compared.
func TestApplyPullDiffersDoesNotKeepAHiddenHierarchyForEver(t *testing.T) {
	b := newApplyBox(t)
	b.register("example-sw1")
	b.sb.blk("", "lab", "juniper", "set", "policy-options", "--file", b.sb.blockFile("po.txt", poBlockBoth), "--yes")
	b.sb.blk("", "lab", "juniper", "set", "snmp", "--file", b.sb.blockFile("snmp.txt", blocksSNMPBlock), "--yes")
	b.sb.expect(0, "", "")
	// the device holds the snmp block and none of the policy-options lists
	// (what a login that is not shown them reads)
	path := filepath.Join(b.dir, "config.set")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(text, []byte(blocksSNMPBlock)...), 0o644); err != nil {
		t.Fatal(err)
	}
	// alice applies, as a login whose class has no routing-control
	b.asLoginWithoutRouting()
	b.sb.write("state/tacctl.yaml", strings.Replace(b.sb.read("state/tacctl.yaml"), "operator: engineer", "operator: superuser", 1), 0o600)
	if out := b.run("device", "config", "pull", "example-sw1"); b.sb.code != 0 {
		t.Fatalf("pull: %d\n%s%s", b.sb.code, out, b.sb.stderr())
	}
	if st, _, un := b.configJSON(); st != "differs" || un["policy-options"] != "not visible" {
		t.Fatalf("after the pull: %s %v", st, un)
	}
	{
		code, out, errs := b.apply("--pull", "--differs", "--blocks", "--check")
		if code != 0 || !strings.Contains(out, "0 devices") || strings.Contains(out, "checked:") ||
			!strings.Contains(out, "could not be compared with what tacctl renders after the pull") || strings.Contains(out, "match what tacctl renders") {
			t.Errorf("%d\n%s\n%s", code, out, errs)
		}
	}
}
