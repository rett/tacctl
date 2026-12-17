package cli

// The lock-out guard through the real command (D343): every case is a device
// whose filter accepts the apply's own login (127.0.0.1, the address the fake
// device is reached from) or the answers of its authentication server, and a
// block that would take that away. The apply types nothing of it, says why, and
// the device keeps what it had.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	lkRE   = "set firewall family inet filter protect-re term "
	lkRest = lkRE + "rest then discard\n"
	lkLo0  = "set interfaces lo0 unit 0 family inet filter input protect-re\n"
	// the login is accepted by source, protocol and port
	lkSSH    = lkRE + "ssh from source-address 127.0.0.0/8\n" + lkRE + "ssh from protocol tcp\n" + lkRE + "ssh from destination-port ssh\n"
	lkAccept = lkRE + "ssh then accept\n"
	lkNoSSH  = lkRE + "no-ssh from protocol tcp\n" + lkRE + "no-ssh then discard\ninsert firewall family inet filter protect-re term no-ssh before term ssh\n"
	// a filter named common, applied before protect-re
	lkCommon = "set firewall family inet filter common term "
	lkLists  = "set interfaces lo0 unit 0 family inet filter input-list common\nset interfaces lo0 unit 0 family inet filter input-list protect-re\n"
)

// lockoutBox is an apply box whose device has the statements beside the
// fixture's own, with no other filter on lo0.
func lockoutBox(t *testing.T, device string) *applyBox {
	t.Helper()
	b := newApplyBox(t)
	b.register("example-sw1")
	path := filepath.Join(b.dir, "config.set")
	cur, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var keep []string
	for _, l := range strings.Split(string(cur), "\n") {
		if !strings.Contains(l, "filter input MGMT-ACL") {
			keep = append(keep, l)
		}
	}
	if err := os.WriteFile(path, []byte(strings.Join(keep, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	// a login that is shown an interface is shown the interfaces
	b.ownConfig("set interfaces me0 unit 0 family inet address 192.0.2.10/24\n" + device)
	return b
}

// applyBlock stores the block, checks and applies its section, and returns what
// the two said.
func (b *applyBox) applyBlock(kind, text string) (check, apply string) {
	b.t.Helper()
	b.block(kind, text)
	_, out, errs := b.apply("example-sw1", "--section", kind, "--check")
	check = out + errs
	b.sb.cfgRun("", []string{"device", "config", "shapes", "seed", "example-sw1", "--yes"}, nil, "SUDO_USER=alice")
	_, out, errs = b.apply("example-sw1", "--section", kind, "--confirmed", "--yes")
	return check, out + errs
}

func TestApplyNeverCutsTheLoginOff(t *testing.T) {
	for _, c := range []struct {
		name, device, kind, block string
		// bad must not reach the device, gone must stay there
		bad, gone string
		// why is what the check and the apply say
		why string
	}{
		{name: "a discard of the device's own address before an ssh term that names it", kind: "firewall",
			device: lkSSH + lkRE + "ssh from destination-address 192.0.2.10/32\n" + lkAccept + lkRest + lkLo0,
			block: lkRE + "no-ssh from destination-address 192.0.2.10/32\n" + lkRE + "no-ssh from protocol tcp\n" + lkRE + "no-ssh from destination-port ssh\n" +
				lkRE + "no-ssh then discard\ninsert firewall family inet filter protect-re term no-ssh before term ssh\n",
			bad: "term no-ssh then discard", why: "may accept tcp from 127.0.0.1 to port 22"},
		{name: "an entry added to the destination list a discard reads", kind: "policy-options",
			device: "set policy-options prefix-list no-ssh-to 192.0.2.99/32\n" + lkRE + "deny from destination-prefix-list no-ssh-to\n" + lkRE + "deny from protocol tcp\n" +
				lkRE + "deny from destination-port ssh\n" + lkRE + "deny then discard\n" + lkSSH + lkAccept + lkRest + lkLo0,
			block: "set policy-options prefix-list no-ssh-to 192.0.2.10/32\n",
			bad:   "no-ssh-to 192.0.2.10/32", why: "its term deny, which this plan types or whose list it changes, may meet it"},
		{name: "an entry taken from the destination list the ssh term reads", kind: "policy-options",
			device: "set policy-options prefix-list own-addr 192.0.2.10/32\nset policy-options prefix-list own-addr 192.0.2.99/32\n" +
				lkSSH + lkRE + "ssh from destination-prefix-list own-addr\n" + lkAccept + lkRest + lkLo0,
			block: "absent policy-options prefix-list own-addr 192.0.2.10/32\n",
			gone:  "own-addr 192.0.2.10/32", why: "could be cut off"},
		{name: "longest match: a /32 in a discard beside a wider except", kind: "firewall",
			device: lkSSH + lkAccept + lkRest + lkLo0,
			block: lkRE + "drop from source-address 127.0.0.0/8 except\n" + lkRE + "drop from source-address 127.0.0.1/32\n" + lkRE + "drop then discard\n" +
				"insert firewall family inet filter protect-re term drop before term ssh\n",
			bad: "term drop then discard", why: "by its term ssh and would not after this plan"},
		{name: "longest match: the /32 of the list that beats a wider except", kind: "policy-options",
			device: "set policy-options prefix-list mgmt-hosts 127.0.0.1/32\nset policy-options prefix-list mgmt-hosts 192.0.2.50/32\n" +
				lkRE + "ssh from source-prefix-list mgmt-hosts\n" + lkRE + "ssh from source-address 127.0.0.0/8 except\n" + lkAccept + lkRest + lkLo0,
			block: "absent policy-options prefix-list mgmt-hosts 127.0.0.1/32\n",
			gone:  "mgmt-hosts 127.0.0.1/32", why: "by its term ssh and would not after this plan"},
		{name: "a discard in the first filter of an input-list", kind: "firewall",
			device: lkCommon + "icmp from protocol icmp\n" + lkCommon + "icmp then accept\n" + lkSSH + lkAccept + lkRest + lkLists,
			block: lkCommon + "no-ssh from destination-port ssh\n" + lkCommon + "no-ssh from protocol tcp\n" +
				lkCommon + "no-ssh then discard\ninsert firewall family inet filter common term no-ssh after term icmp\n",
			bad: "term no-ssh then discard", why: "the unit applies other filters in the same direction"},
		{name: "an entry of the list a discard of the first filter of an input-list reads", kind: "policy-options",
			device: "set policy-options prefix-list blocked 203.0.113.9/32\n" + lkCommon + "deny from source-prefix-list blocked\n" +
				lkCommon + "deny then discard\n" + lkSSH + lkAccept + lkRest + lkLists,
			block: "set policy-options prefix-list blocked 127.0.0.0/8\n",
			bad:   "blocked 127.0.0.0/8", why: "the unit applies other filters in the same direction"},
		{name: "a filter nested in the one that is applied", kind: "firewall",
			device: lkSSH + lkAccept + "set firewall family inet filter outer term sub filter protect-re\nset firewall family inet filter outer term rest then discard\n" +
				"set interfaces lo0 unit 0 family inet filter input outer\n",
			block: lkNoSSH, bad: "term no-ssh then discard", why: "nested in the filter outer"},
		{name: "the applied filter is written in the older form", kind: "firewall",
			device: strings.ReplaceAll(lkSSH+lkAccept+lkRest, "firewall family inet filter", "firewall filter") + lkLo0,
			block: lkRE + "icmp from protocol icmp\n" + lkRE + "icmp then accept\n" + lkRest +
				"insert firewall family inet filter protect-re term icmp before term rest\n",
			bad: "firewall family inet filter protect-re", why: "in the older form, 'firewall filter protect-re' without the family"},
		{name: "a policer the device does not have", kind: "firewall",
			device: lkSSH + lkAccept + lkRest + lkLo0,
			block:  lkRE + "ssh then policer no-such-policer\n",
			bad:    "no-such-policer", why: "uses the policer no-such-policer, which the device does not have"},
		{name: "a filter whose name has a blank", kind: "policy-options",
			device: "set policy-options prefix-list blocked 203.0.113.9/32\n" +
				strings.ReplaceAll(lkRE+"deny from source-prefix-list blocked\n"+lkRE+"deny then discard\n"+lkSSH+lkAccept+lkRest+lkLo0, "protect-re", "\"protect re\""),
			block: "set policy-options prefix-list blocked 127.0.0.0/8\n",
			bad:   "blocked 127.0.0.0/8", why: "the firewall filter protect re (applied on lo0 unit 0 family inet input) accepts tcp from 127.0.0.1"},
		{name: "a filter of a family that is not evaluated", kind: "policy-options",
			device: "set policy-options prefix-list blocked 203.0.113.9/32\nset firewall family ethernet-switching filter port-in term deny from source-prefix-list blocked\n" +
				"set firewall family ethernet-switching filter port-in term deny then discard\nset firewall family ethernet-switching filter port-in term rest then accept\n" +
				"set interfaces ge-0/0/1 unit 0 family ethernet-switching filter input port-in\n",
			block: "set policy-options prefix-list blocked 127.0.0.0/8\n",
			bad:   "blocked 127.0.0.0/8", why: "is of family ethernet-switching, which tacctl does not evaluate"},
		{name: "the answers of a server only the device's own configuration has", kind: "policy-options",
			device: "set system tacplus-server 192.0.2.20 timeout 5\nset policy-options prefix-list aaa-hosts 192.0.2.20/32\nset policy-options prefix-list aaa-hosts 192.0.2.99/32\n" +
				lkSSH + lkAccept + lkRE + "aaa from source-prefix-list aaa-hosts\n" + lkRE + "aaa from protocol tcp\n" + lkRE + "aaa from source-port tacacs\n" + lkRE + "aaa then accept\n" +
				lkRest + lkLo0,
			block: "absent policy-options prefix-list aaa-hosts 192.0.2.20/32\n",
			gone:  "aaa-hosts 192.0.2.20/32", why: "the tacplus server 192.0.2.20 (tcp from port 49), one of the device's own configuration could be cut off"},
		{name: "a certain discard", kind: "firewall",
			device: lkSSH + lkAccept + lkRest + lkLo0,
			block:  lkNoSSH, bad: "term no-ssh then discard", why: "by its term ssh and would not after this plan"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := lockoutBox(t, c.device)
			check, apply := b.applyBlock(c.kind, c.block)
			for what, text := range map[string]string{"--check": check, "the apply": apply} {
				if !strings.Contains(strings.Join(strings.Fields(text), " "), c.why) {
					t.Errorf("%s does not say %q:\n%s", what, c.why, text)
				}
			}
			got := b.committed()
			if c.bad != "" && strings.Contains(got, c.bad) {
				t.Errorf("%q was committed on the device", c.bad)
			}
			if c.gone != "" && !strings.Contains(got, c.gone) {
				t.Errorf("%q was removed from the device", c.gone)
			}
		})
	}
}

// The changes an ordinary rollout makes are typed, and committed.
func TestApplyTypesAnOrdinaryRollout(t *testing.T) {
	list := "set policy-options prefix-list mgmt-hosts 127.0.0.1/32\n"
	one := lkRE + "allow from source-prefix-list mgmt-hosts\n" + lkRE + "allow then accept\n"
	snmp := lkRE + "snmp from source-address 192.0.2.50/32\n" + lkRE + "snmp from protocol udp\n" + lkRE + "snmp from destination-port snmp\n" + lkRE +
		"snmp then accept\ninsert firewall family inet filter protect-re term snmp after term allow\n"
	for where, attach := range map[string]string{
		"lo0":             lkLo0,
		"an input-list":   lkCommon + "icmp from protocol icmp\n" + lkCommon + "icmp then accept\n" + lkLists,
		"a filter's term": "set firewall family inet filter outer term sub filter protect-re\nset interfaces lo0 unit 0 family inet filter input outer\n",
	} {
		t.Run(where, func(t *testing.T) {
			b := lockoutBox(t, list+one+attach)
			if _, out := b.applyBlock("firewall", snmp); !strings.Contains(b.committed(), "term snmp then accept") {
				t.Errorf("the SNMP term was not typed:\n%s", out)
			}
			// the range that replaces the entry covers the login
			if _, out := b.applyBlock("policy-options", "set policy-options prefix-list mgmt-hosts 127.0.0.0/8\nset policy-options prefix-list mgmt-hosts 192.0.2.51/32\n"+
				"absent policy-options prefix-list mgmt-hosts 127.0.0.1/32\n"); !strings.Contains(b.committed(), "mgmt-hosts 192.0.2.51/32") || strings.Contains(b.committed(), "mgmt-hosts 127.0.0.1/32") {
				t.Errorf("the entries were not swapped:\n%s", out)
			}
		})
	}
}

// The login's group may not see the interfaces: what is applied where is not
// known, and a change that may lose the login is held back for it; one that
// can only widen what the filter accepts is typed.
func TestApplyOfALoginThatIsNotShownTheInterfaces(t *testing.T) {
	for _, pattern := range []string{"interfaces", "inter.*", "interfaces lo0 .*"} {
		b := lockoutBox(t, lkSSH+lkAccept+lkRest)
		b.sb.cfgRun("", []string{"group", "junos", "superuser", "deny-configuration", "add", pattern}, nil)
		check, apply := b.applyBlock("firewall", lkNoSSH)
		for _, text := range []string{check, apply} {
			if !strings.Contains(strings.Join(strings.Fields(text), " "), "the login this device was read with is not shown its interfaces hierarchy") {
				t.Errorf("%s: not said:\n%s", pattern, text)
			}
		}
		if strings.Contains(b.committed(), "no-ssh") {
			t.Errorf("%s: the term was typed", pattern)
		}
	}
	b := lockoutBox(t, lkSSH+lkAccept+lkRest)
	b.sb.cfgRun("", []string{"group", "junos", "superuser", "deny-configuration", "add", "interfaces"}, nil)
	if _, out := b.applyBlock("firewall", lkRE+"icmp from protocol icmp\n"+lkRE+"icmp then accept\ninsert firewall family inet filter protect-re term icmp before term rest\n"); !strings.Contains(b.committed(), "term icmp then accept") {
		t.Errorf("an accepting term was not typed:\n%s", out)
	}
}

// Behind a NAT the device sees the login from another address than the one
// the apply connects from (127.0.0.1): the filter on lo0 does not accept
// 127.0.0.1, so the removal of the entry the login really comes in by is held
// back, the apply says that the device seems to see the login from another
// address, and an entry added to the list is still typed.
func TestApplyBehindANAT(t *testing.T) {
	nat := "set policy-options prefix-list mgmt-hosts 203.0.113.5/32\nset policy-options prefix-list mgmt-hosts 198.51.100.0/24\n" +
		lkRE + "t1 from source-prefix-list mgmt-hosts\n" + lkRE + "t1 then accept\n" + lkLo0
	b := lockoutBox(t, nat)
	check, apply := b.applyBlock("policy-options", "absent policy-options prefix-list mgmt-hosts 203.0.113.5/32\n")
	for what, text := range map[string]string{"--check": check, "the apply": apply} {
		text = strings.Join(strings.Fields(text), " ")
		for _, want := range []string{"seems to see your login from another address than 127.0.0.1", "the address this apply connects from", "does not accept a login from it",
			"plan with --from <the address the device sees>", "held back, not typed"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s does not say %q:\n%s", what, want, text)
			}
		}
	}
	if !strings.Contains(b.committed(), "mgmt-hosts 203.0.113.5/32") {
		t.Errorf("the entry the login comes in by was removed:\n%s", apply)
	}
	if _, out := b.applyBlock("policy-options", "set policy-options prefix-list mgmt-hosts 192.0.2.51/32\n"); !strings.Contains(b.committed(), "mgmt-hosts 192.0.2.51/32") {
		t.Errorf("the entry added was not typed:\n%s", out)
	}
}
