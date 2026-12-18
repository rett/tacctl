package cli

// The firewall block (Junos filter terms, add-only) through the verbs of
// 'scope block': the same verbs as the other blocks, the refusals that name
// what the block takes (and the D340 one, the attachment), a block that holds
// no secret, and the adopt that is not offered.

import (
	"os"
	"strings"
	"testing"
)

const (
	fwFile = "# terms of the scope's own filters\n" +
		"set firewall family inet filter protect-re term allow-snmp from source-prefix-list snmp-pollers\n" +
		"set firewall family inet filter protect-re term allow-snmp from protocol udp\n" +
		"set firewall family inet filter protect-re term allow-snmp from destination-port snmp\n" +
		"set firewall family inet filter protect-re term allow-snmp then accept\n" +
		"insert firewall family inet filter protect-re term allow-snmp before term deny-rest\n" +
		"set firewall family inet6 filter protect-re6 term allow-ssh from next-header tcp\n" +
		"set firewall family inet6 filter protect-re6 term allow-ssh from destination-port ssh\n" +
		"set firewall family inet6 filter protect-re6 term allow-ssh then accept\n"
)

func TestScopeFirewallSetShowCheckListRemove(t *testing.T) {
	sb := newSandbox(t, true)
	f := sb.blockFile("fw.txt", fwFile)

	out := sb.blk("", "lab", "juniper", "check", "firewall", "--file", f)
	if sb.code != 0 || !strings.Contains(out, "ok.") {
		t.Errorf("check (exit %d):\n%s%s", sb.code, out, sb.stderr())
	}
	if _, err := os.Stat(sb.path("state", "blocks")); !os.IsNotExist(err) {
		t.Errorf("check wrote the store: %v", err)
	}

	out = sb.blk("y\n", "lab", "juniper", "set", "firewall", "--file", f)
	if sb.code != 0 || !strings.Contains(out, "The firewall block of scope 'lab' is set (") {
		t.Fatalf("set: %d\n%s%s", sb.code, out, sb.stderr())
	}
	if o := sb.overrides(); !strings.Contains(o, "- firewall\n") {
		t.Errorf("the manifest:\n%s", o)
	}

	// nothing in it is secret: show and --reveal are not logged as secret reads
	out = sb.blk("", "lab", "juniper", "show", "firewall")
	if sb.code != 0 || !strings.Contains(out, "set firewall family inet filter protect-re term allow-snmp then accept\n") ||
		!strings.Contains(out, "insert firewall family inet filter protect-re term allow-snmp before term deny-rest\n") {
		t.Errorf("show: %d\n%s", sb.code, out)
	}
	sb.blk("", "lab", "juniper", "show", "firewall", "--reveal")
	if sb.logged("secret-read") != 0 {
		t.Errorf("a secret read was logged for a block with no secret: %q", sb.runner.Argvs())
	}

	out = sb.blk("", "lab", "juniper", "list")
	for _, want := range []string{"firewall", "in force", "2 filters, 2 terms"} {
		if !strings.Contains(out, want) {
			t.Errorf("list lacks %q:\n%s", want, out)
		}
	}

	sb.blk("y\n", "lab", "juniper", "remove", "firewall")
	sb.expect(0, "is removed", "")
}

// Each refusal names its line and what the block takes, and writes nothing.
func TestScopeFirewallRefusals(t *testing.T) {
	sb := newSandbox(t, true)
	for _, c := range []struct{ name, text, err string }{
		{"interfaces", "set firewall family inet filter f term t then accept\nset interfaces lo0 unit 0 family inet filter input f\n", "line 2:"},
		{"filter attachment", "set firewall family inet filter f term t then accept\nset firewall family inet filter f interface-specific\n", "line 2:"},
		{"unknown match", "set firewall family inet filter f term t from ttl 1\n", "line 1:"},
		{"unknown action", "set firewall family inet filter f term t then forwarding-class gold\n", "line 1:"},
		{"two terminating actions", "set firewall family inet filter f term t then accept\nset firewall family inet filter f term t then discard\n", "line"},
		{"bad family", "set firewall family ccc filter f term t then accept\n", "line 1:"},
		{"not a statement", "filter f term t then accept\n", "line 1:"},
	} {
		f := sb.blockFile("bad.txt", c.text)
		sb.blk("", "lab", "juniper", "set", "firewall", "--file", f, "--yes")
		if sb.code != 1 || !strings.Contains(sb.stderr()+plain(sb.out.String()), c.err) {
			t.Errorf("%s: exit %d\nstdout %s\nstderr %s", c.name, sb.code, plain(sb.out.String()), sb.stderr())
		}
	}
	if _, err := os.Stat(sb.path("state", "blocks")); !os.IsNotExist(err) {
		t.Errorf("a refusal wrote the store: %v", err)
	}
}

// IOS has no firewall block, and a Junos device's own file follows the same
// verbs under 'device block'.
func TestFirewallBlockIsJunosOnly(t *testing.T) {
	sb := newSandbox(t, true)
	f := sb.blockFile("fw.txt", fwFile)
	sb.blk("", "lab", "cisco", "check", "firewall", "--file", f)
	if sb.code != 1 {
		t.Errorf("a firewall block of an IOS scope: exit %d %s", sb.code, sb.stderr())
	}
	if _, err := os.Stat(sb.path("state", "blocks")); !os.IsNotExist(err) {
		t.Errorf("a refusal wrote the store: %v", err)
	}
}
