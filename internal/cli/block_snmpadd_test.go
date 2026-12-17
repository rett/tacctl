package cli

// A scope's snmp block with 'add' lines: check, set, show, list, and what none
// of them prints (0.2.31).

import (
	"strings"
	"testing"
)

const verbSNMPAddFile = "set snmp community nms-ro-secret authorization read-only\nset snmp community nms-ro-secret clients 192.0.2.50/32\n" +
	"add snmp community poller-ro-secret clients 192.0.2.60/32\nadd snmp community poller-ro-secret clients 198.51.100.0/24 restrict\n"

func TestScopeBlockSNMPAddCheckSetShowList(t *testing.T) {
	sb := newSandbox(t, true)
	const own, added = "nms-ro-secret", "poller-ro-secret"
	f := sb.blockFile("snmp.txt", verbSNMPAddFile)

	out := sb.blk("", "lab", "juniper", "check", "snmp", "--file", f)
	for _, want := range []string{"Stated once in force (a community added to is not owned): 1 community, 1 community added to (not owned)", "ok."} {
		if sb.code != 0 || !strings.Contains(out, want) {
			t.Errorf("check lacks %q (exit %d):\n%s", want, sb.code, out)
		}
	}
	noneOf(t, "check", out+sb.stderr(), own, added)

	out = sb.blk("y\n", "lab", "juniper", "set", "snmp", "--file", f)
	if sb.code != 0 || !strings.Contains(out, "The snmp block of scope 'lab' is set (") {
		t.Fatalf("set: %d\n%s%s", sb.code, out, sb.stderr())
	}
	noneOf(t, "set", out+sb.stderr(), own, added)
	if got := sb.read("state/blocks/lab/juniper/snmp"); got != verbSNMPAddFile {
		t.Errorf("the file is not the text as given:\n%q", got)
	}

	out = sb.blk("", "lab", "juniper", "show", "snmp")
	for _, want := range []string{"set snmp community <secret:1> clients 192.0.2.50/32\n",
		"add snmp community <secret:2> clients 192.0.2.60/32\n", "add snmp community <secret:2> clients 198.51.100.0/24 restrict\n"} {
		if sb.code != 0 || !strings.Contains(out, want) {
			t.Errorf("show lacks %q:\n%s", want, out)
		}
	}
	noneOf(t, "show", out, own, added)
	out = sb.blk("", "lab", "juniper", "show", "snmp", "--reveal")
	if !strings.Contains(out, verbSNMPAddFile) {
		t.Errorf("show --reveal:\n%s", out)
	}

	out = sb.blk("", "lab", "juniper", "list")
	if !strings.Contains(out, "1 community, 1 community added to (not owned)") {
		t.Errorf("list:\n%s", out)
	}
	noneOf(t, "list", out, own, added)
}

func TestScopeBlockSNMPAddRefusals(t *testing.T) {
	sb := newSandbox(t, true)
	for name, text := range map[string]string{
		"both":   "set snmp community nms-ro-secret clients 192.0.2.50/32\nadd snmp community nms-ro-secret clients 192.0.2.51/32\n",
		"slash0": "add snmp community nms-ro-secret clients 0.0.0.0/0\n",
		"other":  "add snmp community nms-ro-secret authorization read-write\n",
	} {
		f := sb.blockFile("snmp-"+name+".txt", text)
		out := sb.blk("", "lab", "juniper", "check", "snmp", "--file", f)
		if sb.code == 0 {
			t.Errorf("%s: a refusal exits 0:\n%s", name, out)
		}
		noneOf(t, name, out+sb.stderr(), "nms-ro-secret")
	}
}
