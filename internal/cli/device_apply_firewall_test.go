package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 'device config apply' plans the firewall block from the read it made itself,
// with where the filter is applied: a term with its place is typed, and the
// section is not left out for a record of the filters it never had.
func TestApplyPlansTheFirewallBlockFromItsOwnRead(t *testing.T) {
	b := newApplyBox(t)
	b.register("example-sw1")
	own := "set policy-options prefix-list mgmt-hosts 198.51.100.0/24\n" +
		"set firewall family inet filter protect-re term allow from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter protect-re term allow then accept\n" +
		"set firewall family inet filter protect-re term rest then discard\n" +
		"set interfaces lo0 unit 0 family inet filter input protect-re\n"
	path := filepath.Join(b.dir, "config.set")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(text, []byte(own)...), 0o644); err != nil {
		t.Fatal(err)
	}
	b.sb.blk("", "lab", "juniper", "set", "firewall", "--file", b.sb.blockFile("fw.txt",
		"set firewall family inet filter protect-re term icmp from protocol icmp\n"+
			"set firewall family inet filter protect-re term icmp then accept\n"+
			"insert firewall family inet filter protect-re term icmp before term rest\n"), "--yes")
	b.sb.expect(0, "", "")
	code, out, errs := b.apply("example-sw1", "--section", "firewall", "--check")
	if code != 0 || !strings.Contains(out, "(firewall: 2 set, 0 delete, 1 insert)") {
		t.Errorf("exit %d\n%s\n%s", code, out, errs)
	}
}
