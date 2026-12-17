package cli

import (
	"strings"
	"testing"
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
