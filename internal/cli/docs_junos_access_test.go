package cli

// docs/devices/junos-management-access.md shows blocks for a network engineer
// to copy: its fenced code blocks marked "junos-block <block> [<tag>]" are read
// out of the page here and put through 'scope block ... check' as the page
// says, so that no example can rot: a block that stops passing the check, a
// name the owner decided is free that the page gives a meaning, or a page with
// no blocks at all fails this test.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const junosAccessPage = "junos-management-access.md"

// pageBlock is one fenced block of the page: the block it states, its tag and
// the text.
type pageBlock struct {
	block, tag, text string
	line             int
}

// pageBlocks reads the blocks marked "junos-block" out of the page; it fails
// on a fence that is never closed.
func pageBlocks(t *testing.T, page string) []pageBlock {
	t.Helper()
	var out []pageBlock
	var cur *pageBlock
	for i, l := range strings.Split(page, "\n") {
		switch {
		case cur != nil && l == "```":
			out = append(out, *cur)
			cur = nil
		case cur != nil:
			cur.text += l + "\n"
		case strings.HasPrefix(l, "```junos-block "):
			f := strings.Fields(strings.TrimPrefix(l, "```junos-block "))
			if len(f) < 1 || len(f) > 2 {
				t.Fatalf("line %d: a junos-block fence names the block and, optionally, a tag: %q", i+1, l)
			}
			cur = &pageBlock{block: f[0], line: i + 1}
			if len(f) == 2 {
				cur.tag = f[1]
			}
		}
	}
	if cur != nil {
		t.Fatalf("the fence of line %d is never closed", cur.line)
	}
	return out
}

// Every block of the page passes the check of 'scope block lab juniper check',
// whatever its tag, and the page shows each of the three blocks it is about.
func TestJunosAccessPageBlocksPassTheCheck(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "docs", "devices", junosAccessPage))
	if err != nil {
		t.Fatal(err)
	}
	blocks := pageBlocks(t, string(src))
	seen := map[string]int{}
	for _, b := range blocks {
		seen[b.block]++
	}
	for _, want := range []string{"policy-options", "firewall", "snmp"} {
		if seen[want] == 0 {
			t.Errorf("the page has no %s block", want)
		}
	}
	sb := newSandbox(t, true)
	for i, b := range blocks {
		f := sb.blockFile("page"+string(rune('a'+i%26))+".txt", b.text)
		out := sb.blk("", "lab", "juniper", "check", b.block, "--file", f)
		if sb.code != 0 || !strings.Contains(out, "ok.") {
			t.Errorf("the %s block %q of line %d (exit %d):\n%s%s\n%s", b.block, b.tag, b.line, sb.code, out, sb.stderr(), b.text)
		}
	}
}

// The names of lists, filters and terms are the owner's own: the page uses
// neutral names, several lists, and none of the names that read as a meaning
// (manager-ip, Deny), and no block of it names tacctl's own management filter.
func TestJunosAccessPageNamesAreFree(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "docs", "devices", junosAccessPage))
	if err != nil {
		t.Fatal(err)
	}
	page := string(src)
	for _, bad := range []string{"manager-ip", "Deny", "deny-all", "DENY"} {
		if strings.Contains(page, bad) {
			t.Errorf("the page uses the name %q", bad)
		}
	}
	lists := map[string]bool{}
	for _, b := range pageBlocks(t, page) {
		if strings.Contains(b.text, "filter MGMT-ACL") {
			t.Errorf("a block of line %d names tacctl's management filter:\n%s", b.line, b.text)
		}
		for _, l := range strings.Split(b.text, "\n") {
			if f := strings.Fields(l); len(f) >= 4 && f[0] == "set" && f[1] == "policy-options" && f[2] == "prefix-list" {
				lists[f[3]] = true
			}
		}
	}
	if len(lists) < 2 || !lists["mgmt-hosts"] || !lists["snmp-pollers"] {
		t.Errorf("the page states the lists %v: it should state several, among them mgmt-hosts and snmp-pollers", lists)
	}
}

// Every accept term of the page's filter says a protocol or a port beside its
// source, except the ICMP one, which is a protocol alone: the advice of the
// page, held by its own example.
func TestJunosAccessPageFilterAcceptsAreNotSourceOnly(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "docs", "devices", junosAccessPage))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range pageBlocks(t, string(src)) {
		if b.block != "firewall" {
			continue
		}
		terms := map[string][]string{}
		var order []string
		for _, l := range strings.Split(b.text, "\n") {
			f := strings.Fields(l)
			if len(f) < 9 || f[0] != "set" || f[1] != "firewall" {
				continue
			}
			name := f[7] // set firewall family inet filter F term T ...
			if _, ok := terms[name]; !ok {
				order = append(order, name)
			}
			terms[name] = append(terms[name], strings.Join(f[8:], " "))
		}
		for _, n := range order {
			joined := " " + strings.Join(terms[n], " | ") + " "
			accepts := strings.Contains(joined, "then accept")
			narrow := strings.Contains(joined, "from protocol") || strings.Contains(joined, "port ")
			if accepts && !narrow {
				t.Errorf("the accept term %s of the block of line %d is source only:\n%s", n, b.line, b.text)
			}
		}
		if len(order) > 0 {
			last := terms[order[len(order)-1]]
			joined := strings.Join(last, " | ")
			for _, want := range []string{"then count", "then log", "then discard"} {
				if b.tag == "filter" && !strings.Contains(joined, want) {
					t.Errorf("the last term %s of the whole filter lacks %q: %v", order[len(order)-1], want, last)
				}
			}
		}
	}
}
