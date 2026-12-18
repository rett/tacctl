package blocks

import (
	"strings"
	"testing"
)

const absentStr = "example-ro"

func TestParseSNMPAbsent(t *testing.T) {
	text := "add snmp community example-ro clients 203.0.113.0/24\nabsent snmp community example-ro clients 198.51.100.0/24\nabsent snmp community \"example other\" clients 2001:db8:10::/48\n"
	b, fs := Lint(text, LayerScope)
	if HasErrors(fs) {
		t.Fatalf("findings: %s", findingTexts(fs))
	}
	if got := strings.Join(SNMPAbsentTargets(b), "\n"); got != "snmp community example-ro clients 198.51.100.0/24\nsnmp community \"example other\" clients 2001:db8:10::/48" {
		t.Errorf("targets:\n%s", got)
	}
	if got := b.String(false); got != text {
		t.Errorf("String:\n%s\nwant\n%s", got, text)
	}
	// the strings are elided in what is shown, whatever line holds them
	shown := b.Shown()
	if strings.Contains(shown, "example") || !strings.Contains(shown, "absent snmp community <secret:1> clients 198.51.100.0/24") ||
		!strings.Contains(shown, "absent snmp community <secret:2> clients 2001:db8:10::/48") {
		t.Errorf("Shown:\n%s", shown)
	}
	for _, f := range fs {
		if strings.Contains(f.String(), "example") {
			t.Errorf("a finding holds a community string: %s", f)
		}
	}
	only, fs := Lint("absent snmp community example-ro clients 198.51.100.0/24\n", LayerScope)
	if only.Empty() || HasErrors(fs) {
		t.Errorf("a block of one absent line: empty=%v %s", only.Empty(), findingTexts(fs))
	}
	if b2, fs := Parse(b.String(false)); len(fs) != 0 || b2.String(false) != text {
		t.Errorf("round trip: %s", findingTexts(fs))
	}
}

func TestParseSNMPAbsentRefusals(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{"community", "absent snmp community example-ro", "needs clients"},
		{"no client", "absent snmp community example-ro clients", "the address with its prefix length"},
		{"restrict", "absent snmp community example-ro clients 192.0.2.0/24 restrict", "names the client by its prefix alone"},
		{"host bits", "absent snmp community example-ro clients 192.0.2.1/24", "host bits set"},
		{"default", "absent snmp community example-ro clients 0.0.0.0/0", "matches every address"},
		{"no length", "absent snmp community example-ro clients 192.0.2.1", "needs a prefix length"},
		{"authorization", "absent snmp community example-ro authorization read-only", "word 5 is not clients"},
		{"trap group", "absent snmp trap-group example-ro", "word 3"},
		{"other", "absent system services telnet", "only 'absent snmp community"},
		{"twice", "absent snmp community example-ro clients 192.0.2.0/24\nabsent snmp community example-ro clients 192.0.2.0/24", "stated twice (line 1)"},
		{"placeholder", "absent snmp community <secret:1> clients 192.0.2.0/24", "placeholder"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, fs := Parse(c.text + "\n")
			got := findingTexts(fs)
			if !HasErrors(fs) || !strings.Contains(got, c.want) {
				t.Errorf("findings %q, want one with %q", got, c.want)
			}
			if strings.Contains(got, absentStr) {
				t.Errorf("a finding holds the community string: %s", got)
			}
		})
	}
}

func TestCheckSNMPAbsent(t *testing.T) {
	cases := []struct {
		name, text, want string
		errs             bool
	}{
		{"add and absent", "add snmp community example-ro clients 192.0.2.0/24\nabsent snmp community example-ro clients 192.0.2.0/24\n", "states the client 192.0.2.0/24 and requires it absent", true},
		{"delete the client", "absent snmp community example-ro clients 192.0.2.0/24\ndelete snmp community example-ro clients 192.0.2.0/24\n", "un-manages it with a delete line", true},
		{"delete the community", "absent snmp community example-ro clients 192.0.2.0/24\ndelete snmp community example-ro\n", "un-manages it with a delete line", true},
		{"set owns", "set snmp community example-ro clients 198.51.100.0/24\nabsent snmp community example-ro clients 192.0.2.0/24\n", "redundant", false},
		{"fine", "add snmp community example-ro clients 198.51.100.0/24\nabsent snmp community example-ro clients 192.0.2.0/24\n", "never the community", false},
	}
	for _, c := range cases {
		_, fs := Lint(c.text, LayerScope)
		got := findingTexts(fs)
		if HasErrors(fs) != c.errs || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q (errors %v), want %q", c.name, got, HasErrors(fs), c.want)
		}
		if strings.Contains(got, absentStr) {
			t.Errorf("%s: a finding holds the community string: %s", c.name, got)
		}
	}
}

func TestResolveSNMPAbsentLayers(t *testing.T) {
	parse := func(s string) *SNMPBlock {
		b, fs := Lint(s, LayerScope)
		if HasErrors(fs) {
			t.Fatalf("%q: %s", s, findingTexts(fs))
		}
		return b
	}
	scope := parse("add snmp community example-ro clients 192.0.2.0/24\nadd snmp community example-ro clients 198.51.100.0/24\nabsent snmp community example-ro clients 203.0.113.0/24\n")
	owned := parse("set snmp community example-ro clients 192.0.2.0/24\nset snmp community example-ro authorization read-only\n")
	cases := []struct {
		name         string
		base         *SNMPBlock
		dev          string
		stated, gone string
		leftEmpty    bool
	}{
		{"no device block", scope, "", "192.0.2.0/24 198.51.100.0/24", "203.0.113.0/24", false},
		{"device keeps what the scope retires", scope, "add snmp community example-ro clients 203.0.113.0/24\n", "192.0.2.0/24 198.51.100.0/24 203.0.113.0/24", "", false},
		{"device retires what the scope adds", scope, "absent snmp community example-ro clients 192.0.2.0/24\n", "198.51.100.0/24", "203.0.113.0/24 192.0.2.0/24", false},
		{"device un-manages the client", scope, "delete snmp community example-ro clients 203.0.113.0/24\n", "192.0.2.0/24 198.51.100.0/24", "", false},
		{"device un-manages the community", scope, "delete snmp community example-ro\n", "", "", false},
		{"owned community loses its only client", owned, "absent snmp community example-ro clients 192.0.2.0/24\n", "", "192.0.2.0/24", true},
	}
	for _, c := range cases {
		var dev *SNMPBlock
		if c.dev != "" {
			dev = parse(c.dev)
		}
		r := Resolve(nil, c.base, dev)
		var stated, gone []string
		for _, cm := range r.Communities {
			for _, cl := range cm.Clients {
				stated = append(stated, cl.Prefix.String())
			}
		}
		for _, a := range r.Absent {
			gone = append(gone, a.Prefix.String())
		}
		if strings.Join(stated, " ") != c.stated || strings.Join(gone, " ") != c.gone {
			t.Errorf("%s: stated %q absent %q, want %q and %q", c.name, stated, gone, c.stated, c.gone)
		}
		if got := len(OwnedWithoutClients(r)) > 0; got != c.leftEmpty {
			t.Errorf("%s: owned community left with no client = %v", c.name, got)
		}
	}
	// the inputs are not changed by the resolution
	if len(scope.Absent) != 1 || len(scope.Communities[0].Clients) != 2 {
		t.Errorf("the scope's block was changed:\n%s", scope.String(false))
	}
}
