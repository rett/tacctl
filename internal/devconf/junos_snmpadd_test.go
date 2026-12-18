package devconf

// The snmp section of a rendering that only adds clients to a community (an
// add line of the block, D336): the statements the rendering states are
// compared, and every other statement of the device's community is its own,
// never a difference; a community the rendering owns is compared as it was.

import (
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/blocks"
	"github.com/rett/tacctl/internal/devices"
)

// snmpAddRendering is the snmp section of a block's text, as Managed has it:
// every line the block's, the clients of the communities that are added to
// marked as added.
func snmpAddRendering(t *testing.T, text string) devices.Section {
	t.Helper()
	b, fs := blocks.Lint(text, blocks.LayerScope)
	if blocks.HasErrors(fs) {
		t.Fatalf("the block: %v", fs)
	}
	st := blocks.Statements(b)
	sec := devices.Section{Name: SectionSNMP, Lines: st, Secret: make([]bool, len(st)), Block: make([]bool, len(st)), Added: make([]bool, len(st))}
	for i, l := range st {
		sec.Secret[i], sec.Block[i] = true, true
		for _, c := range b.Communities {
			if c.Added && strings.HasPrefix(l, "set snmp community "+c.String+" ") {
				sec.Added[i] = true
			}
		}
	}
	return sec
}

func snmpResult(t *testing.T, device string, rendering devices.Section) SectionResult {
	t.Helper()
	ex, err := Extract("junos", poDevice+device, rendering)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := CompareAll([]devices.Section{rendering}, ex)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Name == SectionSNMP {
			return r
		}
	}
	t.Fatalf("no snmp result: %v", rs)
	return SectionResult{}
}

func TestAddedCommunityOnlyStatesItsClients(t *testing.T) {
	sec := snmpAddRendering(t, "add snmp community example-ro clients 192.0.2.10/32\nadd snmp community example-ro clients 2001:db8::10/128\n")
	// the device has the community with its own settings and one of the clients
	device := "set snmp community example-ro authorization read-write\n" +
		"set snmp community example-ro clients 198.51.100.0/24\n" +
		"set snmp community example-ro clients 192.0.2.10/32\n" +
		"set snmp community example-ro view all\n" +
		"set snmp community other-ro clients 203.0.113.9/32\n"
	r := snmpResult(t, device, sec)
	var missing []string
	for _, l := range r.Lines {
		if l.Op == OpMissing {
			missing = append(missing, l.Text)
		}
		if l.Op == OpExtra && !l.Unmanaged {
			t.Errorf("an extra statement of a community that is only added to is a difference: %s", l.Text)
		}
	}
	if len(missing) != 1 || !strings.HasPrefix(missing[0], "set snmp community <secret:1> clients 2001:db8::10/128") {
		t.Errorf("missing: %q\n%+v", missing, r.Lines)
	}
	if r.Unmanaged != 4 {
		t.Errorf("the device's own statements: %d, want 4", r.Unmanaged)
	}
}

// The device's spelling of an IPv6 client is brought to the canonical form.
func TestAddedClientIsComparedByCanonicalPrefix(t *testing.T) {
	sec := snmpAddRendering(t, "add snmp community example-ro clients 2001:db8::10/128\n")
	r := snmpResult(t, "set snmp community example-ro clients 2001:DB8:0:0:0:0:0:10/128\n", sec)
	for _, l := range r.Lines {
		if l.Op == OpMissing || l.Op == OpExtra && !l.Unmanaged {
			t.Errorf("a difference: %c %s", l.Op, l.Text)
		}
	}
}

// A community the rendering owns (a set line) keeps its meaning: what the
// device holds beside the rendering is a difference.
func TestOwnedCommunityIsStillWhole(t *testing.T) {
	sec := snmpAddRendering(t, "set snmp community example-ro authorization read-only\nset snmp community example-ro clients 192.0.2.10/32\n")
	r := snmpResult(t, "set snmp community example-ro authorization read-only\nset snmp community example-ro clients 192.0.2.10/32\nset snmp community example-ro clients 198.51.100.0/24\n", sec)
	var extra int
	for _, l := range r.Lines {
		if l.Op == OpExtra && !l.Unmanaged {
			extra++
		}
	}
	if extra != 1 {
		t.Errorf("extras: %d\n%+v", extra, r.Lines)
	}
}

// The device's own community that the rendering adds to, deactivated, is a
// statement the section holds (the plan names it).
func TestAddedCommunityDeactivatedOnTheDevice(t *testing.T) {
	sec := snmpAddRendering(t, "add snmp community example-ro clients 192.0.2.10/32\n")
	r := snmpResult(t, "set snmp community example-ro clients 198.51.100.0/24\ndeactivate snmp community example-ro\n", sec)
	var deact bool
	for _, l := range r.Lines {
		if strings.HasPrefix(l.Text, "deactivate snmp community") {
			deact = true
		}
	}
	if !deact {
		t.Errorf("no deactivate line:\n%+v", r.Lines)
	}
}
