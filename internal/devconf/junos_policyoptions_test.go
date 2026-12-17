package devconf

// The policy-options section: the prefix lists the block names, compared by
// canonical prefix; the device's other lists, its other entries of those
// lists and its other statements of policy-options never make it differ; an
// entry the device holds deactivated does not read as present; and a device
// or a record with no such block has no such section.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/blocks"
	"github.com/rett/tacctl/internal/devices"
)

// poRendering is the section a block's text renders, as Managed has it.
func poRendering(t *testing.T, text string) devices.Section {
	t.Helper()
	b, fs := blocks.LintPolicyOptions(text, blocks.LayerScope)
	if blocks.HasErrors(fs) {
		t.Fatalf("the block: %v", fs)
	}
	st := blocks.PolicyOptionsStatements(b)
	sec := devices.Section{Name: SectionPolicyOptions, Lines: st, Secret: make([]bool, len(st)), Block: make([]bool, len(st))}
	for i := range st {
		sec.Block[i] = true
	}
	return sec
}

const poDevice = "set version 25.4R1\nset system host-name example-router\n"

func poResult(t *testing.T, device string, rendering ...devices.Section) SectionResult {
	t.Helper()
	ex, err := Extract("junos", poDevice+device, rendering...)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := CompareAll(rendering, ex)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Name == SectionPolicyOptions {
			return r
		}
	}
	t.Fatalf("no policy-options result: %v", rs)
	return SectionResult{}
}

func poOps(r SectionResult) []string {
	var out []string
	for _, l := range r.Lines {
		if l.Op == OpInfo || l.Op == OpSame {
			continue
		}
		out = append(out, string(rune(l.Op))+" "+l.Text)
	}
	return out
}

func TestPolicyOptionsSectionIsTheNamedListsOnly(t *testing.T) {
	sec := poRendering(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n")
	device := "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n" +
		"set policy-options prefix-list mgmt-hosts 203.0.113.9/32\n" +
		"set policy-options prefix-list voice-nets 203.0.113.0/24\n" +
		"set policy-options community lab members 65000:1\n" +
		"set policy-options policy-statement lab term 1 then accept\n"
	ex, err := Extract("junos", poDevice+device, sec)
	if err != nil {
		t.Fatal(err)
	}
	got := ex.Sections[SectionPolicyOptions].Lines
	want := []string{"set policy-options prefix-list mgmt-hosts 192.0.2.50/32", "set policy-options prefix-list mgmt-hosts 203.0.113.9/32"}
	if !slices.Equal(got, want) {
		t.Errorf("the section: %q, want %q", got, want)
	}
	for n, s := range ex.Sections {
		if n == SectionPolicyOptions {
			continue
		}
		for _, l := range s.Lines {
			if strings.Contains(l, "policy-options") {
				t.Errorf("[%s] holds %q", n, l)
			}
		}
	}
	r := poResult(t, device, sec)
	if r.State != StateOK {
		t.Errorf("the state: %s %v", r.StateText(), poOps(r))
	}
	// the device's other entry of the list is its own, not a difference
	var own bool
	for _, l := range r.Lines {
		if l.Op == OpExtra && strings.Contains(l.Text, "203.0.113.9/32") {
			own = l.Unmanaged
		}
	}
	if !own {
		t.Errorf("the device's own entry is not unmanaged: %v", r.Lines)
	}
}

func TestPolicyOptionsMissingAndCanonical(t *testing.T) {
	sec := poRendering(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\nset policy-options prefix-list snmp-pollers 2001:db8:a::/48\n")
	r := poResult(t, "", sec)
	if got := poOps(r); len(got) != 2 || !strings.HasPrefix(got[0], string(rune(OpMissing))) {
		t.Errorf("a device with no list: %q", got)
	}
	// the device prints an IPv6 prefix in capitals and uncompressed
	r = poResult(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\nset policy-options prefix-list snmp-pollers 2001:DB8:A:0::/48\n", sec)
	if got := poOps(r); len(got) != 0 {
		t.Errorf("the same prefixes in the device's form: %q", got)
	}
	// the same entry in another list is a different statement
	r = poResult(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\nset policy-options prefix-list snmp-pollers 2001:db8:b::/48\n", sec)
	if got := poOps(r); len(got) != 2 {
		t.Errorf("another prefix: %q", got)
	}
}

// An entry deactivated on the device is not in force: it reads as missing,
// beside the deactivate line.
func TestPolicyOptionsInactiveEntryIsNotPresent(t *testing.T) {
	sec := poRendering(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n")
	entry := "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n"
	for name, deact := range map[string]string{
		"entry": "deactivate policy-options prefix-list mgmt-hosts 192.0.2.50/32\n",
		"list":  "deactivate policy-options prefix-list mgmt-hosts\n",
		"all":   "deactivate policy-options\n",
	} {
		r := poResult(t, entry+deact, sec)
		var missing, extra bool
		for _, l := range r.Lines {
			switch {
			case l.Op == OpMissing && strings.Contains(l.Text, "192.0.2.50/32"):
				missing = true
			case l.Op == OpExtra && strings.Contains(l.Text, "deactivate policy-options"):
				extra = true
			}
		}
		if !missing || !extra {
			t.Errorf("%s: missing %v, the deactivate line %v: %v", name, missing, extra, r.Lines)
		}
		if r.State == StateOK {
			t.Errorf("%s: reads ok", name)
		}
	}
	// the deactivation of another list is none of its business
	r := poResult(t, entry+"deactivate policy-options prefix-list voice-nets\ndeactivate policy-options policy-statement x\n", sec)
	if got := poOps(r); len(got) != 0 {
		t.Errorf("another list deactivated: %q", got)
	}
}

func TestPolicyOptionsSectionOnlyWhereRendered(t *testing.T) {
	device := poDevice + "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n"
	ex, err := Extract("junos", device)
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := ex.Sections[SectionPolicyOptions]; ok {
		t.Errorf("a policy-options section with no rendering: %v", s)
	}
	for n, s := range ex.Sections {
		for _, l := range s.Lines {
			if strings.Contains(l, "policy-options") {
				t.Errorf("[%s] holds %q", n, l)
			}
		}
	}
	rs, err := CompareAll(nil, ex)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Name == SectionPolicyOptions {
			t.Errorf("a result with no rendering: %+v", r)
		}
	}
	// with a rendering the section is there, empty when the device has none
	sec := poRendering(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n")
	ex, err = Extract("junos", poDevice, sec)
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := ex.Sections[SectionPolicyOptions]; !ok || len(s.Lines) != 0 {
		t.Errorf("the section: %v %v", s, ok)
	}
	// an IOS device has no such section, with or without a rendering
	for _, r := range [][]devices.Section{nil, {sec}} {
		ios, err := Extract("ios", "hostname r1\n!\nntp server 192.0.2.123\n", r...)
		if err != nil {
			t.Fatal(err)
		}
		if s, ok := ios.Sections[SectionPolicyOptions]; ok {
			t.Errorf("an IOS extraction has a policy-options section: %v", s)
		}
	}
	if slices.Contains(SectionsOf("cisco"), SectionPolicyOptions) || slices.Contains(SectionsOf("wti"), SectionPolicyOptions) ||
		!slices.Contains(SectionsOf("juniper"), SectionPolicyOptions) {
		t.Errorf("SectionsOf: juniper %v, cisco %v, wti %v", SectionsOf("juniper"), SectionsOf("cisco"), SectionsOf("wti"))
	}
}

// A record made before the block was set has no such section: the comparison
// says to pull again, in the words of the block.
func TestPolicyOptionsRecordFromBeforeTheBlock(t *testing.T) {
	sec := poRendering(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n")
	ex, err := Extract("junos", poDevice)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := CompareAll([]devices.Section{sec}, ex)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Name != SectionPolicyOptions {
			continue
		}
		if r.State != StateNA || len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "policy-options block") || !strings.Contains(r.Notes[0], "pull") {
			t.Errorf("the result: %+v", r)
		}
		return
	}
	t.Errorf("no policy-options result: %v", rs)
}

// The adopt read of the hierarchy: the entries as 'display set' prints them,
// an empty answer for a device with no policy-options, and a login that may
// not see the hierarchy told apart (the device refuses, which is not an
// empty list).
func TestReadHierarchyPolicyOptions(t *testing.T) {
	const cmd = "show configuration policy-options | display set"
	if got := HierarchyCommand("juniper", "policy-options"); got != cmd {
		t.Errorf("the command: %q", got)
	}
	if got := HierarchyCommand("cisco", "policy-options"); got != "" {
		t.Errorf("an IOS device has a command: %q", got)
	}
	r := &mapRunner{out: map[string]string{cmd: "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\r\nset policy-options prefix-list mgmt-hosts 198.51.100.0/24\r\n"}}
	got, err := ReadHierarchy(context.Background(), r, "juniper", "policy-options")
	if err != nil || got != "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\nset policy-options prefix-list mgmt-hosts 198.51.100.0/24\n" {
		t.Errorf("the read: %q %v", got, err)
	}
	got, err = ReadHierarchy(context.Background(), &mapRunner{out: map[string]string{}}, "juniper", "policy-options")
	if err != nil || got != "" {
		t.Errorf("a device with none: %q %v", got, err)
	}
	for _, refusal := range []string{"syntax error, expecting <command>.\r\n", "error: permission denied\r\n"} {
		_, err = ReadHierarchy(context.Background(), &mapRunner{out: map[string]string{cmd: refusal}}, "juniper", "policy-options")
		if !errors.Is(err, ErrParse) {
			t.Errorf("%q: %v", refusal, err)
		}
	}
}
