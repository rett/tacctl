package devconf

// The 'absent' lines of the policy-options and snmp blocks as the pull and the
// comparison see them (D337): the rendering's removals, the record of them and
// of the uses of their lists, and the statement of the device that is one.

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devices"
)

func poRemoval(list, prefix string) devices.Removal {
	return devices.Removal{Words: []string{"policy-options", "prefix-list", list, prefix}, Origin: "scope"}
}

func snmpRemoval(str, prefix string) devices.Removal {
	return devices.Removal{Words: []string{"snmp", "community", str, "clients", prefix}, Secret: true, Origin: "scope"}
}

// removalRendering is a policy-options section that states one entry and
// requires one absent.
func removalRendering() devices.Section {
	return devices.Section{
		Name:     SectionPolicyOptions,
		Lines:    []string{"set policy-options prefix-list mgmt-hosts 192.0.2.50/32"},
		Secret:   []bool{false},
		Block:    []bool{true},
		Removals: []devices.Removal{poRemoval("mgmt-hosts", "192.0.2.51/32"), poRemoval("snmp-pollers", "203.0.113.9/32")},
	}
}

const removalDevice = "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n" +
	"set policy-options prefix-list mgmt-hosts 192.0.2.51/32\n" +
	"set policy-options prefix-list snmp-pollers 203.0.113.9/32\n" +
	"set policy-options prefix-list snmp-pollers 203.0.113.10/32\n" +
	"set firewall family inet filter protect-re term allow from source-prefix-list mgmt-hosts\n" +
	"set firewall family inet filter protect-re term allow then accept\n" +
	"set firewall family inet filter protect-re term rest then discard\n" +
	"set interfaces lo0 unit 0 family inet filter input protect-re\n" +
	"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24\n"

func TestRemovalsAreRecordedWithTheirLists(t *testing.T) {
	rendering := removalRendering()
	ex, err := Extract("junos", poDevice+removalDevice, rendering)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ex.PolicyLists, []string{"mgmt-hosts", "snmp-pollers"}) {
		t.Errorf("the lists read: %q", ex.PolicyLists)
	}
	if ex.Refs == nil || !slices.Equal(ex.Refs.Lists, []string{"mgmt-hosts", "snmp-pollers"}) {
		t.Fatalf("refs: %+v", ex.Refs)
	}
	if !ex.Refs.Reads("mgmt-hosts") || ex.Refs.Reads("other") {
		t.Errorf("Reads: %+v", ex.Refs)
	}
	if !slices.Contains(ex.Refs.Uses, "set firewall family inet filter protect-re term allow from source-prefix-list mgmt-hosts") {
		t.Errorf("uses: %q", ex.Refs.Uses)
	}
	if len(ex.Refs.Filters) != 3 {
		t.Errorf("the whole filter is recorded: %q", ex.Refs.Filters)
	}
	if !slices.Contains(ex.Refs.Attach, "set interfaces lo0 unit 0 family inet filter input protect-re") ||
		slices.Contains(ex.Refs.Attach, "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24") {
		t.Errorf("where the filter is attached: %q", ex.Refs.Attach)
	}
	if ex.Refs.Truncated {
		t.Error("not truncated")
	}
}

func TestRemovalNeedsNoUsesWithoutRemovals(t *testing.T) {
	rendering := removalRendering()
	rendering.Removals = nil
	// the lists the rendering adds entries to are looked for too (an entry
	// added to a list a filter reads may cut a login off: the plan judges it)
	ex, err := Extract("junos", poDevice+removalDevice, rendering)
	if err != nil {
		t.Fatal(err)
	}
	if ex.Refs == nil || len(ex.Removals) != 0 || !ex.Refs.Reads("mgmt-hosts") {
		t.Errorf("a rendering that adds to a list records its uses: %+v %q", ex.Refs, ex.Removals)
	}
	// with neither a removal nor an entry, none
	rendering.Lines, rendering.Secret, rendering.Block = nil, nil, nil
	ex, err = Extract("junos", poDevice+removalDevice, rendering)
	if err != nil {
		t.Fatal(err)
	}
	if ex.Refs != nil {
		t.Errorf("a rendering with neither records none: %+v", ex.Refs)
	}
}

func TestExtraEntryRequiredAbsentIsADifference(t *testing.T) {
	rendering := removalRendering()
	r := policyResultOf(t, []devices.Section{rendering}, mustExtract(t, poDevice+removalDevice, rendering))
	var req []string
	for _, l := range r.Lines {
		if l.Required {
			if l.Op != OpExtra || l.Unmanaged {
				t.Errorf("a required-absent extra is a managed extra: %+v", l)
			}
			req = append(req, l.Text)
		}
	}
	want := []string{
		"set policy-options prefix-list mgmt-hosts 192.0.2.51/32" + noteRequiredAbsent,
		"set policy-options prefix-list snmp-pollers 203.0.113.9/32" + noteRequiredAbsent,
	}
	slices.Sort(req)
	if !slices.Equal(req, want) {
		t.Errorf("required absent: %q, want %q", req, want)
	}
	if r.State == StateOK {
		t.Errorf("the entries are present: %s", r.StateText())
	}
	// the entry the rendering does not name is the device's own
	for _, l := range r.Lines {
		if strings.Contains(l.Text, "203.0.113.10/32") && !l.Unmanaged {
			t.Errorf("the other entry of the list is the device's own: %+v", l)
		}
	}
}

func TestEntryAlreadyAbsentIsOK(t *testing.T) {
	rendering := removalRendering()
	device := "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n" +
		"set policy-options prefix-list snmp-pollers 203.0.113.10/32\n"
	r := policyResultOf(t, []devices.Section{rendering}, mustExtract(t, poDevice+device, rendering))
	if r.State != StateOK {
		t.Errorf("nothing to remove: %s %q", r.StateText(), poOps(r))
	}
	for _, l := range r.Lines {
		if l.Required {
			t.Errorf("no required-absent line: %+v", l)
		}
	}
}

func TestRemovalOnlySectionCompares(t *testing.T) {
	rendering := devices.Section{Name: SectionPolicyOptions, Removals: []devices.Removal{poRemoval("mgmt-hosts", "192.0.2.51/32")}}
	r := policyResultOf(t, []devices.Section{rendering}, mustExtract(t, poDevice+removalDevice, rendering))
	if r.State != StateDiffers {
		t.Fatalf("a section of removals only compares: %s", r.StateText())
	}
	n := 0
	for _, l := range r.Lines {
		if l.Required {
			n++
		}
	}
	if n != 1 {
		t.Errorf("required absent lines: %d\n%q", n, poOps(r))
	}
}

func snmpOf(rs []SectionResult) SectionResult {
	for _, r := range rs {
		if r.Name == SectionSNMP {
			return r
		}
	}
	return SectionResult{}
}

func mustExtract(t *testing.T, text string, rendering ...devices.Section) Extracted {
	t.Helper()
	ex, err := Extract("junos", text, rendering...)
	if err != nil {
		t.Fatal(err)
	}
	return ex
}

func TestRemovalRecordRoundTrip(t *testing.T) {
	rendering := removalRendering()
	got := pulledRecord(t, removalDevice, rendering)
	if got.Refs == nil || !got.Refs.Reads("snmp-pollers") || len(got.Refs.Attach) != 1 {
		t.Fatalf("the record's uses: %+v", got.Refs)
	}
	r := policyResultOf(t, []devices.Section{rendering}, got)
	n := 0
	for _, l := range r.Lines {
		if l.Required {
			n++
		}
	}
	if n != 2 {
		t.Errorf("the record compares as the pull did: %d %q", n, poOps(r))
	}
}

func snmpRemovalRendering() devices.Section {
	return devices.Section{
		Name:     SectionSNMP,
		Lines:    []string{"set snmp community example-ro clients 192.0.2.10/32"},
		Secret:   []bool{true},
		Block:    []bool{true},
		Removals: []devices.Removal{snmpRemoval("example-ro", "192.0.2.11/32"), snmpRemoval("other-ro", "203.0.113.9/32")},
	}
}

func TestSNMPRemovalLabelsAndRecord(t *testing.T) {
	rendering := snmpRemovalRendering()
	if got := LabelLines(rendering); len(got) != 3 || got[0] != rendering.Lines[0] {
		t.Fatalf("label lines: %q", got)
	}
	device := "set snmp community example-ro clients 192.0.2.10/32\n" +
		"set snmp community example-ro clients 192.0.2.11/32 restrict\n" +
		"set snmp community other-ro clients 203.0.113.9/32\n" +
		"set snmp community other-ro clients 203.0.113.10/32\n"
	ex := mustExtract(t, poDevice+device, rendering)
	// the community of the rendering's own lines keeps its label
	if want := []string{"snmp community <secret:1> clients 192.0.2.11/32", "snmp community <secret:2> clients 203.0.113.9/32"}; !slices.Equal(ex.Removals, want) {
		t.Errorf("recorded removals: %q, want %q", ex.Removals, want)
	}
	rs, err := CompareAll([]devices.Section{rendering}, ex)
	if err != nil {
		t.Fatal(err)
	}
	var req []string
	for _, l := range snmpOf(rs).Lines {
		if l.Required {
			req = append(req, l.Text)
		}
	}
	slices.Sort(req)
	want := []string{
		"set snmp community <secret:1> clients 192.0.2.11/32 restrict" + noteRequiredAbsent,
		"set snmp community <secret:2> clients 203.0.113.9/32" + noteRequiredAbsent,
	}
	if !slices.Equal(req, want) {
		t.Errorf("required absent: %q, want %q", req, want)
	}
	// no line of the diff holds a community string
	for _, l := range snmpOf(rs).Lines {
		if strings.Contains(l.Text, "example-ro") || strings.Contains(l.Text, "other-ro") {
			t.Errorf("a community string in the result: %q", l.Text)
		}
	}
}

func TestSNMPLabelsOfTheOwnLinesAreTheSameWithRemovals(t *testing.T) {
	with := snmpRemovalRendering()
	without := with
	without.Removals = nil
	device := "set snmp community example-ro clients 192.0.2.10/32\n"
	a := mustExtract(t, poDevice+device, with)
	b := mustExtract(t, poDevice+device, without)
	if !slices.Equal(a.Sections[SectionSNMP].Lines, b.Sections[SectionSNMP].Lines) {
		t.Errorf("labels moved: %q vs %q", a.Sections[SectionSNMP].Lines, b.Sections[SectionSNMP].Lines)
	}
}

// Only a word that follows a keyword that takes a prefix list is a use of the
// list; a statement that has the name elsewhere (a login user, a bgp group, a
// trap group named like the list) may be one, is recorded cut before the
// word, and never holds a value of a secret.
func TestRefsCountOnlyTheKeywordsThatTakeAList(t *testing.T) {
	rendering := removalRendering()
	rendering.Removals = []devices.Removal{poRemoval("noc", "192.0.2.51/32")}
	rendering.Lines = []string{"set policy-options prefix-list noc 192.0.2.50/32"}
	dev := "set policy-options prefix-list noc 192.0.2.50/32\n" +
		"set policy-options prefix-list noc 192.0.2.51/32\n" +
		"set system login user noc uid 2001\n" +
		"set system login user noc authentication encrypted-password \"$6$saltsalt$hashhashhashhash\"\n" +
		"set protocols bgp group noc neighbor 192.0.2.9 authentication-key \"$9$bgpsecretkey\"\n" +
		"set security ike policy noc pre-shared-key ascii-text \"$9$ikesecretkey\"\n" +
		"set snmp trap-group noc targets 192.0.2.7\n" +
		"set snmp community example-ro authorization read-only\n" +
		"set snmp community example-ro client-list-name noc\n" +
		"set policy-options policy-statement ps term t from prefix-list-filter noc exact\n" +
		"set firewall family inet filter noc term t from source-prefix-list noc\n" +
		"set firewall family inet filter noc term t then accept\n" +
		"set interfaces lo0 unit 0 family inet filter input noc\n"
	ex, err := Extract("junos", poDevice+dev, rendering)
	if err != nil {
		t.Fatal(err)
	}
	r := ex.Refs
	if r == nil {
		t.Fatal("no refs")
	}
	for _, want := range []string{
		"set firewall family inet filter noc term t from source-prefix-list noc",
		"set policy-options policy-statement ps term t from prefix-list-filter noc exact",
	} {
		if !slices.Contains(r.Uses, want) {
			t.Errorf("a use is missing: %q in %q", want, r.Uses)
		}
	}
	if !slices.ContainsFunc(r.Uses, func(u string) bool { return strings.Contains(u, "client-list-name noc") }) {
		t.Errorf("a client-list-name is a use: %q", r.Uses)
	}
	for _, u := range r.Uses {
		for _, no := range []string{"system login", "protocols bgp", "security ike", "trap-group"} {
			if strings.Contains(u, no) {
				t.Errorf("%q is no use of the list", u)
			}
		}
	}
	var where []string
	for _, l := range r.MayUse {
		if l.Name == "noc" {
			where = append(where, l.Where)
		}
	}
	for _, want := range []string{"set system login ...", "set protocols bgp ...", "set security ike ...", "set snmp trap-group ..."} {
		if !slices.Contains(where, want) {
			t.Errorf("a statement that may use the list: %q is missing from %q", want, where)
		}
	}
	// the filter is applied by the interface; the words of the others are
	// loose, and the record never keeps a secret's value
	if !slices.Contains(r.Attach, "set interfaces lo0 unit 0 family inet filter input noc") {
		t.Errorf("attach: %q", r.Attach)
	}
	if !slices.Contains(r.MayAttach, Loose{Name: "noc", Where: "set system login ..."}) {
		t.Errorf("may attach: %+v", r.MayAttach)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"saltsalt", "hashhash", "bgpsecretkey", "ikesecretkey", "example-ro"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("the record holds %q: %s", secret, b)
		}
	}
}
