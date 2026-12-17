package devconf

// The firewall section: every statement of the filters the block names, in the
// device's order, and none of another filter or of the management filter; what
// applies the filters (read with inheritance, so a group's attachment is seen)
// and the lists they read are recorded beside it; a record or a rendering with
// no such block has no such section.

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/blocks"
	"github.com/rett/tacctl/internal/devices"
)

// fwRendering is the section a block's text renders, as Managed has it.
func fwRendering(t *testing.T, text string) devices.Section {
	t.Helper()
	b, fs := blocks.LintFirewall(text, blocks.LayerScope)
	if blocks.HasErrors(fs) {
		t.Fatalf("the block: %v", fs)
	}
	st := blocks.FirewallStatements(b)
	sec := devices.Section{Name: SectionFirewall, Lines: st, Secret: make([]bool, len(st)), Block: make([]bool, len(st))}
	for i := range st {
		sec.Block[i] = true
	}
	for _, i := range blocks.FirewallInserts(b) {
		sec.Inserts = append(sec.Inserts, devices.Insert(i))
	}
	return sec
}

const fwBlock = `set firewall family inet filter edge-in term allow-mgmt from source-prefix-list mgmt-hosts
set firewall family inet filter edge-in term allow-mgmt then accept
insert firewall family inet filter edge-in term allow-mgmt before term deny-rest
`

// realFilter is a realistic filter of a device: terms by protocol and port,
// icmp, established, a catch-all, an attachment on lo0.
const realFilter = `set firewall family inet filter edge-in term allow-mgmt from source-prefix-list mgmt-hosts
set firewall family inet filter edge-in term allow-mgmt then accept
set firewall family inet filter edge-in term icmp from protocol icmp
set firewall family inet filter edge-in term icmp from icmp-type echo-request
set firewall family inet filter edge-in term icmp then count icmp-in
set firewall family inet filter edge-in term icmp then accept
set firewall family inet filter edge-in term established from protocol tcp
set firewall family inet filter edge-in term established from tcp-established
set firewall family inet filter edge-in term established then accept
set firewall family inet filter edge-in term deny-rest then discard
set firewall family inet filter other term t then accept
set firewall family inet filter MGMT-ACL term permit-mgmt then accept
set interfaces lo0 unit 0 family inet filter input edge-in
set policy-options prefix-list mgmt-hosts 192.0.2.50/32
set policy-options prefix-list snmp-pollers 198.51.100.0/24
`

func fwExtract(t *testing.T, device string, rendering ...devices.Section) Extracted {
	t.Helper()
	ex, err := Extract("junos", poDevice+device, rendering...)
	if err != nil {
		t.Fatal(err)
	}
	return ex
}

func TestFirewallSectionIsTheNamedFiltersOnly(t *testing.T) {
	ex := fwExtract(t, realFilter, fwRendering(t, fwBlock))
	sec, ok := ex.Sections[SectionFirewall]
	if !ok {
		t.Fatalf("no firewall section: %v", ex.Sections)
	}
	var want []string
	for _, l := range strings.Split(realFilter, "\n") {
		if strings.HasPrefix(l, "set firewall family inet filter edge-in ") {
			want = append(want, l)
		}
	}
	if !slices.Equal(sec.Lines, want) {
		t.Errorf("the section:\n%s\nwant\n%s", strings.Join(sec.Lines, "\n"), strings.Join(want, "\n"))
	}
	for n, s := range ex.Sections {
		if n == SectionFirewall {
			continue
		}
		for _, l := range s.Lines {
			if strings.Contains(l, "edge-in") && n != SectionFirewall {
				t.Errorf("[%s] holds %q", n, l)
			}
		}
	}
	// no firewall block: no section, and the filter is nobody's
	if ex := fwExtract(t, realFilter); func() bool { _, ok := ex.Sections[SectionFirewall]; return ok }() {
		t.Errorf("a rendering with no block has a firewall section")
	}
}

// A filter of the management ACL is the mgmt-acl section's, even when a block
// names it: the extraction never puts one statement in two sections.
func TestFirewallSectionLeavesTheManagementFilterToMgmtACL(t *testing.T) {
	mgmt := devices.Section{Name: SectionMgmtACL, Lines: []string{"set firewall family inet filter MGMT-ACL term permit-mgmt from source-address 192.0.2.0/24",
		"set firewall family inet filter MGMT-ACL term permit-mgmt then accept"}, Secret: []bool{false, false}}
	fw := fwRendering(t, "set firewall family inet filter MGMT-ACL term permit-mgmt from protocol tcp\nset firewall family inet filter MGMT-ACL term permit-mgmt then accept\n")
	ex := fwExtract(t, realFilter, mgmt, fw)
	for _, l := range ex.Sections[SectionFirewall].Lines {
		if strings.Contains(l, "MGMT-ACL") {
			t.Errorf("the management filter is in the firewall section: %q", l)
		}
	}
	found := false
	for _, l := range ex.Sections[SectionMgmtACL].Lines {
		found = found || strings.Contains(l, "MGMT-ACL term permit-mgmt")
	}
	if !found {
		t.Errorf("the management filter is not in mgmt-acl: %v", ex.Sections[SectionMgmtACL].Lines)
	}
}

func TestFirewallRefsRecordWhatAppliesAndWhatItReads(t *testing.T) {
	device := realFilter +
		"set interfaces irb unit 100 family inet filter input-list edge-in\n" +
		"set interfaces irb unit 100 family inet filter input-list other\n" +
		"set interfaces ge-0/0/1 unit 0 family inet filter output edge-in\n" +
		"set interfaces ge-0/0/2 unit 0 description edge-in\n" +
		"set system login user edge-in class operator\n" +
		"set policy-options policy-statement x from prefix-list mgmt-hosts\n"
	ex := fwExtract(t, device, fwRendering(t, fwBlock))
	r := ex.FWRefs
	if r == nil || !r.Reads("inet", "edge-in") || r.Reads("inet", "other") {
		t.Fatalf("refs: %+v", r)
	}
	want := []string{
		"set interfaces lo0 unit 0 family inet filter input edge-in",
		"set interfaces irb unit 100 family inet filter input-list edge-in",
		"set interfaces ge-0/0/1 unit 0 family inet filter output edge-in",
		// the other filter the unit applies in the same direction: the unit's
		// answer is theirs together
		"set interfaces irb unit 100 family inet filter input-list other",
	}
	if !slices.Equal(r.Attach, want) {
		t.Errorf("attach:\n%s", strings.Join(r.Attach, "\n"))
	}
	// the statements that only have the name as a word are recorded cut before
	// it, never with what follows
	var may []string
	for _, l := range r.MayAttach {
		may = append(may, l.Where)
	}
	slices.Sort(may)
	if !slices.Equal(may, []string{"set interfaces ge-0/0/2 ...", "set system login ..."}) {
		t.Errorf("may attach: %q", may)
	}
	if !slices.Equal(r.Lists, []string{"set policy-options prefix-list mgmt-hosts 192.0.2.50/32"}) {
		t.Errorf("lists: %q", r.Lists)
	}
}

// 'show configuration | display inheritance' shows what a group applies at its
// normal path: the attachment is a statement like any other, and the group's
// own definition is a statement that may apply the filter, never the only
// witness. (A device read without inheritance, with the group defined and the
// statement missing, is "attached nowhere" only when no group names it.)
func TestFirewallRefsSeeAnAttachmentAGroupSupplies(t *testing.T) {
	group := "set groups lo0-filter interfaces lo0 unit 0 family inet filter input edge-in\n" +
		"set apply-groups lo0-filter\n"
	inherited := realFilter + group
	ex := fwExtract(t, inherited, fwRendering(t, fwBlock))
	if !slices.Contains(ex.FWRefs.Attach, "set interfaces lo0 unit 0 family inet filter input edge-in") {
		t.Errorf("the inherited attachment: %q", ex.FWRefs.Attach)
	}
	// the text with the attachment only in the group (no inheritance applied,
	// or the group applied to nothing): the definition is a statement that may
	// apply the filter
	only := strings.Replace(realFilter, "set interfaces lo0 unit 0 family inet filter input edge-in\n", "", 1) + group
	ex = fwExtract(t, only, fwRendering(t, fwBlock))
	if len(ex.FWRefs.Attach) != 0 {
		t.Errorf("attach: %q", ex.FWRefs.Attach)
	}
	if len(ex.FWRefs.MayAttach) != 1 || ex.FWRefs.MayAttach[0].Where != "set groups lo0-filter ..." {
		t.Errorf("may attach: %+v", ex.FWRefs.MayAttach)
	}
}

func TestFirewallRefsAreAKeyOfTheRecordAndCloneDeep(t *testing.T) {
	ex := fwExtract(t, realFilter, fwRendering(t, fwBlock))
	rec := &Record{Vendor: "junos", Result: ResultOK}
	rs, err := CompareAll([]devices.Section{fwRendering(t, fwBlock)}, ex)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.SetSections(ex, rs); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rec.Sections[SectionFirewall])
	if err != nil || !strings.Contains(string(raw), `"fw_refs"`) {
		t.Fatalf("record: %s %v", raw, err)
	}
	back := rec.Extracted(ex.Sections)
	if back.FWRefs == nil || !slices.Equal(back.FWRefs.Attach, ex.FWRefs.Attach) {
		t.Errorf("the record does not give the refs back: %+v", back.FWRefs)
	}
	back.FWRefs.Attach[0] = "changed"
	if rec.Sections[SectionFirewall].FWRefs.Attach[0] == "changed" {
		t.Errorf("the clone shares the slice")
	}
	// another section's record has none
	if rec.Sections[SectionMgmtACL].FWRefs != nil {
		t.Errorf("mgmt-acl has refs")
	}
}

func TestFirewallSectionComparesAndSaysToPullWhenUnread(t *testing.T) {
	rendering := fwRendering(t, fwBlock)
	// the device has the term with another action and one match: the matches and the
	// action of the block are missing (the plan reads the rest)
	device := "set firewall family inet filter edge-in term allow-mgmt from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter edge-in term allow-mgmt then discard\n"
	ex := fwExtract(t, device, rendering)
	rs, err := CompareAll([]devices.Section{rendering}, ex)
	if err != nil {
		t.Fatal(err)
	}
	var r SectionResult
	for _, x := range rs {
		if x.Name == SectionFirewall {
			r = x
		}
	}
	if r.Name == "" || r.State != StateDiffers {
		t.Fatalf("result: %+v", r)
	}
	// a record that has no firewall section (made before the block was set)
	delete(ex.Sections, SectionFirewall)
	rs, err = CompareAll([]devices.Section{rendering}, ex)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range rs {
		if x.Name == SectionFirewall && (x.State != StateNA || len(x.Notes) != 1 || !strings.Contains(x.Notes[0], "firewall block of this scope is newer")) {
			t.Errorf("unread: %+v", x)
		}
	}
	// IOS has no such section
	for _, n := range SectionsOf("ios") {
		if n == SectionFirewall {
			t.Errorf("IOS has a firewall section")
		}
	}
}

// A filter that the block names now and the pull did not look at is unread,
// not missing: it is left out of the comparison and named, the filters the
// pull read are compared, and when the pull read none the section is n/a.
func TestFirewallSectionTakesAFilterOfALaterBlockAsUnread(t *testing.T) {
	pulled := fwRendering(t, "set firewall family inet filter other term t then accept\n")
	now := fwRendering(t, fwBlock+"set firewall family inet filter other term t then accept\n")
	ex := fwExtract(t, realFilter, pulled)
	rs, err := CompareAll([]devices.Section{now}, ex)
	if err != nil {
		t.Fatal(err)
	}
	var r SectionResult
	for _, x := range rs {
		if x.Name == SectionFirewall {
			r = x
		}
	}
	if r.State != StateOK || !slices.Equal(r.UnreadFilters, []string{"inet edge-in"}) {
		t.Errorf("result: %+v", r)
	}
	if !slices.Contains(r.Notes, NoteUnreadFilters([]string{"inet edge-in"})) || !strings.Contains(r.Notes[len(r.Notes)-1], "edge-in (inet) of the firewall block is newer than the pull") {
		t.Errorf("notes %q", r.Notes)
	}
	for _, l := range r.Lines {
		if strings.Contains(l.Text, "filter edge-in") {
			t.Errorf("the compare names the unread filter: %+v", l)
		}
	}
	// the pull read none of the filters the block names now
	rs, err = CompareAll([]devices.Section{fwRendering(t, fwBlock)}, ex)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range rs {
		if x.Name == SectionFirewall && (x.State != StateNA || len(x.Notes) != 1 || !strings.Contains(x.Notes[0], "firewall block of this scope is newer")) {
			t.Errorf("none read: %+v", x)
		}
	}
}

// The notes of the section are no drift: a filter defined and applied nowhere,
// and one applied on a data interface; one applied on lo0, or by a group that
// is in effect, has none; and none says how to attach.
func TestFirewallNotesSayWhatTheFilterDoes(t *testing.T) {
	notes := func(device string) []string {
		rendering := fwRendering(t, fwBlock)
		ex := fwExtract(t, device, rendering)
		rs, err := CompareAll([]devices.Section{rendering}, ex)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range rs {
			if x.Name == SectionFirewall {
				return x.Notes
			}
		}
		return nil
	}
	filter := "set firewall family inet filter edge-in term allow-mgmt from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter edge-in term allow-mgmt then accept\n"
	for _, c := range []struct{ name, device, want string }{
		{"nowhere", filter + "set interfaces me0 unit 0 family inet address 192.0.2.10/24\n", "defined on this device and applied to no interface: it filters nothing"},
		{"no interface is shown", filter, "cannot be told: the login of the pull was not shown the interfaces"},
		{"irb", filter + "set interfaces irb unit 100 family inet filter input edge-in\n", "a data interface"},
		{"physical", filter + "set interfaces ge-0/0/1 unit 0 family inet filter input edge-in\n", "a data interface"},
		{"lo0", filter + "set interfaces lo0 unit 0 family inet filter input edge-in\n", ""},
		{"input-list", filter + "set interfaces lo0 unit 0 family inet filter input-list edge-in\n", ""},
		{"the filter is not on the device", "set firewall family inet filter other term t then accept\n", ""},
	} {
		ns := notes(c.device)
		got := strings.Join(ns, "\n")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: notes %q, want %q", c.name, got, c.want)
		}
		for _, n := range ns {
			if strings.Contains(n, "set interfaces") || strings.Contains(n, "tacctl device") {
				t.Errorf("%s: a note names a command: %q", c.name, n)
			}
		}
	}
}
