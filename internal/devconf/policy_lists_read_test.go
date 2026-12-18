package devconf

// A pull records which prefix lists of the policy-options block it read: a list
// the block names later is not read, and so neither compared nor planned
// against an empty list, whatever else the section holds.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devices"
)

const poGrownDevice = "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n" +
	"set policy-options prefix-list snmp-pollers 203.0.113.9/32\n" +
	"set policy-options prefix-list snmp-pollers 203.0.113.10/32\n"

// pulledRecord is what a pull of the device keeps, read back as a plan reads
// it: the record through its JSON file, the sections through theirs.
func pulledRecord(t *testing.T, device string, rendering ...devices.Section) Extracted {
	t.Helper()
	dir := t.TempDir()
	st := Store{Records: filepath.Join(dir, "devices-config.json"), Dir: filepath.Join(dir, "device-config")}
	ex, err := Extract("junos", poDevice+device, rendering...)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := CompareAll(rendering, ex)
	if err != nil {
		t.Fatal(err)
	}
	rec := Record{Vendor: "juniper", Result: ResultOK}
	if err := rec.SetSections(ex, rs); err != nil {
		t.Fatal(err)
	}
	recs := NewRecords()
	recs.Put("jsw1", rec)
	if err := st.Save(recs); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSections("jsw1", "juniper", ex.Sections); err != nil {
		t.Fatal(err)
	}
	back, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	r, _ := back.Of("jsw1")
	secs, err := st.Sections("jsw1", "juniper")
	if err != nil {
		t.Fatal(err)
	}
	return r.Extracted(secs)
}

func policyResultOf(t *testing.T, rendering []devices.Section, got Extracted) SectionResult {
	t.Helper()
	rs, err := CompareAll(rendering, got)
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

// A list added to the block after the pull is not read as an empty list: the
// lists that were read are compared as before, the list that was not is named
// and left out of the comparison.
func TestPolicyOptionsListAddedAfterThePullIsUnread(t *testing.T) {
	before := poRendering(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n")
	after := poRendering(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n"+
		"set policy-options prefix-list snmp-pollers 198.51.100.0/24\n")
	got := pulledRecord(t, poGrownDevice, before)
	if !slices.Equal(got.PolicyLists, []string{"mgmt-hosts"}) {
		t.Fatalf("the lists the record read: %q", got.PolicyLists)
	}
	r := policyResultOf(t, []devices.Section{after}, got)
	if r.State != StateOK {
		t.Errorf("the lists that were read are ok: %s %q", r.StateText(), poOps(r))
	}
	for _, l := range r.Lines {
		if strings.Contains(l.Text, "snmp-pollers") {
			t.Errorf("a line of the list the record did not read: %c %q", l.Op, l.Text)
		}
	}
	if !slices.Equal(r.UnreadLists, []string{"snmp-pollers"}) {
		t.Errorf("the unread lists: %q", r.UnreadLists)
	}
	if len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "snmp-pollers") || !strings.Contains(r.Notes[0], "pull") {
		t.Errorf("the notes do not name the list and say to pull: %q", r.Notes)
	}
	// a list that was read and is missing an entry is still compared
	more := poRendering(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n"+
		"set policy-options prefix-list mgmt-hosts 192.0.2.51/32\n"+
		"set policy-options prefix-list snmp-pollers 198.51.100.0/24\n")
	r = policyResultOf(t, []devices.Section{more}, got)
	if r.State != StateDiffers || !slices.Contains(poOps(r), "- set policy-options prefix-list mgmt-hosts 192.0.2.51/32") {
		t.Errorf("a read list lacking an entry: %s %q", r.StateText(), poOps(r))
	}
	// a pull that names every list reads every list
	live := pulledRecord(t, poGrownDevice, after)
	if !slices.Equal(live.PolicyLists, []string{"mgmt-hosts", "snmp-pollers"}) {
		t.Errorf("a pull of both lists: %q", live.PolicyLists)
	}
	if r = policyResultOf(t, []devices.Section{after}, live); r.State != StateDiffers || len(r.UnreadLists) != 0 {
		t.Errorf("both read: %s %q %q", r.StateText(), poOps(r), r.UnreadLists)
	}
}

// A record that does not say which lists it read counts as having read none:
// the section is not compared at all, and the note says to pull.
func TestPolicyOptionsRecordWithoutTheListsReadsNone(t *testing.T) {
	sec := poRendering(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n")
	got := pulledRecord(t, poGrownDevice, sec)
	got.PolicyLists = nil
	r := policyResultOf(t, []devices.Section{sec}, got)
	if r.State != StateNA || len(r.Lines) != 0 || len(r.Notes) != 1 || r.Notes[0] != NoteUnread(SectionPolicyOptions) {
		t.Errorf("a record with no lists: %s %q %q", r.StateText(), poOps(r), r.Notes)
	}
	// the key of the record file is the only place the lists are kept, and a
	// record file without it is such a record
	dir := t.TempDir()
	p := filepath.Join(dir, "devices-config.json")
	if err := os.WriteFile(p, []byte(`{"version":1,"devices":{"jsw1":{"vendor":"juniper","result":"ok","sections":{"policy-options":{"sha256":"x","state":"ok"}}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	recs, err := Store{Records: p}.Load()
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := recs.Of("jsw1")
	if ex := rec.Extracted(map[string]devices.Section{SectionPolicyOptions: {Name: SectionPolicyOptions}}); len(ex.PolicyLists) != 0 {
		t.Errorf("lists from a record that has none: %q", ex.PolicyLists)
	}
}

// The lists are kept in the record's JSON as a new key of the section's
// entry: the record decoder of 0.2.30 (encoding/json, no
// DisallowUnknownFields) ignores it, and the sections file has no new key.
func TestPolicyOptionsListsReadAreAKeyOfTheRecord(t *testing.T) {
	sec := poRendering(t, "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\nset policy-options prefix-list snmp-pollers 198.51.100.0/24\n")
	ex, err := Extract("junos", poDevice+poGrownDevice, sec)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := CompareAll([]devices.Section{sec}, ex)
	if err != nil {
		t.Fatal(err)
	}
	rec := Record{Vendor: "juniper", Result: ResultOK}
	if err := rec.SetSections(ex, rs); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"lists":["mgmt-hosts","snmp-pollers"]`) {
		t.Errorf("the record: %s", data)
	}
	// the decoder of 0.2.30: the same struct without the key
	var old struct {
		Sections map[string]struct {
			SHA256    string `json:"sha256,omitempty"`
			State     string `json:"state,omitempty"`
			Unmanaged int    `json:"unmanaged,omitempty"`
		} `json:"sections,omitempty"`
	}
	if err := json.Unmarshal(data, &old); err != nil || old.Sections[SectionPolicyOptions].SHA256 == "" {
		t.Errorf("an older decoder: %v %+v", err, old)
	}
	// the section of a rendering with no policy-options block has no lists
	if _, ok := rec.Sections[SectionSNMP]; ok && len(rec.Sections[SectionSNMP].Lists) != 0 {
		t.Errorf("lists on another section: %+v", rec.Sections[SectionSNMP])
	}
}
