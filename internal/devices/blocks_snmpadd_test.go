package devices

// The add lines of the Junos snmp block in the walkthrough and in the managed
// sections (D336): a community the block only adds clients to renders as the
// same set lines, marked as added so that the planner owns none of it.

import (
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/blocks"
)

const addBlockText = `set snmp community nms-ro authorization read-only
set snmp community nms-ro clients 192.0.2.50/32
add snmp community other-ro clients 198.51.100.10/32
add snmp community other-ro clients 2001:db8::10/128
add snmp community other-ro clients 203.0.113.0/24 restrict
`

func TestAddedClientsAreMarkedInTheManagedSection(t *testing.T) {
	lab := managedProfiles()[0]
	for _, v := range []variant{variants[3], variants[4]} {
		req, d := juniperInput(t, lab, v, addBlockText)
		secs := mustManaged(t, req, d)
		snmp, ok := sectionOf(secs, "snmp")
		if !ok {
			t.Fatalf("%s: no snmp section", v.name)
		}
		want := blocks.Statements(d.Blocks.SNMP)
		if got := snmp.Lines[len(snmp.Lines)-len(want):]; !slices.Equal(got, want) {
			t.Fatalf("%s: the block's lines:\n%s", v.name, strings.Join(got, "\n"))
		}
		if len(snmp.Added) != len(snmp.Lines) {
			t.Fatalf("%s: Added has %d marks for %d lines", v.name, len(snmp.Added), len(snmp.Lines))
		}
		for i, l := range snmp.Lines {
			wantAdded := strings.HasPrefix(l, "set snmp community other-ro clients ")
			if snmp.Added[i] != wantAdded {
				t.Errorf("%s: %q: Added is %v", v.name, l, snmp.Added[i])
			}
			if snmp.Added[i] && (!snmp.Block[i] || !snmp.Secret[i]) {
				t.Errorf("%s: %q is added and not a block's secret line", v.name, l)
			}
		}
		// the walkthrough types the same lines, and says what add means
		text := renderText(t, req, d)
		live, commented := walkBody(t, text)
		for _, l := range snmp.Lines {
			if !live[l] {
				t.Errorf("%s: %q is not live", v.name, l)
			}
		}
		found := false
		for c := range commented {
			found = found || strings.Contains(c, "Its add lines state one client each of a community the block does not own")
			if strings.Contains(c, "other-ro") || strings.Contains(c, "nms-ro") {
				t.Errorf("%s: a comment holds a string: %q", v.name, c)
			}
		}
		if !found {
			t.Errorf("%s: the walkthrough does not explain the add lines", v.name)
		}
		// the unrestricted IPv4 client is a permit of the filter, as a set one
		// is; the restricted one and the IPv6 one are not
		acl, _ := sectionOf(secs, "mgmt-acl")
		joined := strings.Join(acl.Lines, "\n")
		if !strings.Contains(joined, "permit-snmp from source-address 198.51.100.10/32") {
			t.Errorf("%s: the filter does not permit the added client:\n%s", v.name, joined)
		}
		for _, no := range []string{"203.0.113.0/24", "2001:db8::10"} {
			if strings.Contains(joined, "permit-snmp from source-address "+no) {
				t.Errorf("%s: the filter permits %s", v.name, no)
			}
		}
	}
}

// A block of set lines alone has no mark and no note: the rendering is what
// it was.
func TestASetBlockHasNoAddedMarks(t *testing.T) {
	lab := managedProfiles()[0]
	req, d := juniperInput(t, lab, variants[3], blockText)
	snmp, _ := sectionOf(mustManaged(t, req, d), "snmp")
	if snmp.Added != nil {
		t.Errorf("Added: %v", snmp.Added)
	}
	if strings.Contains(renderText(t, req, d), "Its add lines") {
		t.Error("the walkthrough explains add lines the block does not have")
	}
}

// An added community whose string is the scope's own community is refused as
// a set one is.
func TestAddedCommunityEqualToTheStructuredOne(t *testing.T) {
	lab := managedProfiles()[0]
	text := "add snmp community " + lab.snmp.Community + " clients 192.0.2.60/32\n"
	req, d := juniperInput(t, lab, variants[3], text)
	_, err := Managed(req, d)
	if err == nil {
		t.Fatal("Managed accepted it")
	}
	if strings.Contains(err.Error(), lab.snmp.Community) {
		t.Errorf("the error holds the string: %v", err)
	}
	if !strings.Contains(err.Error(), "Community 1 of the SNMP block of scope 'lab'") {
		t.Errorf("the error: %v", err)
	}
}
