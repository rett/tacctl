package plan

import (
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devices"
)

// The statements the guards hold back are grouped per filter or list and per
// reason, the reason once: a removal and a term of one filter are two groups,
// two entries added to one list are one.
func TestHeldBackGroupsTheStatementsPerListAndFilter(t *testing.T) {
	dev := fwDevice(t, jp+"a from source-prefix-list mgmt-hosts\n"+jp+"a then accept\n"+jp+"b from source-prefix-list ops-hosts\n"+jp+"b then accept\n"+jp+"rest then discard\n"+
		"set policy-options prefix-list mgmt-hosts 192.0.2.9/32\nset policy-options prefix-list ops-hosts 198.51.100.0/24\n"+fwLo0)
	b := jp + "b from source-prefix-list ops-hosts\n" + jp + "b then discard\n"
	l := "set policy-options prefix-list mgmt-hosts 192.0.2.9/32\n"
	d := jointPlan(t, dev, b, b, l, l, []devices.Removal{poRemoval("mgmt-hosts", "198.51.100.0/24")}, jointOpt)
	held := d.HeldBack()
	if len(held) != 2 {
		t.Fatalf("%d groups, want one for the list and one for the filter: %+v", len(held), held)
	}
	list, filter := held[0], held[1]
	if list.Subject != "the prefix list mgmt-hosts" || !slices.Equal(list.Statements, []string{"delete policy-options prefix-list mgmt-hosts 198.51.100.0/24"}) {
		t.Errorf("the list's group: %+v", list)
	}
	if filter.Subject != "the firewall filter edge-in (inet)" || len(filter.Statements) != 2 ||
		!slices.Contains(filter.Statements, "set firewall family inet filter edge-in term b then discard") {
		t.Errorf("the filter's group: %+v", filter)
	}
	for _, h := range held {
		if !strings.Contains(h.Why, "could be cut off") {
			t.Errorf("the reason of %s: %q", h.Subject, h.Why)
		}
	}
	// the report says why the term is not typed, not that the login cannot
	// change the section
	rep := strings.Join(strings.Fields(strings.ReplaceAll(Report(d, Header{}, Wrapper{}), "\n#", "\n")), " ")
	if !strings.Contains(rep, "term b then discard). Not typed: the firewall filter edge-in") || strings.Contains(rep, "Not fixable by this login: cannot change 'firewall'") {
		t.Errorf("the report of the held term:\n%s", rep)
	}
	if !strings.Contains(rep, "WARNING: not typed: the changes of the firewall filter edge-in (inet) are held back") {
		t.Errorf("the report does not warn of the filter:\n%s", rep)
	}
}

// Two entries added to one list that a discarding term reads: one group, the
// reason once, both statements named.
func TestHeldBackNamesTheEntriesAddedToOneList(t *testing.T) {
	dev := fwDevice(t, jp+"d from source-prefix-list bad\n"+jp+"d then discard\n"+jp+"a from source-prefix-list mgmt-hosts\n"+jp+"a then accept\n"+
		"set policy-options prefix-list bad 192.0.2.1/32\n"+fwLo0)
	l := "set policy-options prefix-list bad 198.51.100.7/32\nset policy-options prefix-list bad 198.51.100.8/32\n"
	b := "set firewall family inet filter other term t then accept\n"
	d := jointPlan(t, dev, b, b, l, l, nil, jointOpt)
	var held []Held
	for _, h := range d.HeldBack() {
		if h.Subject == "the prefix list bad" {
			held = append(held, h)
		}
	}
	if len(held) != 1 || len(held[0].Statements) != 2 || !slices.Contains(held[0].Statements, "set policy-options prefix-list bad 198.51.100.8/32") {
		t.Errorf("the list's group: %+v (all %+v)", held, d.HeldBack())
	}
}

// A plan that holds nothing back has nothing to say of it.
func TestHeldBackIsEmptyWhenNothingIsHeld(t *testing.T) {
	o := jointOpt
	dev := fwDevice(t, jp+"a from source-prefix-list mgmt-hosts\n"+jp+"a then accept\n"+jp+"rest then discard\n"+fwLo0)
	b := jp + "icmp from protocol icmp\n" + jp + "icmp then accept\ninsert firewall family inet filter edge-in term icmp before term rest\n"
	d := jointPlan(t, dev, b, b, fwLists, fwLists, nil, o)
	if len(d.HeldBack()) != 0 {
		t.Errorf("held: %+v", d.HeldBack())
	}
}

// A removal of an SNMP client that is held back names the client's statement
// as the other lines of the plan do: the community string, which is a secret,
// is not in the group.
func TestHeldBackNeverShowsACommunityString(t *testing.T) {
	rend := snmpRendering(snmpRem("example-ro", "192.0.2.11/32"))
	cur, err := devconf.Extract("juniper", absBase+snmpTwo, rend)
	if err != nil {
		t.Fatal(err)
	}
	cur.SecretsVisible = false
	d := absPlanFrom(t, cur, cur, Options{}, rend)
	held := d.HeldBack()
	if len(held) != 1 || held[0].Subject != snmpHeldSubject {
		t.Fatalf("held: %+v withheld: %q warnings: %q", held, d.Withheld, d.Warnings)
	}
	for _, h := range held {
		if strings.Contains(h.Why+strings.Join(h.Statements, " "), "example-ro") {
			t.Errorf("the community string is shown: %+v", h)
		}
	}
}
