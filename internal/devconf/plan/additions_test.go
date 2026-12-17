package plan

// The entries a policy-options block adds are judged as a removal is: an entry
// added to a list that a discard term or an 'except' reads may turn the login
// from an address a later term accepted into one the filter drops. A list no
// filter reads is typed as before, and a record that did not look for the
// list's uses is typed with a note to pull again.

import (
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
)

// addDevice is a router whose filter drops the addresses of a list before it
// accepts the management hosts, applied on lo0.
const listAddFilter = `set firewall family inet filter edge-in term deny-listed from source-prefix-list blocked
set firewall family inet filter edge-in term deny-listed then discard
set firewall family inet filter edge-in term allow-mgmt from source-prefix-list mgmt-hosts
set firewall family inet filter edge-in term allow-mgmt then accept
set firewall family inet filter edge-in term deny-rest then discard
set policy-options prefix-list blocked 203.0.113.9/32
`

// listAddPlan plans the device against a block of entries only.
func listAddPlan(t *testing.T, device, seen, lists string, opt Options) Delta {
	t.Helper()
	// the pull was made against the rendering that named 'seen'
	pulled := fwExpected(t, "set firewall family inet filter x term t then accept\n", seen)
	exp := fwExpected(t, "set firewall family inet filter x term t then accept\n", lists)
	cur, err := devconf.Extract("juniper", device, pulled...)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Plan("juniper", exp, cur, cur, opt)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestAdditionGuardHoldsAnEntryThatTurnsTheLoginIntoADiscard(t *testing.T) {
	device := fwDevice(t, listAddFilter+fwLo0)
	lists := "set policy-options prefix-list blocked 198.51.100.0/24\n"
	d := listAddPlan(t, device, lists, lists, fwOpt)
	if got := lines(d, "policy-options"); len(got) != 0 {
		t.Errorf("the plan types %q", got)
	}
	if !fwHas(d.Withheld, additionHeldPrefix) || !fwHas(d.Withheld, "could be cut off") || !fwHas(d.Withheld, "would not after the addition") ||
		!fwHas(d.Withheld, "lo0 unit 0 family inet input") {
		t.Errorf("withheld %q", d.Withheld)
	}
	// an entry that does not cover the login is typed
	lists = "set policy-options prefix-list blocked 192.0.2.0/24\n"
	d = listAddPlan(t, device, lists, lists, fwOpt)
	if got := lines(d, "policy-options"); len(got) != 1 || len(d.Withheld) != 0 {
		t.Errorf("an entry elsewhere: lines %q, withheld %q", got, d.Withheld)
	}
	// the same entry on a filter applied nowhere cuts nobody off
	d = listAddPlan(t, fwDevice(t, listAddFilter), "set policy-options prefix-list blocked 198.51.100.0/24\n", "set policy-options prefix-list blocked 198.51.100.0/24\n", fwOpt)
	if got := lines(d, "policy-options"); len(got) != 1 {
		t.Errorf("applied nowhere: %q %q", got, d.Withheld)
	}
}

func TestAdditionGuardJudgesEveryPlace(t *testing.T) {
	lists := "set policy-options prefix-list blocked 198.51.100.0/24\n"
	for name, attach := range map[string]string{"management port": fwMe0, "irb": fwIrb, "physical": fwPhys} {
		d := listAddPlan(t, fwDevice(t, listAddFilter+attach), lists, lists, fwOpt)
		if got := lines(d, "policy-options"); len(got) != 0 || !fwHas(d.Withheld, "could be cut off") {
			t.Errorf("%s: lines %q, withheld %q", name, got, d.Withheld)
		}
	}
}

func TestAdditionGuardFromUnknownWarnsAndApplyHolds(t *testing.T) {
	device := fwDevice(t, listAddFilter+fwLo0)
	lists := "set policy-options prefix-list blocked 198.51.100.0/24\n"
	d := listAddPlan(t, device, lists, lists, Options{Scope: "lab", Device: "jsw1"})
	if len(lines(d, "policy-options")) != 1 || !fwHas(d.Warnings, "no usable --from address was given") {
		t.Errorf("plan: %q %q", lines(d, "policy-options"), d.Warnings)
	}
	d = listAddPlan(t, device, lists, lists, Options{Scope: "lab", Device: "jsw1", Apply: true})
	if len(lines(d, "policy-options")) != 0 || !fwHas(d.Withheld, "the address tacctl reaches the device from is not known") {
		t.Errorf("apply: %q %q", lines(d, "policy-options"), d.Withheld)
	}
}

// A list that no filter reads is typed, and nothing is said.
func TestAdditionGuardIgnoresAListNoFilterReads(t *testing.T) {
	lists := "set policy-options prefix-list voice-nets 198.51.100.0/24\n"
	d := listAddPlan(t, fwDevice(t, listAddFilter+fwLo0), lists, lists, fwOpt)
	if len(lines(d, "policy-options")) != 1 || len(d.Withheld) != 0 || fwHas(d.Warnings, "voice-nets") {
		t.Errorf("lines %q, withheld %q, warnings %q", lines(d, "policy-options"), d.Withheld, d.Warnings)
	}
}

// A record made before the list was named did not look for its uses: the entry
// is typed as before, and the plan says to pull again.
func TestAdditionGuardOlderRecordTypesAndSaysToPull(t *testing.T) {
	device := fwDevice(t, listAddFilter+fwLo0)
	lists := "set policy-options prefix-list blocked 198.51.100.0/24\n"
	exp := fwExpected(t, "set firewall family inet filter x term t then accept\n", lists)
	cur, err := devconf.Extract("juniper", device, exp...)
	if err != nil {
		t.Fatal(err)
	}
	// the record of a pull made by a version that looked for the uses of the
	// lists of removals only
	cur.Refs = &devconf.PolicyRefs{Lists: []string{"other"}}
	d, err := Plan("juniper", exp, cur, cur, fwOpt)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines(d, "policy-options")) != 1 || len(d.Withheld) != 0 {
		t.Errorf("lines %q, withheld %q", lines(d, "policy-options"), d.Withheld)
	}
	if !fwHas(d.Warnings, "did not look for the firewall filters that read the prefix list blocked") || !strings.Contains(strings.Join(d.Warnings, "\n"), "pull the device again") {
		t.Errorf("warnings %q", d.Warnings)
	}
}

// The firewall block's own term reads the list the plan adds to: both guards
// see the list as the plan leaves it.
func TestAdditionAndTermAreJudgedTogether(t *testing.T) {
	device := fwDevice(t, fwReal+fwLo0)
	// the new term drops snmp from the list; the entry added makes the list
	// cover the login's address: the term then cuts the login off
	block := `set firewall family inet filter edge-in term deny-pollers from source-prefix-list snmp-pollers
set firewall family inet filter edge-in term deny-pollers then discard
insert firewall family inet filter edge-in term deny-pollers before term allow-mgmt
`
	exp := fwExpected(t, block, "set policy-options prefix-list snmp-pollers 198.51.100.0/24\nset policy-options prefix-list mgmt-hosts 198.51.100.0/24\n")
	cur, err := devconf.Extract("juniper", device, exp...)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Plan("juniper", exp, cur, cur, fwOpt)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines(d, "firewall")) != 0 || !fwHas(d.Withheld, "could be cut off") {
		t.Errorf("firewall lines %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
}
