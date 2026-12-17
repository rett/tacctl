package plan

// The login and rule 4 of the lock-out guard (D343): a login that works was
// accepted by every filter on its way, so a filter that alone decides and
// does not accept it from --from says that the device sees the login from
// another address (a NAT, a VPN, a container). "It did not accept it before"
// proves nothing for the login: its changes are judged for an address that is
// not known.

import (
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devices"
)

// ownerDeny is the owner's filter: one term that accepts a list, the
// implicit discard, on lo0.
const ownerDeny = `set firewall family inet filter Deny term t1 from source-prefix-list mgmt-hosts
set firewall family inet filter Deny term t1 then accept
set interfaces lo0 unit 0 family inet filter input Deny
`

// elsewhereWarned says whether the plan warns that the device sees the login
// from another address than the one given.
func elsewhereWarned(d Delta) bool {
	return fwHas(d.Warnings, "seems to see your login from another address") && fwHas(d.Warnings, "--from <the address the device sees>")
}

// Behind a NAT the device sees the login as 203.0.113.5 and tacctl connects
// from 10.0.2.100: the filter does not accept 10.0.2.100, so the removal of
// the entry the login really comes in by is held back, in a plan and in the
// plan of an apply, and the plan says to give the address the device sees.
func TestJointLoginFromAnotherAddress(t *testing.T) {
	dev := fwDevice(t, ownerDeny+"set policy-options prefix-list mgmt-hosts 203.0.113.5/32\n")
	rms := []devices.Removal{poRemoval("mgmt-hosts", "203.0.113.5/32")}
	for _, apply := range []bool{true, false} {
		o := jointOpt
		o.From, o.Apply = "10.0.2.100", apply
		d := jointPlan(t, dev, "", "", fwLists, fwLists, rms, o)
		if got := typedLines(d); len(got) != 0 {
			t.Errorf("apply %v: the plan types %q", apply, got)
		}
		if !heldWith(d, removalHeldPrefix, "mgmt-hosts 203.0.113.5/32", "an address tacctl does not know", "another address than 10.0.2.100", elsewhereWayOut) {
			t.Errorf("apply %v: withheld %q", apply, d.Withheld)
		}
		if !elsewhereWarned(d) || !hasWarning(d, "another address than 10.0.2.100", "the firewall filter Deny (applied on lo0 unit 0 family inet input) does not accept a login from it") {
			t.Errorf("apply %v: warnings %q", apply, d.Warnings)
		}
		whose := "the address given with --from"
		if apply {
			whose = "the address this apply connects from"
		}
		if !fwHas(d.Warnings, whose) {
			t.Errorf("apply %v: the warning does not say %q: %q", apply, whose, d.Warnings)
		}
	}
	// the address the device sees: held, for the login, as before
	o := jointOpt
	o.From = "203.0.113.5"
	d := jointPlan(t, dev, "", "", fwLists, fwLists, rms, o)
	if got := typedLines(d); len(got) != 0 || !heldWith(d, "accepts tcp from 203.0.113.5 to port 22", "could be cut off") || elsewhereWarned(d) {
		t.Errorf("from 203.0.113.5: typed %q, withheld %q, warnings %q", got, d.Withheld, d.Warnings)
	}
	// a filter that discards the login by an earlier term says the same
	dev = fwDevice(t, "set firewall family inet filter Deny term t0 from source-address 203.0.113.5/32\nset firewall family inet filter Deny term t0 then discard\n"+
		ownerDeny+"set policy-options prefix-list mgmt-hosts 203.0.113.5/32\n")
	d = jointPlan(t, dev, "", "", fwLists, fwLists, rms, o)
	if got := typedLines(d); len(got) != 0 || !elsewhereWarned(d) {
		t.Errorf("an earlier discard: typed %q, warnings %q", got, d.Warnings)
	}
}

// The owner's rollouts behind the same NAT: what holds for every address is
// typed (an entry added to the list the accepting term reads, a new term that
// accepts, with its insert line, a discard of traffic that is not the login's),
// what does not hold for every address is held back.
func TestJointLoginFromAnotherAddressTypesWhatHoldsForEveryAddress(t *testing.T) {
	dev := fwDevice(t, ownerDeny)
	o := jointOpt
	o.From = "10.0.2.100"
	add := fwLists + "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n"
	if d := jointPlan(t, dev, "", "", fwLists, add, nil, o); !strings.Contains(strings.Join(typedLines(d), "\n"), "mgmt-hosts 192.0.2.50/32") {
		t.Errorf("an entry added: typed %q, withheld %q", typedLines(d), d.Withheld)
	}
	accept := "set firewall family inet filter Deny term t0 from source-prefix-list snmp-pollers\nset firewall family inet filter Deny term t0 then accept\n" +
		"insert firewall family inet filter Deny term t0 before term t1\n"
	if d := jointPlan(t, dev, accept, accept, fwLists, fwLists, nil, o); len(lines(d, "firewall")) != 3 {
		t.Errorf("a new accepting term: typed %q, withheld %q", typedLines(d), d.Withheld)
	}
	udp := "set firewall family inet filter Deny term no-udp from protocol udp\nset firewall family inet filter Deny term no-udp then discard\n" +
		"insert firewall family inet filter Deny term no-udp before term t1\n"
	if d := jointPlan(t, dev, udp, udp, fwLists, fwLists, nil, o); len(lines(d, "firewall")) != 3 {
		t.Errorf("a discard of udp: typed %q, withheld %q", typedLines(d), d.Withheld)
	}
	// the swap of the entry for a range: whether the range covers the login
	// is not known
	swap := "set policy-options prefix-list snmp-pollers 203.0.113.0/24\nset policy-options prefix-list mgmt-hosts 198.51.0.0/16\n"
	d := jointPlan(t, dev, "", "", fwLists, swap, []devices.Removal{poRemoval("mgmt-hosts", "198.51.100.0/24")}, o)
	if got := removalLines(d); len(got) != 0 || !elsewhereWarned(d) {
		t.Errorf("a swap: removals %q, warnings %q", got, d.Warnings)
	}
}

// From an address the filter accepts, the owner's rollouts are typed as they
// were: an entry added, a swap for a range that covers the login, the removal
// of somebody else's entry and a new accepting term with its insert line; on a
// device where the filter is attached nowhere the entry is typed with its note.
func TestJointOwnerRolloutsAreTyped(t *testing.T) {
	dev := fwDevice(t, ownerDeny+"set policy-options prefix-list mgmt-hosts 203.0.113.5/32\n")
	add := fwLists + "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n"
	d := jointPlan(t, dev, "", "", fwLists, add, nil, jointOpt)
	if !strings.Contains(strings.Join(typedLines(d), "\n"), "mgmt-hosts 192.0.2.50/32") || elsewhereWarned(d) {
		t.Errorf("an entry added: typed %q, warnings %q", typedLines(d), d.Warnings)
	}
	swap := "set policy-options prefix-list snmp-pollers 203.0.113.0/24\nset policy-options prefix-list mgmt-hosts 198.51.0.0/16\n"
	d = jointPlan(t, dev, "", "", fwLists, swap, []devices.Removal{poRemoval("mgmt-hosts", "198.51.100.0/24")}, jointOpt)
	if got := removalLines(d); len(got) != 1 || !fwHas(d.Warnings, "covers it") {
		t.Errorf("a swap: removals %q, withheld %q", got, d.Withheld)
	}
	d = jointPlan(t, dev, "", "", fwLists, fwLists, []devices.Removal{poRemoval("mgmt-hosts", "203.0.113.5/32")}, jointOpt)
	if got := removalLines(d); len(got) != 1 {
		t.Errorf("somebody else's entry: removals %q, withheld %q", got, d.Withheld)
	}
	accept := "set firewall family inet filter Deny term t0 from source-prefix-list snmp-pollers\nset firewall family inet filter Deny term t0 then accept\n" +
		"insert firewall family inet filter Deny term t0 before term t1\n"
	if d := jointPlan(t, dev, accept, accept, fwLists, fwLists, nil, jointOpt); len(lines(d, "firewall")) != 3 {
		t.Errorf("a new accepting term: typed %q, withheld %q", typedLines(d), d.Withheld)
	}
	nowhere := fwDevice(t, strings.ReplaceAll(ownerDeny, "set interfaces lo0 unit 0 family inet filter input Deny\n", ""))
	d = jointPlan(t, nowhere, "", "", fwLists, add, nil, jointOpt)
	if !strings.Contains(strings.Join(typedLines(d), "\n"), "mgmt-hosts 192.0.2.50/32") || !fwHas(d.Warnings, "applied nowhere") {
		t.Errorf("attached nowhere: typed %q, warnings %q", typedLines(d), d.Warnings)
	}
}

// Rule 4 stays for the authentication servers: the device itself addresses
// the server, so the address of its answers is the one the configuration
// names, and answers the filter discards today are no answers to lose.
func TestJointRuleFourHoldsForTheServers(t *testing.T) {
	dev := fwDevice(t, `set firewall family inet filter edge-in term allow-mgmt from source-prefix-list mgmt-hosts
set firewall family inet filter edge-in term allow-mgmt then accept
set firewall family inet filter edge-in term deny-rest then discard
`+fwLo0)
	// a new discard of tcp from the tacplus server's port, which the filter
	// does not accept today
	b := jp + "no-aaa from source-address 192.0.2.10/32\n" + jp + "no-aaa from protocol tcp\n" + jp + "no-aaa from source-port tacacs\n" + jp + "no-aaa then discard\n" +
		"insert firewall family inet filter edge-in term no-aaa before term allow-mgmt\n"
	d := jointPlan(t, dev, b, b, fwLists, fwLists, nil, jointOpt)
	if got := lines(d, "firewall"); len(got) != 5 || elsewhereWarned(d) {
		t.Errorf("typed %q, withheld %q", got, d.Withheld)
	}
}

// Rule 4 is not used for the login anywhere: a filter of a data interface
// that does not accept the login from --from infers nothing (the login may
// come in elsewhere), and a change that meets the login there is held back.
func TestJointRuleFourIsNotUsedForTheLogin(t *testing.T) {
	dev := fwDevice(t, jp+"allow from source-prefix-list snmp-pollers\n"+jp+"allow then accept\n"+jp+"deny-rest then discard\n"+fwPhys)
	b := jp + "no-tcp from protocol tcp\n" + jp + "no-tcp then discard\ninsert firewall family inet filter edge-in term no-tcp before term allow\n"
	d := jointPlan(t, dev, b, b, fwLists, fwLists, nil, jointOpt)
	if got := lines(d, "firewall"); len(got) != 0 || elsewhereWarned(d) {
		t.Errorf("typed %q, warnings %q", got, d.Warnings)
	}
	if !heldWith(d, "does not accept tcp from 198.51.100.7 to port 22", "may reach the device another way or from another address", "its term no-tcp") {
		t.Errorf("withheld %q", d.Withheld)
	}
}
