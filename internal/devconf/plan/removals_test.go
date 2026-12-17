package plan

// The removals of the policy-options and snmp blocks (D337, 'absent' lines):
// the plan deletes exactly the named entry, on the devices that have it, unless
// a guard holds it back with a reason. Each guard has a test that fails
// without it.

import (
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devices"
)

const absBase = "set version 25.4R1\nset system host-name example-router\n" + anInterface

func poRemoval(list, prefix string) devices.Removal {
	return devices.Removal{Words: []string{"policy-options", "prefix-list", list, prefix}, Origin: "scope block lab juniper policy-options"}
}

func snmpRem(str, prefix string) devices.Removal {
	return devices.Removal{Words: []string{"snmp", "community", str, "clients", prefix}, Secret: true, Origin: "scope block lab juniper snmp"}
}

// poRendering is a policy-options section: the entries it states and the ones
// it requires absent.
func poRendering(set []string, rms ...devices.Removal) devices.Section {
	s := devices.Section{Name: devconf.SectionPolicyOptions, Removals: rms}
	for _, l := range set {
		s.Lines = append(s.Lines, "set policy-options prefix-list "+l)
		s.Secret = append(s.Secret, false)
		s.Block = append(s.Block, true)
	}
	return s
}

func snmpRendering(rms ...devices.Removal) devices.Section {
	return devices.Section{Name: devconf.SectionSNMP, Removals: rms}
}

// aaaRendering holds an authentication server, which the removal guards keep
// reachable.
func aaaRendering(addr string) devices.Section {
	return devices.Section{Name: devconf.SectionAAA, Lines: []string{"set system tacplus-server " + addr + " timeout 10"}, Secret: []bool{false}}
}

// absPlan plans a device given as 'display set' text against a rendering.
func absPlan(t *testing.T, device string, opt Options, secs ...devices.Section) Delta {
	t.Helper()
	cur, err := devconf.Extract("juniper", absBase+device, secs...)
	if err != nil {
		t.Fatal(err)
	}
	return absPlanFrom(t, cur, cur, opt, secs...)
}

func absPlanFrom(t *testing.T, cur, plain devconf.Extracted, opt Options, secs ...devices.Section) Delta {
	t.Helper()
	if opt.Scope == "" {
		opt.Scope = "lab"
	}
	if opt.Device == "" {
		opt.Device = "rtr1"
	}
	d, err := Plan("juniper", secs, cur, plain, opt)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func removalLines(d Delta) []string {
	var out []string
	for _, l := range d.Lines {
		if l.Removal {
			out = append(out, l.Shown())
		}
	}
	return out
}

func hasWarning(d Delta, parts ...string) bool {
	return slices.ContainsFunc(d.Warnings, func(w string) bool {
		for _, p := range parts {
			if !strings.Contains(w, p) {
				return false
			}
		}
		return true
	})
}

func notTyped(t *testing.T, d Delta, what string) {
	t.Helper()
	for _, l := range d.Lines {
		if l.Op == OpDelete {
			t.Errorf("%s: a delete is typed: %q", what, l.Shown())
		}
	}
}

// the filter of the owner's shape: an input filter on lo0 that accepts what
// the list names and discards the rest
const mgmtFilter = "set firewall family inet filter protect-re term allow from source-prefix-list mgmt-hosts\n" +
	"set firewall family inet filter protect-re term allow then accept\n" +
	"set firewall family inet filter protect-re term rest then discard\n" +
	"set interfaces lo0 unit 0 family inet filter input protect-re\n"

const poTwo = "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n" +
	"set policy-options prefix-list mgmt-hosts 192.0.2.51/32\n"

func TestRemovalDeletesExactlyTheEntry(t *testing.T) {
	rend := poRendering([]string{"mgmt-hosts 192.0.2.50/32"}, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	d := absPlan(t, poTwo+"set policy-options prefix-list mgmt-hosts 198.51.100.0/24\n", Options{}, rend)
	if got := removalLines(d); !slices.Equal(got, []string{"delete policy-options prefix-list mgmt-hosts 192.0.2.51/32"}) {
		t.Fatalf("removals: %q\n%v", got, d.Warnings)
	}
	if sp := d.Of(devconf.SectionPolicyOptions); sp.State != StatePlanned || sp.Statements != 1 {
		t.Errorf("section: %+v", sp)
	}
	if len(d.Lines) != 1 {
		t.Errorf("only the entry: %q", lines(d, ""))
	}
	if why := d.Of(devconf.SectionPolicyOptions).Why; !strings.Contains(why, "absent lines of the") || !strings.Contains(why, "never a whole list") {
		t.Errorf("the section's reason: %q", why)
	}
	// the device's other entries are its own, kept, never in a cleanup
	wantKept(t, d, "policy-options", "198.51.100.0/24")
	d2 := absPlan(t, poTwo, Options{Converge: true}, rend)
	for _, l := range d2.Cleanup.Lines {
		if strings.Contains(l.Text, "policy-options") {
			t.Errorf("--converge deletes: %q", l.Text)
		}
	}
	// the report: an item of the extra, fixed by the delete
	var item *Item
	for i := range d.Items {
		if strings.Contains(d.Items[i].Statement, "192.0.2.51/32") {
			item = &d.Items[i]
		}
	}
	if item == nil || !item.Fixed || !strings.Contains(item.Words, "requires it absent") {
		t.Errorf("items: %+v", d.Items)
	}
}

func TestRemovalOfAnEntryTheDeviceLacksIsNothingToDo(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.99/32"))
	d := absPlan(t, poTwo, Options{}, rend)
	if sp := d.Of(devconf.SectionPolicyOptions); sp.State != StateNoChange || len(d.Lines) != 0 {
		t.Errorf("section: %+v lines %q", sp, lines(d, ""))
	}
	if len(d.Withheld) != 0 || len(d.Warnings) != 0 {
		t.Errorf("withheld %q warnings %q", d.Withheld, d.Warnings)
	}
	for _, it := range d.Items {
		t.Errorf("an item: %+v", it)
	}
}

func TestRemovalLeavesAWiderEntryAndSaysSo(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	d := absPlan(t, poTwo+"set policy-options prefix-list mgmt-hosts 192.0.2.0/24\n", Options{}, rend)
	if got := removalLines(d); len(got) != 1 {
		t.Fatalf("removals %q", got)
	}
	if !hasWarning(d, "192.0.2.0/24", "covers it", "stays permitted") {
		t.Errorf("warnings: %q", d.Warnings)
	}
	for _, l := range d.Lines {
		if strings.Contains(l.Text, "192.0.2.0/24") {
			t.Errorf("the wider entry is touched: %q", l.Text)
		}
	}
}

func TestRemovalNeverEmptiesAListTheConfigurationUses(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	only := "set policy-options prefix-list mgmt-hosts 192.0.2.51/32\n"
	// used by a filter: refused, with the reason and a way out (a login
	// the filter accepts would come from the entry itself)
	d := absPlan(t, only+mgmtFilter, Options{}, rend)
	notTyped(t, d, "a used list")
	if !hasWarning(d, "no entry", "use it", "mgmt-hosts") {
		t.Errorf("warnings: %q", d.Warnings)
	}
	if !slices.ContainsFunc(d.Items, func(it Item) bool {
		return strings.Contains(it.Action, "Not removed") && strings.Contains(it.Action, "no entry")
	}) {
		t.Errorf("the item does not say why: %+v", d.Items)
	}
	// a list nothing uses may go empty
	d = absPlan(t, only, Options{}, rend)
	if got := removalLines(d); len(got) != 1 {
		t.Errorf("an unused list: %q %q", got, d.Warnings)
	}
	// used by an snmp client list name: a use too
	d = absPlan(t, only+"set snmp community nms-ro client-list-name mgmt-hosts\n", Options{}, rend)
	notTyped(t, d, "a list a community names")
}

func TestRemovalCountsWhatThePlanAddsToTheList(t *testing.T) {
	rend := poRendering([]string{"mgmt-hosts 192.0.2.60/32"}, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	d := absPlan(t, "set policy-options prefix-list mgmt-hosts 192.0.2.51/32\n"+mgmtFilter, Options{}, rend)
	if got := removalLines(d); len(got) != 1 {
		t.Fatalf("the list has the new entry: %q %q", got, d.Warnings)
	}
	// the sets come first
	var ops []Op
	for _, l := range d.Lines {
		ops = append(ops, l.Op)
	}
	if !slices.Equal(ops, []Op{OpSet, OpDelete}) {
		t.Errorf("order: %v", ops)
	}
}

func TestRemovalTwoEntriesTogetherNeverEmptyAUsedList(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.50/32"), poRemoval("mgmt-hosts", "192.0.2.51/32"))
	d := absPlan(t, poTwo+mgmtFilter, Options{}, rend)
	notTyped(t, d, "both entries of a used list")
	if len(d.Withheld) != 2 {
		t.Errorf("withheld: %q", d.Withheld)
	}
}

func TestRemovalRefusesWhatLocksOutTheAddressYouComeFrom(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	dev := poTwo + mgmtFilter
	// you come from the address the entry names
	d := absPlan(t, dev, Options{From: "192.0.2.51"}, rend)
	notTyped(t, d, "from the removed address")
	if !hasWarning(d, "protect-re", "lo0 unit 0 family inet input", "192.0.2.51") {
		t.Errorf("the reason does not name the filter and the attachment: %q", d.Warnings)
	}
	// another address of the list stays accepted
	d = absPlan(t, dev, Options{From: "192.0.2.50"}, rend)
	if got := removalLines(d); len(got) != 1 {
		t.Errorf("another address: %q %q", got, d.Warnings)
	}
	// an address the filter does not accept now: a login that works comes
	// from another address (a NAT), and the removal is not proved for it
	d = absPlan(t, dev, Options{From: "203.0.113.7"}, rend)
	notTyped(t, d, "an address the filter turns away")
	if !hasWarning(d, "protect-re", "another address than 203.0.113.7", "does not accept a login from it", "--from <the address the device sees>") {
		t.Errorf("an address the filter turns away: %q", d.Warnings)
	}
	// a wider entry of the list still accepts it
	d = absPlan(t, dev+"set policy-options prefix-list mgmt-hosts 192.0.2.0/24\n", Options{From: "192.0.2.51"}, rend)
	if got := removalLines(d); len(got) != 1 {
		t.Errorf("a wider entry accepts it: %q %q", got, d.Warnings)
	}
	// without --from the removal is typed and the plan says it did not check
	d = absPlan(t, dev, Options{}, rend)
	if got := removalLines(d); len(got) != 1 || !hasWarning(d, "--from") {
		t.Errorf("no --from: %q %q", got, d.Warnings)
	}
}

func TestRemovalRefusesWhatLocksOutTheAuthenticationServer(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "198.51.100.5/32"))
	dev := "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\nset policy-options prefix-list mgmt-hosts 198.51.100.5/32\n" +
		"set system tacplus-server 198.51.100.5 timeout 10\n" + mgmtFilter
	d := absPlan(t, dev, Options{From: "192.0.2.50"}, rend, aaaRendering("198.51.100.5"))
	notTyped(t, d, "the server's address")
	if !hasWarning(d, "tacplus server 198.51.100.5", "port 49") {
		t.Errorf("warnings: %q", d.Warnings)
	}
}

func TestRemovalFollowsEveryAttachment(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	opt := Options{From: "192.0.2.51"}
	filter := "set firewall family inet filter edge term allow from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter edge term allow then accept\n" +
		"set firewall family inet filter edge term rest then discard\n"
	for name, attach := range map[string]string{
		"management port": "set interfaces fxp0 unit 0 family inet filter input edge\n",
		"physical":        "set interfaces ge-0/0/1 unit 0 family inet filter input edge\n",
		"irb":             "set interfaces irb unit 10 family inet filter input edge\n",
	} {
		d := absPlan(t, poTwo+filter+attach, opt, rend)
		notTyped(t, d, name)
		if !hasWarning(d, "edge") {
			t.Errorf("%s: warnings %q", name, d.Warnings)
		}
	}
	// the filter is applied to the output direction of an interface: the
	// address is a destination there
	out := "set firewall family inet filter edge term allow from destination-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter edge term allow then accept\n" +
		"set firewall family inet filter edge term rest then discard\n" +
		"set interfaces ge-0/0/1 unit 0 family inet filter output edge\n"
	d := absPlan(t, poTwo+out, opt, rend)
	notTyped(t, d, "output filter")
	// the second attachment is the one that matters
	d = absPlan(t, poTwo+filter+"set interfaces ge-0/0/1 unit 0 family inet filter input edge\nset interfaces ge-0/0/2 unit 0 family inet filter input edge\n", opt, rend)
	notTyped(t, d, "two attachments")
	// attached nowhere: typed, and the plan says the filter was not considered
	d = absPlan(t, poTwo+filter, opt, rend)
	if got := removalLines(d); len(got) != 1 || !hasWarning(d, "edge", "applied nowhere") {
		t.Errorf("attached nowhere: %q %q", got, d.Warnings)
	}
	// a filter list of several filters shares the decision: the other filters
	// may accept it, and tacctl does not combine them, so the removal is held
	// back
	shared := poTwo + filter + "set interfaces ge-0/0/1 unit 0 family inet filter input-list edge\nset interfaces ge-0/0/1 unit 0 family inet filter input-list other\n"
	d = absPlan(t, shared, opt, rend)
	notTyped(t, d, "a filter list")
	if !hasWarning(d, "edge", "applies other filters in the same direction") {
		t.Errorf("a filter list: %q", d.Warnings)
	}
}

func TestRemovalReadsTheTermsInOrder(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	opt := Options{From: "192.0.2.51"}
	// an earlier term accepts the address by another list: it stays accepted
	dev := poTwo + "set policy-options prefix-list snmp-pollers 192.0.2.0/24\n" +
		"set firewall family inet filter protect-re term first from source-prefix-list snmp-pollers\n" +
		"set firewall family inet filter protect-re term first then accept\n" +
		"set firewall family inet filter protect-re term allow from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter protect-re term allow then accept\n" +
		"set firewall family inet filter protect-re term rest then discard\n" +
		"set interfaces lo0 unit 0 family inet filter input protect-re\n"
	d := absPlan(t, dev, opt, rend)
	if got := removalLines(d); len(got) != 1 {
		t.Errorf("an earlier term accepts it: %q %q", got, d.Warnings)
	}
	// the filter accepts everything but what the list names: removing an
	// entry of a discard list opens, never closes
	dev2 := poTwo + "set firewall family inet filter protect-re term deny from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter protect-re term deny then discard\n" +
		"set firewall family inet filter protect-re term rest then accept\n" +
		"set interfaces lo0 unit 0 family inet filter input protect-re\n"
	d = absPlan(t, dev2, Options{From: "203.0.113.7"}, rend)
	if got := removalLines(d); len(got) != 1 {
		t.Errorf("a discard list: %q %q", got, d.Warnings)
	}
	// except: removing an entry of the excluded list makes the term match
	dev3 := poTwo + "set policy-options prefix-list blocked 192.0.2.51/32\n" +
		"set firewall family inet filter protect-re term allow from source-address 192.0.2.0/24\n" +
		"set firewall family inet filter protect-re term allow from source-prefix-list blocked except\n" +
		"set firewall family inet filter protect-re term allow then accept\n" +
		"set interfaces lo0 unit 0 family inet filter input protect-re\n"
	rend3 := poRendering(nil, poRemoval("blocked", "192.0.2.51/32"))
	d = absPlan(t, dev3+"set policy-options prefix-list blocked 192.0.2.77/32\n", Options{From: "192.0.2.88"}, rend3)
	if got := removalLines(d); len(got) != 1 {
		t.Errorf("an except list: %q %q", got, d.Warnings)
	}
}

func TestRemovalNamesWhatItCannotTell(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	// a term that matches on a condition tacctl does not model: the filter
	// may or may not have accepted, and the removal is held back
	dev := poTwo + "set firewall family inet filter protect-re term allow from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter protect-re term allow from tcp-flags syn\n" +
		"set firewall family inet filter protect-re term allow then accept\n" +
		"set firewall family inet filter protect-re term rest then discard\n" +
		"set interfaces lo0 unit 0 family inet filter input protect-re\n"
	d := absPlan(t, dev, Options{From: "192.0.2.51"}, rend)
	notTyped(t, d, "an unmodelled condition")
	if !hasWarning(d, "may accept", "protect-re") {
		t.Errorf("an unmodelled condition: %q", d.Warnings)
	}
}

func TestRemovalIsNamedNotTypedWhenDeactivated(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	for name, deact := range map[string]string{
		"entry":     "deactivate policy-options prefix-list mgmt-hosts 192.0.2.51/32",
		"list":      "deactivate policy-options prefix-list mgmt-hosts",
		"hierarchy": "deactivate policy-options",
	} {
		t.Run(name, func(t *testing.T) {
			d := absPlan(t, poTwo+deact+"\n", Options{}, rend)
			notTyped(t, d, name)
			if !hasWarning(d, "not removed", "deactivated") || len(d.Withheld) != 1 {
				t.Errorf("not named: %q %q", d.Warnings, d.Withheld)
			}
		})
	}
}

func TestRemovalWithAnOlderRecordSaysPull(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	cur, err := devconf.Extract("juniper", absBase+poTwo+mgmtFilter, rend)
	if err != nil {
		t.Fatal(err)
	}
	// a record of 0.2.30: no uses recorded
	old := cur
	old.Refs = nil
	d := absPlanFrom(t, old, old, Options{From: "192.0.2.51"}, rend)
	notTyped(t, d, "an older record")
	if !hasWarning(d, "did not record what uses the list mgmt-hosts", "tacctl device config pull rtr1") {
		t.Errorf("warnings: %q", d.Warnings)
	}
	// a record that looked for other lists
	other := cur
	other.Refs = cur.Refs.Clone()
	other.Refs.Lists = []string{"snmp-pollers"}
	d = absPlanFrom(t, other, other, Options{}, rend)
	notTyped(t, d, "a list the pull did not look at")
	// a list added to the block after the pull is unread
	later := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"), poRemoval("snmp-pollers", "203.0.113.9/32"))
	cur2 := cur
	d = absPlanFrom(t, cur2, cur2, Options{}, later)
	if !hasWarning(d, "snmp-pollers") {
		t.Errorf("warnings: %q", d.Warnings)
	}
	for _, l := range d.Lines {
		if strings.Contains(l.Text, "snmp-pollers") {
			t.Errorf("a list the pull did not read is typed: %q", l.Text)
		}
	}
}

func TestRemovalWithATruncatedRecordIsHeldBack(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	cur, err := devconf.Extract("juniper", absBase+poTwo+mgmtFilter, rend)
	if err != nil {
		t.Fatal(err)
	}
	cur.Refs.Truncated = true
	d := absPlanFrom(t, cur, cur, Options{From: "192.0.2.50"}, rend)
	notTyped(t, d, "a truncated record")
	if !hasWarning(d, "more statements than a pull records") {
		t.Errorf("warnings: %q", d.Warnings)
	}
}

func TestRemovalFromAGroupIsNotTyped(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	cur, err := devconf.Extract("juniper", absBase+poTwo, rend)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := devconf.Extract("juniper", absBase+"set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n", rend)
	if err != nil {
		t.Fatal(err)
	}
	d := absPlanFrom(t, cur, plain, Options{}, rend)
	notTyped(t, d, "an entry a group supplies")
	if !hasWarning(d, "configuration group supplies it") {
		t.Errorf("warnings: %q", d.Warnings)
	}
	// no plain view at all: the group cannot be ruled out
	noPlain := cur
	d = absPlanFrom(t, cur, devconf.Extracted{}, Options{}, rend)
	_ = noPlain
	notTyped(t, d, "no plain view")
	if !hasWarning(d, "no plain view") {
		t.Errorf("warnings: %q", d.Warnings)
	}
}

func TestRemovalIsNotTypedForAClassThatCannotSeeTheList(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	ro := &Class{Name: "RO-CLASS", Permissions: []string{"view", "view-configuration", "network"}}
	d := absPlan(t, poTwo, Options{Class: ro}, rend)
	notTyped(t, d, "a class that cannot see policy-options")
	if sp := d.Of(devconf.SectionPolicyOptions); sp.State != StateSkipped {
		t.Errorf("section: %+v", sp)
	}
}

func TestRemovalInAnEmptyDoubtfulReadIsNotDone(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	d := absPlan(t, "set system services ssh\n", Options{}, rend)
	if !hasWarning(d, "read empty") {
		t.Errorf("warnings: %q", d.Warnings)
	}
	if len(d.Withheld) != 1 {
		t.Errorf("the absent entry is not named: %q", d.Withheld)
	}
}

func TestRemovalBackoutTypesTheEntryAgain(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))
	d := absPlan(t, poTwo, Options{}, rend)
	var back []string
	for _, l := range d.Backout {
		back = append(back, l.Shown())
	}
	if !slices.Equal(back, []string{"set policy-options prefix-list mgmt-hosts 192.0.2.51/32"}) {
		t.Errorf("back-out: %q", back)
	}
	// the kept back-out has the line too: nothing in it is a secret
	if !d.backoutKept() {
		t.Error("the back-out is not kept")
	}
}

func TestRemovalIsPartOfTheShape(t *testing.T) {
	with := absPlan(t, poTwo, Options{}, poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32")))
	other := absPlan(t, poTwo, Options{}, poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.50/32")))
	h1, l1 := Shape(with)
	h2, _ := Shape(other)
	if h1 == h2 {
		t.Errorf("two removals of different entries have one shape %s", h1)
	}
	if !slices.ContainsFunc(l1, func(s string) bool { return s == "delete policy-options prefix-list mgmt-hosts 192.0.2.51/32" }) {
		t.Errorf("the shape's lines: %q", l1)
	}
}

func TestRemovalAllowListAdmitsExactlyTheEntry(t *testing.T) {
	rend := []devices.Section{poRendering([]string{"mgmt-hosts 192.0.2.50/32"}, poRemoval("mgmt-hosts", "192.0.2.51/32")), snmpRendering(snmpRem("example-ro", "192.0.2.11/32"))}
	a := Allow{Vendor: "juniper", Expected: rend, Sections: []string{"policy-options", "snmp"}}
	for _, ok := range []string{
		"delete policy-options prefix-list mgmt-hosts 192.0.2.51/32",
		"delete snmp community example-ro clients 192.0.2.11/32",
	} {
		if err := a.Check(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"delete policy-options prefix-list mgmt-hosts 192.0.2.50/32", // an entry the block sets
		"delete policy-options prefix-list mgmt-hosts 192.0.2.99/32", // another entry
		"delete policy-options prefix-list mgmt-hosts",               // the list
		"delete policy-options prefix-list",                          // the hierarchy
		"delete policy-options",
		"delete policy-options prefix-list snmp-pollers 192.0.2.51/32", // another list
		"delete snmp community example-ro clients 192.0.2.99/32",
		"delete snmp community example-ro clients",
		"delete snmp community example-ro",
		"delete snmp community other-ro clients 192.0.2.11/32",
		"delete snmp",
		"set policy-options prefix-list mgmt-hosts 192.0.2.51/32", // a set of the removed entry
	} {
		if err := a.Check(bad); err == nil {
			t.Errorf("%q is allowed", bad)
		}
	}
	// no rendering: the tables alone never admit it (fail closed)
	if err := (Allow{Vendor: "juniper"}).Check("delete policy-options prefix-list mgmt-hosts 192.0.2.51/32"); err == nil {
		t.Error("allowed without a rendering")
	}
	// the section is not planned
	if err := (Allow{Vendor: "juniper", Expected: rend, Sections: []string{"snmp"}}).Check("delete policy-options prefix-list mgmt-hosts 192.0.2.51/32"); err == nil {
		t.Error("allowed for a section that is not planned")
	}
	// a rendering without the removal
	plain := []devices.Section{poRendering([]string{"mgmt-hosts 192.0.2.50/32"})}
	if err := (Allow{Vendor: "juniper", Expected: plain}).Check("delete policy-options prefix-list mgmt-hosts 192.0.2.51/32"); err == nil {
		t.Error("allowed without the block's absent line")
	}
}

// --- snmp ------------------------------------------------------------------------------

const snmpTwo = "set snmp community example-ro clients 192.0.2.10/32\nset snmp community example-ro clients 192.0.2.11/32\n"

func TestRemovalOfAnSNMPClient(t *testing.T) {
	rend := snmpRendering(snmpRem("example-ro", "192.0.2.11/32"))
	d := absPlan(t, snmpTwo, Options{}, rend)
	if got := removalLines(d); !slices.Equal(got, []string{"delete snmp community <secret:1> clients 192.0.2.11/32"}) {
		t.Fatalf("removals: %q %q", got, d.Warnings)
	}
	// the string is typed, and nowhere shown
	var typed string
	for _, l := range d.Lines {
		if l.Removal {
			typed = l.Text
			if !l.Secret || !l.HasValue {
				t.Errorf("the line is not marked as holding a secret: %+v", l)
			}
		}
	}
	if typed != "delete snmp community example-ro clients 192.0.2.11/32" {
		t.Errorf("typed: %q", typed)
	}
	region, err := Plain(d, Header{}, Wrapper{})
	if err != nil {
		t.Fatal(err)
	}
	_ = region
	js, err := JSON(d, Header{}, Wrapper{})
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{"json": string(js), "display": d.Display(), "shape": strings.Join(func() []string { _, l := Shape(d); return l }(), "\n")} {
		if strings.Contains(s, "example-ro") {
			t.Errorf("%s holds the string:\n%s", name, s)
		}
	}
	for _, l := range d.Backout {
		if strings.Contains(l.Shown(), "example-ro") {
			t.Errorf("the back-out shows the string: %q", l.Shown())
		}
	}
}

func TestRemovalOfAnSNMPClientBacksOutWithItsFlag(t *testing.T) {
	// the pull showed the entry with the restrict flag, and the community has
	// a permit client besides
	rend := snmpRendering(snmpRem("example-ro", "192.0.2.11/32"))
	d := absPlan(t, "set snmp community example-ro clients 192.0.2.10/32\nset snmp community example-ro clients 192.0.2.11/32 restrict\n", Options{}, rend)
	if got := removalLines(d); !slices.Equal(got, []string{"delete snmp community <secret:1> clients 192.0.2.11/32"}) {
		t.Fatalf("removals: %q %q", got, d.Warnings)
	}
	if !hasWarning(d, "restrict", "lets the address use the community") {
		t.Errorf("no warning about removing a restrict: %q", d.Warnings)
	}
	var back *Line
	for i := range d.Backout {
		if d.Backout[i].Op == OpSet {
			back = &d.Backout[i]
		}
	}
	if back == nil || back.Shown() != "set snmp community <secret:1> clients 192.0.2.11/32 restrict" || !back.HasValue || back.Text != "set snmp community example-ro clients 192.0.2.11/32 restrict" {
		t.Errorf("back-out: %+v", d.Backout)
	}
	// the kept back-out holds a note and not the string
	kept := d.kept()
	for _, l := range kept.Backout {
		if strings.Contains(l.Text, "example-ro") {
			t.Errorf("the kept back-out holds the string: %q", l.Text)
		}
	}
	// the entry without the flag on the device backs out without it
	d = absPlan(t, snmpTwo, Options{}, rend)
	for _, l := range d.Backout {
		if l.Op == OpSet && strings.Contains(l.Shown(), "restrict") {
			t.Errorf("the flag the device did not have: %q", l.Shown())
		}
	}
}

func TestRemovalNeverOpensACommunityToEveryAddress(t *testing.T) {
	rend := snmpRendering(snmpRem("example-ro", "192.0.2.11/32"))
	only := "set snmp community example-ro clients 192.0.2.11/32\n"
	d := absPlan(t, only, Options{}, rend)
	notTyped(t, d, "the last client")
	if !hasWarning(d, "no client", "answers every address") {
		t.Errorf("warnings: %q", d.Warnings)
	}
	// a restrict entry is no permit: the last permit client still counts
	d = absPlan(t, only+"set snmp community example-ro clients 203.0.113.0/24 restrict\n", Options{}, rend)
	notTyped(t, d, "the last permit client beside a restrict")
	// two removals that together take the last two
	both := snmpRendering(snmpRem("example-ro", "192.0.2.10/32"), snmpRem("example-ro", "192.0.2.11/32"))
	d = absPlan(t, snmpTwo, Options{}, both)
	notTyped(t, d, "every client at once")
	// a client list the device holds and knows to be non-empty counts
	d = absPlan(t, only+"set snmp community example-ro client-list-name pollers\nset snmp client-list pollers 198.51.100.0/24\n", Options{}, rend)
	if got := removalLines(d); len(got) != 1 {
		t.Errorf("a client list with an entry: %q %q", got, d.Warnings)
	}
	// a list the device names and does not have decides nothing
	d = absPlan(t, only+"set snmp community example-ro client-list-name pollers\n", Options{}, rend)
	notTyped(t, d, "a client list that is not known to hold an address")
}

// The last client goes only when the community's client list holds an address
// in force once the plan is typed: on the device and left there, or typed by
// this very plan. One the plan holds back or leaves out is none.
func TestRemovalOfTheLastClientReadsTheClientListAfterThePlan(t *testing.T) {
	const last = "set snmp community example-ro client-list-name pollers\nset snmp community example-ro clients 192.0.2.11/32\n"
	const entry = "set policy-options prefix-list pollers 198.51.100.7/32"
	const off = "set policy-options prefix-list pollers 203.0.113.9/32\ndeactivate policy-options prefix-list pollers 203.0.113.9/32\n"
	rend := snmpRendering(snmpRem("example-ro", "192.0.2.11/32"))
	lists := poRendering([]string{"pollers 198.51.100.7/32"})
	for _, c := range []struct {
		name, dev string
		opt       Options
		secs      []devices.Section
		typed     bool
	}{
		{"an active entry", last + entry + "\n", Options{}, []devices.Section{rend, lists}, true},
		{"an entry this plan types", last, Options{}, []devices.Section{rend, lists}, true},
		{"an entry of a plan of the snmp section alone", last, Options{Sections: []string{devconf.SectionSNMP}}, []devices.Section{rend, lists}, false},
		{"a client list with no address", last + "set snmp client-list pollers\n", Options{}, []devices.Section{rend}, false},
		{"a client list that only denies", last + "set snmp client-list pollers 198.51.100.0/24 restrict\n", Options{}, []devices.Section{rend}, false},
		{"a prefix list with no entry", last + "set policy-options prefix-list pollers\n", Options{}, []devices.Section{rend, lists}, true},
		{"the entry is deactivated", last + entry + "\ndeactivate policy-options prefix-list pollers 198.51.100.7/32\n", Options{}, []devices.Section{rend, lists}, false},
		{"the list is deactivated and the plan holds its entry back", last + "set policy-options prefix-list pollers 203.0.113.9/32\ndeactivate policy-options prefix-list pollers\n", Options{}, []devices.Section{rend, lists}, false},
		{"the client-list-name is deactivated", last + entry + "\ndeactivate snmp community example-ro client-list-name\n", Options{}, []devices.Section{rend, lists}, false},
		{"the list's only active entry is required absent too and held back", last + entry + "\n" + off, Options{},
			[]devices.Section{rend, poRendering(nil, poRemoval("pollers", "198.51.100.7/32"))}, true},
		{"the only other entry is deactivated", last + off, Options{}, []devices.Section{rend, poRendering([]string{"pollers 203.0.113.9/32"})}, false},
		{"a client whose restrict flag is deactivated stays", last + "set snmp community example-ro clients 203.0.113.0/24 restrict\ndeactivate snmp community example-ro clients 203.0.113.0/24 restrict\n", Options{}, []devices.Section{rend}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := absPlan(t, c.dev, c.opt, c.secs...)
			var got []string
			for _, l := range removalLines(d) {
				if strings.Contains(l, " snmp ") {
					got = append(got, l)
				}
			}
			if c.typed {
				if len(got) != 1 || hasWarning(d, "not removed", "with no client") {
					t.Errorf("not typed: %q %q", got, d.Warnings)
				}
				return
			}
			if len(got) != 0 || !hasWarning(d, "not removed", "clients 192.0.2.11/32", "with no client", "answer") {
				t.Errorf("typed %q, warnings %q", got, d.Warnings)
			}
			held := false
			for _, h := range d.Held {
				held = held || h.Subject == snmpHeldSubject && strings.Contains(h.Why, "with no client")
			}
			if !held {
				t.Errorf("held back: %+v", d.Held)
			}
			for _, sp := range d.Sections {
				n := 0
				for _, l := range d.Lines {
					if l.Section == sp.Name {
						n++
					}
				}
				if sp.Statements != n || sp.Name == devconf.SectionSNMP && n == 0 && sp.State == StatePlanned {
					t.Errorf("section %s: %d statements (%s), %d lines", sp.Name, sp.Statements, sp.State, n)
				}
			}
			if strings.Contains(strings.Join(d.Warnings, " ")+strings.Join(d.Withheld, " "), "example-ro") {
				t.Errorf("a string is shown: %q %q", d.Warnings, d.Withheld)
			}
		})
	}
}

// A restrict flag that alone is deactivated lets the address in: the removal
// is held back as deactivated and never called the removal of a denied one, and
// an add line of that client is held for its flag, not typed to no effect.
func TestAClientWhoseRestrictFlagIsDeactivated(t *testing.T) {
	dev := "set snmp community example-ro clients 192.0.2.11/32 restrict\nset snmp community example-ro clients 192.0.2.10/32\ndeactivate snmp community example-ro clients 192.0.2.11/32 restrict\n"
	d := absPlan(t, dev, Options{}, snmpRendering(snmpRem("example-ro", "192.0.2.11/32")))
	notTyped(t, d, "a client whose flag is deactivated")
	if !hasWarning(d, "not removed", "restrict flag", "let in today") || hasWarning(d, "denied today") {
		t.Errorf("warnings: %q", d.Warnings)
	}
	add := devices.Section{Name: devconf.SectionSNMP, Lines: []string{"set snmp community example-ro clients 192.0.2.11/32"},
		Secret: []bool{true}, Block: []bool{true}, Added: []bool{true}}
	d = absPlan(t, dev, Options{}, add)
	if len(d.Lines) != 0 || !slices.ContainsFunc(d.Withheld, func(w string) bool { return strings.HasPrefix(w, addedFlagPrefix) }) {
		t.Errorf("the add line: %+v, withheld %q", d.Lines, d.Withheld)
	}
	// such a client counts as one the community has
	add.Lines = []string{"set snmp community example-ro clients 198.51.100.7/32"}
	d = absPlan(t, strings.Replace(dev, "set snmp community example-ro clients 192.0.2.10/32\n", "", 1), Options{}, add)
	if len(d.Lines) != 1 {
		t.Errorf("the community has a client: %+v, withheld %q", d.Lines, d.Withheld)
	}
}

func TestRemovalCountsTheClientsThePlanAdds(t *testing.T) {
	rm := snmpRem("example-ro", "192.0.2.11/32")
	add := devices.Section{Name: devconf.SectionSNMP, Removals: []devices.Removal{rm},
		Lines:  []string{"set snmp community example-ro clients 198.51.100.7/32"},
		Secret: []bool{true}, Block: []bool{true}, Added: []bool{true}}
	d := absPlan(t, "set snmp community example-ro clients 192.0.2.11/32\n", Options{}, add)
	if got := removalLines(d); len(got) != 1 {
		t.Fatalf("the plan adds a client: %q %q", got, d.Warnings)
	}
	var ops []Op
	for _, l := range d.Lines {
		ops = append(ops, l.Op)
	}
	if !slices.Equal(ops, []Op{OpSet, OpDelete}) {
		t.Errorf("sets come first: %v", ops)
	}
}

func TestRemovalOfAnSNMPClientNeedsALoginThatSeesTheCommunities(t *testing.T) {
	rend := snmpRendering(snmpRem("example-ro", "192.0.2.11/32"))
	// the login is shown the communities masked: the record says so
	cur, err := devconf.Extract("juniper", absBase+snmpTwo, rend)
	if err != nil {
		t.Fatal(err)
	}
	cur.SecretsVisible = false
	d := absPlanFrom(t, cur, cur, Options{}, rend)
	notTyped(t, d, "a masked login")
	if !hasWarning(d, "shown the device's communities masked") {
		t.Errorf("warnings: %q", d.Warnings)
	}
	// a class that cannot see snmp
	ro := &Class{Name: "RO-CLASS", Permissions: []string{"view", "view-configuration"}}
	d = absPlan(t, snmpTwo, Options{Class: ro}, rend)
	notTyped(t, d, "a class that cannot see snmp")
	if sp := d.Of(devconf.SectionSNMP); sp.State != StateSkipped || sp.Kind != KindClassSkip || len(d.Withheld) != 1 {
		t.Errorf("snmp: %+v %q", sp, d.Withheld)
	}
	// nothing of snmp read, and no class to say the login could see it
	d = absPlan(t, "", Options{}, rend)
	if len(d.Withheld) != 1 {
		t.Errorf("an empty read of an unknown login is not done: %q %q", d.Withheld, d.Warnings)
	}
}

func TestRemovalOfAnSNMPClientNeedsTheRecordToHaveLabelledIt(t *testing.T) {
	rend := snmpRendering(snmpRem("example-ro", "192.0.2.11/32"))
	cur, err := devconf.Extract("juniper", absBase+snmpTwo, rend)
	if err != nil {
		t.Fatal(err)
	}
	old := cur
	old.Removals = nil
	d := absPlanFrom(t, old, old, Options{}, rend)
	notTyped(t, d, "an older record")
	if !hasWarning(d, "before this line was in the block", "tacctl device config pull rtr1") {
		t.Errorf("warnings: %q", d.Warnings)
	}
}

func TestRemovalOfAnSNMPClientDeactivatedOrFromAGroup(t *testing.T) {
	rend := snmpRendering(snmpRem("example-ro", "192.0.2.11/32"))
	for name, deact := range map[string]string{
		"entry":     "deactivate snmp community example-ro clients 192.0.2.11/32",
		"community": "deactivate snmp community example-ro",
		"snmp":      "deactivate snmp",
	} {
		d := absPlan(t, snmpTwo+deact+"\n", Options{}, rend)
		notTyped(t, d, name)
		if !hasWarning(d, "deactivated") {
			t.Errorf("%s: warnings %q", name, d.Warnings)
		}
	}
	cur, err := devconf.Extract("juniper", absBase+snmpTwo, rend)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := devconf.Extract("juniper", absBase+"set snmp community example-ro clients 192.0.2.10/32\n", rend)
	if err != nil {
		t.Fatal(err)
	}
	d := absPlanFrom(t, cur, plain, Options{}, rend)
	notTyped(t, d, "a client a group supplies")
	if !hasWarning(d, "group") {
		t.Errorf("warnings: %q", d.Warnings)
	}
}

func TestRemovalOfAnSNMPClientTheDeviceLacksIsNothingToDo(t *testing.T) {
	rend := snmpRendering(snmpRem("example-ro", "192.0.2.99/32"))
	d := absPlan(t, snmpTwo, Options{}, rend)
	if len(d.Lines) != 0 || len(d.Withheld) != 0 {
		t.Errorf("lines %q withheld %q", lines(d, ""), d.Withheld)
	}
}

func TestRemovalsOfBothSectionsAreInOnePlan(t *testing.T) {
	d := absPlan(t, snmpTwo+poTwo, Options{}, snmpRendering(snmpRem("example-ro", "192.0.2.11/32")),
		poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32")))
	if len(removalLines(d)) != 2 {
		t.Errorf("removals: %q", removalLines(d))
	}
}

func TestRemovalKeptBackoutNeverHoldsTheString(t *testing.T) {
	h, w := Header{Device: "rtr1", Scope: "lab", Vendor: "juniper", Pulled: tPull, Now: tNow, User: "alice"}, Wrapper{ConfirmMinutes: 5}
	rend := snmpRendering(snmpRem("example-ro", "192.0.2.11/32"))
	d := absPlan(t, "set snmp community example-ro clients 192.0.2.10/32\nset snmp community example-ro clients 192.0.2.11/32 restrict\n", Options{}, rend)
	kept, err := StoredBackout(d, h, w)
	if err != nil {
		// every line of this back-out holds the string: nothing is kept
		if !strings.Contains(err.Error(), "no") {
			t.Fatal(err)
		}
		kept = ""
	}
	if strings.Contains(kept, "example-ro") {
		t.Errorf("the kept back-out holds the string:\n%s", kept)
	}
	// the printed back-out types it, once, and shows the label elsewhere
	text, err := Backout(d, h, w)
	if err != nil {
		t.Fatal(err)
	}
	plainText, err := Plain(d, h, w)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "set snmp community example-ro clients 192.0.2.11/32 restrict") {
		t.Errorf("the back-out does not type the entry back with its flag:\n%s", text)
	}
	_ = plainText
	// the policy-options removal has nothing secret, so its back-out is kept
	pd := absPlan(t, poTwo, Options{}, poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32")))
	keptP, err := StoredBackout(pd, h, w)
	if err != nil || !strings.Contains(keptP, "set policy-options prefix-list mgmt-hosts 192.0.2.51/32") {
		t.Errorf("kept back-out: %v\n%s", err, keptP)
	}
}
