package plan

// The lock-out guard (D342), case by case: what it must hold back, what it must
// type, and the reasons it gives. The random filters are in
// lockout_random_test.go, the same cases through the real apply command in
// internal/cli.

import (
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devices"
)

const (
	// lkNoSSH discards the login ahead of the term that accepts it
	lkNoSSH = jp + "no-ssh from protocol tcp\n" + jp + "no-ssh then discard\ninsert firewall family inet filter edge-in term no-ssh before term allow-mgmt\n"
	lkOther = "set firewall family inet filter other term t then accept\n"
)

// The changes an ordinary rollout makes are typed whole, wherever the filter is
// applied: what the guard holds back beyond them is the price of the rule.
func TestLockoutTypesAnOrdinaryRollout(t *testing.T) {
	one := jp + "allow from source-prefix-list mgmt-hosts\n" + jp + "allow then accept\n"
	snmpAfter := strings.ReplaceAll(fwSNMP, "before term deny-rest", "after term allow")
	nested := "set firewall family inet filter outer term sub filter edge-in\nset interfaces lo0 unit 0 family inet filter input outer\n"
	for _, at := range []struct{ name, stmts string }{
		{"lo0", fwLo0}, {"a management port", fwMe0}, {"nowhere", ""}, {"an input-list", fwOther + fwList}, {"nested", nested},
		{"an output too", fwLo0 + "set interfaces lo0 unit 0 family inet filter output edge-in\n"},
	} {
		for _, c := range []struct {
			name, device, block, lists string
			rms                        []devices.Removal
			n                          int
		}{
			{"a new SNMP term", one, snmpAfter, fwLists, nil, 5},
			{"a new address in the list", one, lkOther, fwLists + "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n", nil, 2},
			{"an address swapped for a range that covers the login", one, lkOther, "set policy-options prefix-list mgmt-hosts 198.51.0.0/16\n",
				[]devices.Removal{poRemoval("mgmt-hosts", "198.51.100.0/24")}, 3},
			{"a new SNMP term in a long filter", fwReal, fwSNMP, fwLists, nil, 5},
			{"after a term for fragments", jp + "frag from is-fragment\n" + jp + "frag then discard\n" + fwReal, fwSNMP, fwLists, nil, 5},
			{"after a term for tcp flags", jp + "syn from protocol tcp\n" + jp + "syn from tcp-flags \"(syn & !ack)\"\n" + jp + "syn then policer small\n" + jp + "syn then next term\n" + fwReal, fwSNMP, fwLists, nil, 5},
			{"a count on the last term", fwReal, jp + "deny-rest then count dropped\n", fwLists, nil, 1},
		} {
			if at.name == "an output too" && len(c.rms) > 0 {
				continue // the source list says nothing certain of what leaves
			}
			d := jointPlan(t, fwDevice(t, c.device+at.stmts), c.block, c.block, c.lists, c.lists, c.rms, jointOpt)
			if got := typedLines(d); len(got) != c.n || len(d.Withheld) != 0 {
				t.Errorf("%s, %s: typed %d of %d: %q\nwithheld %q", c.name, at.name, len(got), c.n, got, d.Withheld)
			}
		}
	}
	// a discard of other traffic, where the filter alone decides
	for _, c := range []string{"from destination-port telnet", "from source-address 10.0.0.0/8", "from protocol udp", "from tcp-established\n" + jp + "x from source-address 203.0.113.0/24"} {
		b := jp + "x " + c + "\n" + jp + "x then discard\ninsert firewall family inet filter edge-in term x before term allow-mgmt\n"
		if c == "from protocol udp" {
			b = strings.ReplaceAll(b, "before term allow-mgmt", "after term allow-mgmt")
		}
		if d := jointPlan(t, fwDevice(t, fwReal+fwLo0), b, b, fwLists, fwLists, nil, jointOpt); len(d.Withheld) != 0 || len(lines(d, "firewall")) == 0 {
			t.Errorf("a discard %s: withheld %q", c, d.Withheld)
		}
	}
}

// A login class that is not shown a hierarchy the judgement needs: what the
// read lacks of it may be there, and what is not certain without it is held.
func TestLockoutOfAClassThatIsNotShownAHierarchy(t *testing.T) {
	all := []string{"view", "configure", "interface", "firewall", "firewall-control", "routing", "routing-control", "admin-control", "secret-control", "system-control", "snmp-control"}
	without := func(bits ...string) Options {
		o := jointOpt
		o.Class = &Class{Name: "fw-ops", Permissions: slices.DeleteFunc(slices.Clone(all), func(b string) bool { return slices.Contains(bits, b) })}
		return o
	}
	block := strings.ReplaceAll(fwSNMP, "snmp-pollers", "elsewhere")
	for _, c := range []struct {
		name, device, block, lists string
		opt                        Options
		n                          int
		why                        string
	}{
		{"interfaces: a discard", fwReal, lkNoSSH, fwLists, without("interface"), 0, "class fw-ops is not shown the interfaces hierarchy"},
		{"interfaces: an accepting term", fwReal, fwSNMP, fwLists, without("interface"), 5, ""},
		{"interfaces shown: the filter is applied nowhere", fwReal, lkNoSSH, fwLists, without(), 3, ""},
		{"firewall: an entry of a list", fwReal + fwLo0, lkOther, fwLists + "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n", without("firewall", "firewall-control"), 0,
			"cannot be told (class fw-ops is not shown the firewall hierarchy)"},
		{"policy-options: a term that reads a list", fwReal + fwLo0, block, fwLists, without("routing", "routing-control"), 0,
			"whether the device has it cannot be told: class fw-ops is not shown the policy-options hierarchy"},
	} {
		d := jointPlan(t, fwDevice(t, c.device), c.block, c.block, c.lists, c.lists, nil, c.opt)
		if got := typedLines(d); len(got) != c.n || c.why != "" && !heldWith(d, c.why) && !fwHas(d.Warnings, c.why) {
			t.Errorf("%s: typed %q\nwithheld %q\nwarnings %q", c.name, got, d.Withheld, d.Warnings)
		}
	}

	// the same from the read: a text with no interface at all is of a login
	// that is not shown them
	bare := func(text string) string {
		var keep []string
		for _, l := range strings.Split(text, "\n") {
			if !strings.Contains(l, "set interfaces") {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n")
	}
	d := jointPlan(t, bare(fwDevice(t, fwReal)), lkNoSSH, lkNoSSH, fwLists, fwLists, nil, jointOpt)
	if len(typedLines(d)) != 0 || !heldWith(d, "the login this device was read with is not shown its interfaces hierarchy") {
		t.Errorf("a read with no interface: typed %q, withheld %q", typedLines(d), d.Withheld)
	}
}

// A terminating action in any form the device has is replaced whole, and put
// back by the back-out.
func TestLockoutReplacesEveryTerminatingAction(t *testing.T) {
	allow := func(block string) Allow {
		return Allow{Vendor: "juniper", Sections: []string{"firewall"}, Expected: fwExpected(t, block, fwLists), Login: "alice"}
	}
	for _, c := range []struct{ has, wants, del string }{
		{"reject port-unreachable", "accept", "reject"},
		{"reject port-unreachable", "discard", "reject"},
		{"reject tcp-reset", "reject", "reject tcp-reset"},
		{"reject", "discard", "reject"},
		{"next term", "accept", "next term"},
		{"accept", "reject", "accept"},
		{"routing-instance vr1", "discard", "routing-instance"},
	} {
		dev := fwDevice(t, jp+"allow from source-prefix-list mgmt-hosts\n"+jp+"allow then accept\n"+jp+"u from protocol udp\n"+jp+"u then "+c.has+"\n"+jp+"u then count c\n"+jp+"rest then discard\n"+fwLo0)
		b := jp + "u then " + c.wants + "\n"
		o := jointOpt
		d := jointPlan(t, dev, b, b, fwLists, fwLists, nil, o)
		pre := "firewall family inet filter edge-in term u then "
		if got := lines(d, "firewall"); !slices.Equal(got, []string{"delete " + pre + c.del, "set " + pre + c.wants}) {
			t.Errorf("%s -> %s: %q, withheld %q", c.has, c.wants, got, d.Withheld)
			continue
		}
		for _, l := range lines(d, "firewall") {
			if err := allow(b).Check(l); err != nil {
				t.Errorf("%s -> %s: the allow-list refuses %q: %v", c.has, c.wants, l, err)
			}
		}
		// the device as the plan leaves it has the one action, and its count
		cfg := ParseJunos(dev)
		if err := cfg.Apply(d.Lines); err != nil {
			t.Fatal(err)
		}
		var ends []string
		for _, s := range cfg.Statements() {
			if e := fwEnds(s); e != "" && strings.Contains(s, " term u ") {
				ends = append(ends, e)
			}
		}
		if !slices.Equal(ends, []string{c.wants}) || !slices.Contains(cfg.Statements(), "set "+pre+"count c") {
			t.Errorf("%s -> %s: the term ends with %q", c.has, c.wants, ends)
		}
		if bo := backoutOf(d, "firewall"); !slices.Contains(bo, "set "+pre+c.has) {
			t.Errorf("%s -> %s: the back-out %q", c.has, c.wants, bo)
		}
		for _, k := range d.Kept {
			if strings.HasSuffix(k.Text, " term u then "+c.has) {
				t.Errorf("%s -> %s: the deleted action is listed as kept", c.has, c.wants)
			}
		}
	}
}

// Places that can hold together are taken in any order of the insert lines,
// and every one holds on the device.
func TestLockoutPlacesInAnyOrder(t *testing.T) {
	ins := []string{"n1 before term deny-rest", "n2 before term n1", "n3 after term n2", "n4 after term n1", "n5 before term n3"}
	dev := fwDevice(t, fwReal+fwLo0)
	r := rand.New(rand.NewSource(1))
	for range 40 {
		b := ""
		for _, i := range r.Perm(len(ins)) {
			tm := strings.Fields(ins[i])[0]
			b += jp + tm + " from protocol gre\n" + jp + tm + " then accept\n"
		}
		for _, i := range r.Perm(len(ins)) {
			b += "insert firewall family inet filter edge-in term " + ins[i] + "\n"
		}
		d := jointPlan(t, dev, b, b, fwLists, fwLists, nil, jointOpt)
		if len(lines(d, "firewall")) != 15 {
			t.Fatalf("typed %d lines: %q withheld %q", len(lines(d, "firewall")), lines(d, "firewall"), d.Withheld)
		}
		c := ParseJunos(dev)
		if err := c.Apply(d.Lines); err != nil {
			t.Fatal(err)
		}
		ord := termOrder(c.Statements(), "edge-in", true)
		for _, s := range ins {
			w := strings.Fields(s)
			a, z := slices.Index(ord, w[0]), slices.Index(ord, w[3])
			if a < 0 || z < 0 || (w[1] == "before") != (a < z) {
				t.Errorf("%s does not hold in %v of\n%s", s, ord, b)
			}
		}
	}
}

// The same certain discard of the login is held back wherever the filter is
// applied, or may be.
func TestLockoutJudgesEveryKindOfPlace(t *testing.T) {
	for _, c := range []struct{ at, why string }{
		{"set interfaces interface-range mgmt unit 0 family inet filter input edge-in\n", "a statement tacctl does not read as an application"},
		{"set forwarding-options family inet filter input edge-in\n", "a statement tacctl does not read as an application"},
		{"set routing-instances r1 forwarding-options family inet filter input edge-in\n", "a statement tacctl does not read as an application"},
		{"set interfaces irb unit 10 family inet filter input-list edge-in\n", "irb unit 10 family inet input"},
		{"set groups g1 interfaces lo0 unit 0 family inet filter input edge-in\n", "a statement tacctl does not read as an application"},
		{"set vlans v10 forwarding-options filter input edge-in\n", "a statement tacctl does not read as an application"},
		{"set interfaces xe-0/0/0 unit 0 filter input edge-in\n", "a statement tacctl does not read as an application"},
		{fwOther + fwList, "the unit applies other filters in the same direction"},
		{"set firewall family inet filter o1 term t filter edge-in\nset firewall family inet filter o2 term t filter o1\nset interfaces lo0 unit 0 family inet filter input o2\n", "nested in the filter o2"},
		{"set firewall filter o1 term t filter edge-in\nset firewall filter o1 term t2 filter o2\nset firewall filter o2 term t filter o1\nset interfaces lo0 unit 0 family inet filter input o1\n", "nested in the filter o1"},
	} {
		d := jointPlan(t, fwDevice(t, fwReal+c.at), lkNoSSH, lkNoSSH, fwLists, fwLists, nil, jointOpt)
		if got := lines(d, "firewall"); len(got) != 0 || !heldWith(d, c.why, "could be cut off") {
			t.Errorf("%s: typed %q, withheld %q", strings.TrimSpace(c.at), got, d.Withheld)
		}
	}
	// nested in a filter that is applied nowhere: nothing is cut off
	d := jointPlan(t, fwDevice(t, fwReal+"set firewall family inet filter o1 term t filter edge-in\n"), lkNoSSH, lkNoSSH, fwLists, fwLists, nil, jointOpt)
	if len(lines(d, "firewall")) != 3 {
		t.Errorf("nested and applied nowhere: withheld %q", d.Withheld)
	}
}

// A list whose entries only a filter beside others reads: a swap that is
// certain afterwards is typed there too, and a removal that is not is held.
func TestLockoutOfAListReadBesideOtherFilters(t *testing.T) {
	dev := fwDevice(t, jp+"allow from source-prefix-list mgmt-hosts\n"+jp+"allow then accept\n"+fwOther+fwList)
	rm := []devices.Removal{poRemoval("mgmt-hosts", "198.51.100.0/24")}
	l := "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\n"
	if d := jointPlan(t, dev, lkOther, lkOther, l, l, rm, jointOpt); !heldWith(d, removalHeldPrefix, "could be cut off") || len(lines(d, "policy-options")) != 1 {
		t.Errorf("typed %q, withheld %q", typedLines(d), d.Withheld)
	}
}

// The authentication servers are the device's own as well as the rendering's:
// the answers of one only the device has are kept, from the port it states, and
// a deactivated one has none to keep.
func TestLockoutKeepsTheDevicesOwnServers(t *testing.T) {
	login := "source-address 192.0.2.50/32; protocol tcp; destination-port ssh|accept"
	base := "set policy-options prefix-list aaa-hosts 192.0.2.20/32\nset policy-options prefix-list aaa-hosts 192.0.2.99/32\n" + lo0("inet", "input", "protect-re")
	tac := fwFilter("inet", "protect-re", login, "source-prefix-list aaa-hosts; protocol tcp; source-port tacacs|accept")
	rend := poRendering(nil, poRemoval("aaa-hosts", "192.0.2.20/32"))
	opt := Options{From: "192.0.2.50"}
	aaa := aaaRendering("192.0.2.30") // the rendering has another server
	own := "set system tacplus-server 192.0.2.20 timeout 5\n"

	removedFor(t, base+tac+own, rend, opt, wantRefused("the tacplus server 192.0.2.20 (tcp from port 49), one of the device's own configuration could be cut off"), aaa)
	removedFor(t, base+tac, rend, opt, wantTyped(), aaa)
	removedFor(t, base+tac+own+"deactivate system tacplus-server 192.0.2.20\n", rend, opt, wantTyped(), aaa)
	removedFor(t, base+tac+own+"set system tacplus-server 192.0.2.20 port 4949\n", rend, opt, wantTyped(), aaa)
	port := strings.ReplaceAll(tac, "source-port tacacs", "source-port 4949")
	removedFor(t, base+port+own+"set system tacplus-server 192.0.2.20 port 4949\n", rend, opt, wantRefused("from port 4949"), aaa)
	rad := fwFilter("inet", "protect-re", login, "source-prefix-list aaa-hosts; protocol udp; source-port radacct|accept")
	removedFor(t, base+rad+"set system radius-server 192.0.2.20 timeout 3\n", rend, opt, wantRefused("the radius server 192.0.2.20 (udp from port 1813)"), aaa)

	// a read that does not show the servers says so, and judges with the
	// rendering's
	o := opt
	o.Class = &Class{Name: "fw-ops", Permissions: []string{"view", "configure", "interface", "firewall", "routing", "routing-control"}}
	removedFor(t, base+tac, rend, o, wantTyped("does not show which authentication servers the device itself uses"), aaa)
	removedFor(t, base+tac+"set system authentication-order tacplus\n", rend, opt, wantTyped("does not show which authentication servers"), aaa)
}

// The port the device's own ssh service is set to is one the login may use.
func TestLockoutKeepsTheDevicesOwnLoginPort(t *testing.T) {
	dev := poTwo + lo0("inet", "input", "protect-re") +
		fwFilter("inet", "protect-re", "source-address 192.0.2.0/24; protocol tcp; destination-port ssh|accept", "source-prefix-list mgmt-hosts; protocol tcp; destination-port 2222|accept")
	opt := Options{From: "192.0.2.51"}
	removedFor(t, dev, rmMgmt51, opt, wantTyped())
	for _, set := range []string{"set system services ssh port 2222\n", "set system services netconf ssh port 2222\n"} {
		removedFor(t, dev+set, rmMgmt51, opt, wantRefused("protect-re", "reaching tcp port 2222"))
		removedFor(t, dev+set+strings.Replace(set, "set", "deactivate", 1), rmMgmt51, opt, wantTyped())
	}
}

// What the block names and the device does not have, or holds in a form tacctl
// does not write, is held back with what is true of it.
func TestLockoutNamesWhatTheDeviceLacks(t *testing.T) {
	withPolicer := jp + "icmp then policer small\n"
	older := strings.ReplaceAll(fwReal, "firewall family inet filter", "firewall filter")
	ref := func(ins string) string {
		return jp + "n1 from protocol gre\n" + jp + "n1 then accept\ninsert firewall family inet filter edge-in term n1 " + ins + "\n"
	}
	for _, c := range []struct {
		name, device, block string
		n                   int
		why                 string
	}{
		{"a policer the device lacks", fwReal + fwLo0, withPolicer, 0, "uses the policer small, which the device does not have"},
		{"a policer the device has", fwReal + fwLo0 + "set firewall policer small if-exceeding bandwidth-limit 1m\nset firewall policer small then discard\n", withPolicer, 1, ""},
		{"the older form", older + fwLo0, fwSNMP, 0, "in the older form, 'firewall filter edge-in' without the family, which tacctl reads and does not change"},
		{"applied, and no statement of it read", fwLo0, jp + "a then accept\n", 0, "is applied on this device (lo0 unit 0 family inet input) and the read has no statement of it"},
		{"named by a description only", "set interfaces ge-0/0/3 description edge-in\n", jp + "a then accept\n", 1, ""},
		{"beside a deactivated term", fwReal + fwLo0 + "deactivate firewall family inet filter edge-in term deny-rest\n", ref("before term deny-rest"), 0,
			"it is to stand before the term deny-rest, which is deactivated on the device, whole or in part"},
		{"beside a term the device lacks", fwReal + fwLo0, ref("before term gone"), 0, "the term gone, which the device's filter lacks"},
		{"beside a term that is held back itself", fwReal + fwLo0, jp + "n0 from source-prefix-list nolist\n" + jp + "n0 then accept\ninsert firewall family inet filter edge-in term n0 before term icmp\n" + ref("after term n0"), 0,
			"the term n0, which the device's filter lacks and which is held back itself"},
	} {
		d := jointPlan(t, fwDevice(t, c.device), c.block, c.block, fwLists, fwLists, nil, jointOpt)
		if got := lines(d, "firewall"); len(got) != c.n || c.why != "" && !heldWith(d, c.why) {
			t.Errorf("%s: typed %q, withheld %q", c.name, got, d.Withheld)
		}
	}

	// a list the device has and the policy-options block does not name is read
	// from the device
	b := strings.ReplaceAll(fwSNMP, "snmp-pollers", "pollers-too")
	d := jointPlan(t, fwDevice(t, fwReal+fwLo0+"set policy-options prefix-list pollers-too 203.0.113.0/24\n"), b, b, fwLists, fwLists, nil, jointOpt)
	if len(lines(d, "firewall")) != 5 {
		t.Errorf("a list of the device's own: withheld %q", d.Withheld)
	}
	// and one the block names since the pull was not looked for
	d = jointPlan(t, fwDevice(t, fwReal+fwLo0), fwSNMP, b, fwLists, fwLists, nil, jointOpt)
	if len(lines(d, "firewall")) != 0 || !heldWith(d, "the prefix list pollers-too, which the pull of this device did not look for") {
		t.Errorf("a list named after the pull: withheld %q", d.Withheld)
	}
}

// A term that names the whole address range is one of the block's, and the
// guard reads it: an accept of everything, a discard of everything.
func TestLockoutReadsTheWholeRange(t *testing.T) {
	dev := fwDevice(t, fwReal+fwLo0)
	b := jp + "all from source-address 0.0.0.0/0\n" + jp + "all from protocol tcp\n" + jp + "all from destination-port ssh\n" + jp + "all then discard\n"
	d := jointPlan(t, dev, b+"insert firewall family inet filter edge-in term all before term allow-mgmt\n", b+"insert firewall family inet filter edge-in term all before term allow-mgmt\n", fwLists, fwLists, nil, jointOpt)
	if len(lines(d, "firewall")) != 0 || !heldWith(d, "and would not after this plan", "could be cut off") {
		t.Errorf("before the accept: typed %q, withheld %q", lines(d, "firewall"), d.Withheld)
	}
	b += "insert firewall family inet filter edge-in term all after term allow-mgmt\n"
	if d = jointPlan(t, dev, b, b, fwLists, fwLists, nil, jointOpt); len(lines(d, "firewall")) != 5 {
		t.Errorf("after it: withheld %q", d.Withheld)
	}
}

// The delete apply lets through is of the term's own terminating action only.
func TestAllowListOfTheFirewallBlock(t *testing.T) {
	exp := fwExpected(t, fwSNMP+jp+"icmp then discard\n", fwLists)
	a := Allow{Vendor: devconf.FamilyJunos, Sections: []string{"firewall", "policy-options"}, Expected: exp}
	for _, l := range []string{"then accept", "then reject", "then reject tcp-reset", "then next term"} {
		if err := a.Check("delete firewall family inet filter edge-in term icmp " + l); err != nil {
			t.Errorf("refused: %s: %v", l, err)
		}
	}
	for _, l := range []string{
		"delete firewall family inet filter edge-in term icmp then",
		"delete firewall family inet filter edge-in term icmp then discard",
		"delete firewall family inet filter edge-in term icmp then count c",
		"delete firewall family inet filter edge-in term icmp then policer small",
		"delete firewall family inet filter edge-in term allow-mgmt then accept",
		"delete firewall family inet filter edge-in term icmp",
		"delete firewall family inet filter edge-in",
		"delete firewall filter edge-in term icmp then accept",
		"delete interfaces lo0 unit 0 family inet filter",
		"set interfaces lo0 unit 0 family inet filter input edge-in",
		"set firewall filter edge-in term icmp then discard",
	} {
		if err := a.Check(l); err == nil {
			t.Errorf("allowed: %s", l)
		}
	}
}
