package plan

// The lock-out guard of the removals reads the traffic the person's login and
// the authentication servers need (tcp to ssh, to NETCONF's port, the answers
// of a server from its port) through each filter that reads the list, the way
// a real routing-engine filter is written: terms that match on protocol and
// port, and terms for other traffic beside them.

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf/filtereval"
	"github.com/rett/tacctl/internal/devices"
)

// fwTerms are the statements of a filter, one term per entry of terms (a
// term's from words, '|', its then words).
func fwFilter(fam, name string, terms ...string) string {
	var b strings.Builder
	for i, t := range terms {
		from, then, _ := strings.Cut(t, "|")
		term := "t" + string(rune('a'+i))
		for _, f := range strings.Split(strings.TrimSpace(from), ";") {
			if f = strings.TrimSpace(f); f != "" {
				b.WriteString("set firewall family " + fam + " filter " + name + " term " + term + " from " + f + "\n")
			}
		}
		b.WriteString("set firewall family " + fam + " filter " + name + " term " + term + " then " + strings.TrimSpace(then) + "\n")
	}
	return b.String()
}

func lo0(fam, how, name string) string {
	return "set interfaces lo0 unit 0 family " + fam + " filter " + how + " " + name + "\n"
}

// removedFor plans the removal of one entry of the list as a plan (no apply)
// and as the plan of an apply, and calls check with each.
func removedFor(t *testing.T, dev string, rend devices.Section, opt Options, check func(t *testing.T, d Delta, mode string), more ...devices.Section) {
	t.Helper()
	for _, apply := range []bool{false, true} {
		o := opt
		o.Apply = apply
		mode := "plan"
		if apply {
			mode = "apply"
		}
		d := absPlan(t, dev, o, append([]devices.Section{rend}, more...)...)
		check(t, d, mode)
	}
}

func wantRefused(parts ...string) func(*testing.T, Delta, string) {
	return func(t *testing.T, d Delta, mode string) {
		t.Helper()
		notTyped(t, d, mode)
		if len(d.Withheld) != 1 || !hasWarning(d, parts...) {
			t.Errorf("%s: not refused with %q: %q %q", mode, parts, d.Withheld, d.Warnings)
		}
	}
}

func wantTyped(parts ...string) func(*testing.T, Delta, string) {
	return func(t *testing.T, d Delta, mode string) {
		t.Helper()
		if got := removalLines(d); len(got) != 1 {
			t.Errorf("%s: not typed: %q %q", mode, d.Withheld, d.Warnings)
		}
		for _, p := range parts {
			if !hasWarning(d, p) {
				t.Errorf("%s: no warning with %q in %q", mode, p, d.Warnings)
			}
		}
	}
}

var rmMgmt51 = poRendering(nil, poRemoval("mgmt-hosts", "192.0.2.51/32"))

// The three filters of a real device: the ssh term is the only one for the
// list and the implicit discard follows, an icmp term beside it, and a second
// filter in an input-list. Each locks the person out of the device when the
// address leaves the list; the plan refuses it, and so does the plan of an
// apply (which has the address of its connection).
func TestRemovalRefusesTheRealFilters(t *testing.T) {
	ssh := "source-prefix-list mgmt-hosts; protocol tcp; destination-port ssh|accept"
	icmp := "protocol icmp|accept"
	cases := map[string]string{
		"ssh term and the implicit discard": poTwo + fwFilter("inet", "protect-re", ssh) + lo0("inet", "input", "protect-re"),
		"an icmp term beside it":            poTwo + fwFilter("inet", "protect-re", ssh, icmp) + lo0("inet", "input", "protect-re"),
		"a second filter in the list": poTwo + fwFilter("inet", "protect-re", ssh) + fwFilter("inet", "other", "protocol icmp|accept") +
			lo0("inet", "input-list", "protect-re") + lo0("inet", "input-list", "other"),
		"a number and a range": poTwo + fwFilter("inet", "protect-re", "source-prefix-list mgmt-hosts; protocol 6; destination-port 20-30|accept") + lo0("inet", "input", "protect-re"),
		"a list of ports":      poTwo + fwFilter("inet", "protect-re", "source-prefix-list mgmt-hosts; protocol tcp; destination-port telnet; destination-port ssh|accept") + lo0("inet", "input", "protect-re"),
		"port, either side":    poTwo + fwFilter("inet", "protect-re", "source-prefix-list mgmt-hosts; protocol tcp; port ssh|accept") + lo0("inet", "input", "protect-re"),
		"a port that is not in the way and a term that is": poTwo +
			fwFilter("inet", "protect-re", "protocol udp; destination-port 161|accept", "source-prefix-list mgmt-hosts; protocol tcp; destination-port-except telnet|accept") +
			lo0("inet", "input", "protect-re"),
		"a filter of the management port": poTwo + fwFilter("inet", "protect-re", ssh) + "set interfaces fxp0 unit 0 family inet filter input protect-re\n",
	}
	for name, dev := range cases {
		t.Run(name, func(t *testing.T) {
			removedFor(t, dev, rmMgmt51, Options{From: "192.0.2.51"}, wantRefused("protect-re", "192.0.2.51", "tcp"))
		})
	}
}

func TestRemovalRefusesTheRealFiltersOfInet6(t *testing.T) {
	v6 := "set policy-options prefix-list mgmt6 2001:db8::50/128\nset policy-options prefix-list mgmt6 2001:db8::51/128\n"
	rend := poRendering(nil, poRemoval("mgmt6", "2001:db8::51/128"))
	ssh := "source-prefix-list mgmt6; next-header tcp; destination-port ssh|accept"
	nd := "next-header icmp6|accept"
	for name, dev := range map[string]string{
		"ssh term":      v6 + fwFilter("inet6", "protect-v6", ssh) + lo0("inet6", "input", "protect-v6"),
		"icmp6 beside":  v6 + fwFilter("inet6", "protect-v6", ssh, nd) + lo0("inet6", "input", "protect-v6"),
		"input-list":    v6 + fwFilter("inet6", "protect-v6", ssh) + fwFilter("inet6", "o", "next-header icmp6|accept") + lo0("inet6", "input-list", "protect-v6") + lo0("inet6", "input-list", "o"),
		"icmpv6 spelt":  v6 + fwFilter("inet6", "protect-v6", ssh, "next-header icmpv6|accept") + lo0("inet6", "input", "protect-v6"),
		"next-header 6": v6 + fwFilter("inet6", "protect-v6", "source-prefix-list mgmt6; next-header 6; destination-port 22|accept") + lo0("inet6", "input", "protect-v6"),
	} {
		t.Run(name, func(t *testing.T) {
			removedFor(t, dev, rend, Options{From: "2001:db8::51"}, wantRefused("protect-v6", "2001:db8::51"))
		})
	}
	// an IPv4 filter does not carry the IPv6 login: the list's removal is not
	// held by it (the plan says nothing is checked for it)
	v4 := poTwo + fwFilter("inet", "protect-re", "source-prefix-list mgmt-hosts; protocol tcp; destination-port ssh|accept") + lo0("inet", "input", "protect-re")
	removedFor(t, v4, rmMgmt51, Options{From: "2001:db8::51"}, func(t *testing.T, d Delta, mode string) {
		if mode == "plan" {
			wantTyped()(t, d, mode)
		}
	})
}

// Nothing changes for the packet: the entry does not cover the address, another
// entry still does, the list is read by terms for other traffic only, or the
// filter accepts the traffic by another term whatever the list says.
func TestRemovalIsTypedWhenTheLoginIsNotAffected(t *testing.T) {
	ssh := "source-prefix-list mgmt-hosts; protocol tcp; destination-port ssh|accept"
	cases := map[string]struct {
		dev  string
		from string
	}{
		"the entry does not cover the address": {poTwo + fwFilter("inet", "protect-re", ssh) + lo0("inet", "input", "protect-re"), "192.0.2.50"},
		"another entry still covers it": {poTwo + "set policy-options prefix-list mgmt-hosts 192.0.2.0/24\n" +
			fwFilter("inet", "protect-re", ssh) + lo0("inet", "input", "protect-re"), "192.0.2.51"},
		"the list is read by an snmp term only": {poTwo + fwFilter("inet", "protect-re",
			"source-prefix-list mgmt-hosts; protocol udp; destination-port snmp|accept", "source-address 203.0.113.0/24; protocol tcp; destination-port ssh|accept") + lo0("inet", "input", "protect-re"), "192.0.2.51"},
		"a later catch-all accept": {poTwo + fwFilter("inet", "protect-re", ssh, "|accept") + lo0("inet", "input", "protect-re"), "192.0.2.51"},
		"an earlier term accepts it too": {poTwo + fwFilter("inet", "protect-re", "source-address 192.0.2.0/24; protocol tcp; destination-port ssh|accept", ssh) +
			lo0("inet", "input", "protect-re"), "192.0.2.51"},
		"the filter discarded it before": {poTwo + fwFilter("inet", "protect-re", "source-address 192.0.2.51/32|discard", ssh) + lo0("inet", "input", "protect-re"), "192.0.2.51"},
		"the port is not ssh's": {poTwo + fwFilter("inet", "protect-re", "source-prefix-list mgmt-hosts; protocol tcp; destination-port 8080|accept") +
			lo0("inet", "input", "protect-re"), "192.0.2.51"},
		"an except list that only shrinks": {poTwo + "set policy-options prefix-list blocked 192.0.2.99/32\nset policy-options prefix-list blocked 192.0.2.98/32\n" + fwFilter("inet", "protect-re",
			"source-address 192.0.2.0/24; source-prefix-list blocked except; protocol tcp; destination-port ssh|accept") + lo0("inet", "input", "protect-re"), "192.0.2.51"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			rend := rmMgmt51
			if strings.Contains(name, "except") {
				rend = poRendering(nil, poRemoval("blocked", "192.0.2.99/32"))
			}
			removedFor(t, c.dev, rend, Options{From: c.from}, wantTyped())
		})
	}
}

// Terms in order: an earlier discard for the same traffic means the removal
// changes nothing, and a later catch-all accept means the traffic is accepted
// afterwards; an earlier accept by the list itself is the one that is lost.
func TestRemovalReadsTheTermsOfARealFilterInOrder(t *testing.T) {
	ssh := "source-prefix-list mgmt-hosts; protocol tcp; destination-port ssh|accept"
	dev := func(terms ...string) string {
		return poTwo + fwFilter("inet", "protect-re", terms...) + lo0("inet", "input", "protect-re")
	}
	removedFor(t, dev("protocol tcp; destination-port ssh|discard", ssh), rmMgmt51, Options{From: "192.0.2.51"}, wantTyped())
	removedFor(t, dev(ssh, "|accept"), rmMgmt51, Options{From: "192.0.2.51"}, wantTyped())
	removedFor(t, dev("source-prefix-list mgmt-hosts|next term", ssh), rmMgmt51, Options{From: "192.0.2.51"}, wantRefused("term tb"))
	removedFor(t, dev("protocol icmp|accept", ssh, "|discard"), rmMgmt51, Options{From: "192.0.2.51"}, wantRefused("protect-re"))
}

// NETCONF is reached on its own port where the device or the scope uses it: a
// list that only a term for port 830 reads holds the removal back only then.
func TestRemovalKeepsNetconfReachable(t *testing.T) {
	dev := poTwo + "set policy-options prefix-list ssh-hosts 192.0.2.0/24\n" +
		fwFilter("inet", "protect-re", "source-prefix-list ssh-hosts; protocol tcp; destination-port ssh|accept",
			"source-prefix-list mgmt-hosts; protocol tcp; destination-port 830|accept") + lo0("inet", "input", "protect-re")
	netconf := devices.Section{Name: "netconf", Lines: []string{"set system services netconf ssh"}, Secret: []bool{false}}
	removedFor(t, dev, rmMgmt51, Options{From: "192.0.2.51"}, wantTyped())
	removedFor(t, dev+"set system services netconf ssh\n", rmMgmt51, Options{From: "192.0.2.51", Sections: []string{"policy-options"}},
		wantRefused("protect-re", "port 830"), netconf)
	// the registry's ssh port, when it is another
	alt := poTwo + "set policy-options prefix-list ssh-hosts 192.0.2.0/24\n" +
		fwFilter("inet", "protect-re", "source-prefix-list ssh-hosts; protocol tcp; destination-port ssh|accept",
			"source-prefix-list mgmt-hosts; protocol tcp; destination-port 2222|accept") + lo0("inet", "input", "protect-re")
	removedFor(t, alt, rmMgmt51, Options{From: "192.0.2.51"}, wantTyped())
	removedFor(t, alt, rmMgmt51, Options{From: "192.0.2.51", SSHPort: 2222}, wantRefused("port 2222"))
}

// The answers of an authentication server come from its port: tacplus from tcp
// 49 (or the port the rendering states), radius from its udp ports.
func TestRemovalKeepsTheAuthenticationAnswers(t *testing.T) {
	rend := poRendering(nil, poRemoval("mgmt-hosts", "198.51.100.5/32"))
	base := "set policy-options prefix-list mgmt-hosts 192.0.2.50/32\nset policy-options prefix-list mgmt-hosts 198.51.100.5/32\n" +
		"set policy-options prefix-list admins 192.0.2.0/24\n"
	login := "source-prefix-list admins; protocol tcp; destination-port ssh|accept"
	opt := Options{From: "192.0.2.50"}
	tacplus := devices.Section{Name: "aaa", Lines: []string{"set system tacplus-server 198.51.100.5 timeout 10"}, Secret: []bool{false}}
	tacplusPort := devices.Section{Name: "aaa", Lines: []string{"set system tacplus-server 198.51.100.5 port 4949"}, Secret: []bool{false}}
	radius := devices.Section{Name: "aaa", Lines: []string{"set system radius-server 198.51.100.5 port 1645", "set system radius-server 198.51.100.5 accounting-port 1646"}, Secret: []bool{false, false}}

	// the answers come from tcp port 49
	dev := base + fwFilter("inet", "protect-re", login, "source-prefix-list mgmt-hosts; protocol tcp; source-port tacacs|accept") + lo0("inet", "input", "protect-re")
	removedFor(t, dev, rend, opt, wantRefused("protect-re", "tacplus server 198.51.100.5", "port 49"), tacplus)
	// the same filter, a server the rendering does not have: nothing to keep
	removedFor(t, dev, rend, opt, wantTyped())
	// a filter that accepts other traffic of the list only
	dev2 := base + fwFilter("inet", "protect-re", login, "source-prefix-list mgmt-hosts; protocol tcp; source-port 8080|accept") + lo0("inet", "input", "protect-re")
	removedFor(t, dev2, rend, opt, wantTyped(), tacplus)
	// the rendering's own port
	dev3 := base + fwFilter("inet", "protect-re", login, "source-prefix-list mgmt-hosts; protocol tcp; source-port 4949|accept") + lo0("inet", "input", "protect-re")
	removedFor(t, dev3, rend, opt, wantRefused("port 4949"), tacplusPort)
	removedFor(t, dev3, rend, opt, wantTyped(), tacplus)
	// radius answers over udp from its authentication and accounting ports
	dev4 := base + fwFilter("inet", "protect-re", login, "source-prefix-list mgmt-hosts; protocol udp; source-port 1646|accept") + lo0("inet", "input", "protect-re")
	removedFor(t, dev4, rend, opt, wantRefused("radius server 198.51.100.5", "port 1646"), radius)
	dev5 := base + fwFilter("inet", "protect-re", login, "source-prefix-list mgmt-hosts; protocol udp; source-port radius|accept") + lo0("inet", "input", "protect-re")
	removedFor(t, dev5, rend, opt, wantTyped(), radius) // the rendering's ports are 1645 and 1646
	// the answer's destination port is not known: a term on it is a maybe
	dev6 := base + fwFilter("inet", "protect-re", login, "source-prefix-list mgmt-hosts; protocol tcp; source-port tacacs; destination-port 40000-60000|accept") + lo0("inet", "input", "protect-re")
	removedFor(t, dev6, rend, opt, wantRefused("may accept"), tacplus)
	// the server's address is also the one the plan is for, without --from
	removedFor(t, dev, rend, Options{}, wantRefused("tacplus server"), tacplus)
}

// A list that only an snmp term reads cannot affect the login, and the removal
// of the very address you come from is not held by it.
func TestRemovalOfAnSNMPOnlyListDoesNotBlock(t *testing.T) {
	dev := "set policy-options prefix-list snmp-pollers 192.0.2.51/32\nset policy-options prefix-list snmp-pollers 192.0.2.52/32\n" +
		fwFilter("inet", "protect-re", "source-address 192.0.2.0/24; protocol tcp; destination-port ssh|accept",
			"source-prefix-list snmp-pollers; protocol udp; destination-port snmp|accept") + lo0("inet", "input", "protect-re")
	rend := poRendering(nil, poRemoval("snmp-pollers", "192.0.2.51/32"))
	removedFor(t, dev, rend, Options{From: "192.0.2.51"}, wantTyped())
}

// An output filter is asked the mirror image: what the device sends back to the
// address, from the port of the service.
func TestRemovalReadsAnOutputFilter(t *testing.T) {
	back := fwFilter("inet", "reply", "destination-prefix-list mgmt-hosts; protocol tcp; source-port ssh|accept")
	removedFor(t, poTwo+back+lo0("inet", "output", "reply"), rmMgmt51, Options{From: "192.0.2.51"}, wantRefused("reply", "output", "accepts tcp to 192.0.2.51 from port 22 (within a connection)"))
	// an output filter that sends nothing but udp does not care
	other := fwFilter("inet", "reply", "destination-prefix-list mgmt-hosts; protocol udp; source-port 123|accept")
	removedFor(t, poTwo+other+lo0("inet", "output", "reply"), rmMgmt51, Options{From: "192.0.2.51"}, wantTyped())
	// the established flag: the replies of a connection are established
	est := fwFilter("inet", "reply", "destination-prefix-list mgmt-hosts; protocol tcp; tcp-established|accept")
	removedFor(t, poTwo+est+lo0("inet", "output", "reply"), rmMgmt51, Options{From: "192.0.2.51"}, wantRefused("reply"))
	// and tcp-initial matches the opening packet of an input filter only
	init := fwFilter("inet", "protect-re", "source-prefix-list mgmt-hosts; protocol tcp; tcp-initial; destination-port ssh|accept")
	removedFor(t, poTwo+init+lo0("inet", "input", "protect-re"), rmMgmt51, Options{From: "192.0.2.51"}, wantRefused("opening a connection"))
}

// A filter that cannot be judged is no excuse: a unit that applies other
// filters, a statement that may apply it, an unmodelled condition, a
// deactivate line that is not placed. And the apply does not go on without the
// address.
func TestRemovalHoldsBackWhatItCannotJudge(t *testing.T) {
	ssh := "source-prefix-list mgmt-hosts; protocol tcp; destination-port ssh|accept"
	opt := Options{From: "192.0.2.51"}
	// a statement outside the interfaces that has the filter's name as a word
	removedFor(t, poTwo+fwFilter("inet", "protect-re", ssh)+"set forwarding-options family inet filter input protect-re\n", rmMgmt51, opt, wantRefused("protect-re", "does not read"))
	removedFor(t, poTwo+fwFilter("inet", "protect-re", ssh)+"set system login user protect-re uid 2001\n", rmMgmt51, opt, wantRefused("protect-re", "does not read"))
	// an unmodelled condition: the term may or may not have accepted it
	removedFor(t, poTwo+fwFilter("inet", "protect-re", "source-prefix-list mgmt-hosts; protocol tcp; tcp-flags syn|accept")+lo0("inet", "input", "protect-re"), rmMgmt51, opt, wantRefused("may accept"))
	// a deactivate line that is not placed
	removedFor(t, poTwo+fwFilter("inet", "protect-re", ssh)+lo0("inet", "input", "protect-re")+"deactivate firewall family inet filter protect-re\n", rmMgmt51, opt, wantRefused("cannot tell what the firewall filter protect-re"))
	// the address is not known: a plan types it and says so, an apply holds it
	dev := poTwo + fwFilter("inet", "protect-re", ssh) + lo0("inet", "input", "protect-re")
	d := absPlan(t, dev, Options{}, rmMgmt51)
	if got := removalLines(d); len(got) != 1 || !hasWarning(d, "--from", "apply checks it") {
		t.Errorf("a plan without --from: %q %q", got, d.Warnings)
	}
	d = absPlan(t, dev, Options{Apply: true}, rmMgmt51)
	notTyped(t, d, "an apply without the address")
	if len(d.Withheld) != 1 || !hasWarning(d, "address tacctl reaches the device from is not known") {
		t.Errorf("an apply without the address: %q %q", d.Withheld, d.Warnings)
	}
	// a filter attached nowhere is no reason for either
	d = absPlan(t, poTwo+fwFilter("inet", "protect-re", ssh), Options{Apply: true}, rmMgmt51)
	if got := removalLines(d); len(got) != 1 {
		t.Errorf("a filter applied nowhere: %q %q", got, d.Warnings)
	}
}

// Only a keyword that takes a prefix list makes a statement a use of the list:
// a login user, a bgp group or a trap group of the list's name only may be
// one, and the plan says so.
func TestRemovalTellsAUseFromAMention(t *testing.T) {
	rend := poRendering(nil, poRemoval("noc", "192.0.2.51/32"), poRemoval("noc", "192.0.2.50/32"))
	both := "set policy-options prefix-list noc 192.0.2.50/32\nset policy-options prefix-list noc 192.0.2.51/32\n"
	// no statement uses the list: both entries go
	d := absPlan(t, both+"set system login user noc uid 2001\nset snmp trap-group noc targets 192.0.2.7\n", Options{}, rend)
	if got := removalLines(d); len(got) != 0 || len(d.Withheld) != 2 || !hasWarning(d, "may use it", "system login") {
		t.Errorf("a mention: %q %q %q", got, d.Withheld, d.Warnings)
	}
	for _, w := range d.Warnings {
		if strings.Contains(w, "$") {
			t.Errorf("a value in a warning: %q", w)
		}
	}
	// a use by a keyword says "use it"
	d = absPlan(t, both+"set firewall family inet filter f term t from source-prefix-list noc\n", Options{}, rend)
	if len(d.Withheld) != 2 || !hasWarning(d, "use it", "source-prefix-list noc") || hasWarning(d, "may use it") {
		t.Errorf("a use: %q %q", d.Withheld, d.Warnings)
	}
	// nothing mentions it: the whole list can go
	d = absPlan(t, both, Options{}, rend)
	if got := removalLines(d); len(got) != 2 {
		t.Errorf("no use: %q %q", got, d.Warnings)
	}
}

// A list whose entries the plan cannot all read decides nothing, and a filter
// that uses it is held (the earlier guards keep such a list away; this is the
// second line).
func TestLockoutHoldsAListItCannotRead(t *testing.T) {
	stmts := strings.Split(strings.TrimSpace(fwFilter("inet", "protect-re", "source-prefix-list mgmt-hosts; protocol tcp; destination-port ssh|accept")), "\n")
	k := filtereval.Key{Family: "inet", Name: "protect-re"}
	c := &lockCtx{filters: filtereval.Parse(stmts), attach: []string{"set interfaces lo0 unit 0 family inet filter input protect-re"},
		uses: map[filtereval.Key][]string{k: {"mgmt-hosts"}}, names: []filtereval.Key{k}, fromGiven: true,
		flows: []flow{{what: "the login", peer: netip.MustParseAddr("192.0.2.51"), proto: filtereval.ProtoTCP, port: 22, peerOpens: true}}}
	it := &remItem{path: []string{"policy-options", "prefix-list", "mgmt-hosts", "192.0.2.51/32"}}
	unread := filtereval.Lists{"mgmt-hosts": {Known: false}}
	if why := c.lockout(it, unread, unread.Clone(), &removalOut{}); !strings.Contains(why, "not all known") {
		t.Errorf("a list that is not known: %q", why)
	}
}
