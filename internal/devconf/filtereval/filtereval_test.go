package filtereval

import (
	"net/netip"
	"strings"
	"testing"
)

func lists(m map[string]string) Lists {
	out := Lists{}
	for name, entries := range m {
		l := List{Known: true}
		for _, e := range strings.Fields(entries) {
			l.Entries = append(l.Entries, netip.MustParsePrefix(e))
		}
		out[name] = l
	}
	return out
}

func eval(t *testing.T, stmts []string, name string, addr string, role Role, ls Lists) (Answer, string) {
	t.Helper()
	f := Parse(stmts)
	for k, v := range f {
		if k.Name == name {
			got := v.Judge(Packet{Addr: netip.MustParseAddr(addr), Role: role}, ls)
			return got.Answer, got.Why
		}
	}
	t.Fatalf("no filter %s", name)
	return CannotTell, ""
}

func sets(lines ...string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = "set firewall family inet filter F " + l
	}
	return out
}

// The owner's shape: one term that accepts a list, nothing else, and the
// implicit discard at the end.
func TestEvalOneTermThatAcceptsAList(t *testing.T) {
	st := sets("term permit from source-prefix-list mgmt-hosts", "term permit then accept")
	ls := lists(map[string]string{"mgmt-hosts": "192.0.2.50/32 198.51.100.0/24"})
	for addr, want := range map[string]Answer{
		"192.0.2.50":   Accepted,
		"198.51.100.9": Accepted,
		"192.0.2.51":   NotAccepted, // implicit discard
		"203.0.113.1":  NotAccepted,
	} {
		if got, why := eval(t, st, "F", addr, Source, ls); got != want {
			t.Errorf("%s: %s (%s), want %s", addr, got, why, want)
		}
	}
	// the list without its entry
	after := lists(map[string]string{"mgmt-hosts": "198.51.100.0/24"})
	if got, _ := eval(t, st, "F", "192.0.2.50", Source, after); got != NotAccepted {
		t.Errorf("after the removal: %s", got)
	}
	// a list the answer does not know is no answer, in either direction
	if got, _ := eval(t, st, "F", "192.0.2.50", Source, Lists{}); got != CannotTell {
		t.Errorf("unknown list: %s", got)
	}
	if got, _ := eval(t, st, "F", "192.0.2.50", Source, Lists{"mgmt-hosts": {Known: false}}); got != CannotTell {
		t.Errorf("a list that is not known: %s", got)
	}
}

// A filter with no term discards; a term with no from accepts everything
// that reaches it; order decides.
func TestEvalOrderAndImplicitDiscard(t *testing.T) {
	cases := []struct {
		name  string
		stmts []string
		want  Answer
	}{
		{"no term", sets("interface-specific"), NotAccepted},
		{"catch-all discard first", sets("term deny then discard", "term ok from source-address 192.0.2.50/32", "term ok then accept"), NotAccepted},
		{"accept before the catch-all", sets("term ok from source-address 192.0.2.50/32", "term ok then accept", "term deny then discard"), Accepted},
		{"term after a catch-all accept is never reached", sets("term all then accept", "term deny from source-address 192.0.2.50/32", "term deny then discard"), Accepted},
		{"no then accepts", sets("term t from source-address 192.0.2.50/32"), Accepted},
		{"only a count accepts", sets("term t from source-address 192.0.2.50/32", "term t then count c"), Accepted},
		{"reject", sets("term t from source-address 192.0.2.50/32", "term t then reject"), NotAccepted},
		{"accept with log", sets("term t from source-address 192.0.2.50/32", "term t then log", "term t then accept"), Accepted},
		{"next term falls through", sets("term a from source-address 192.0.2.50/32", "term a then next term", "term b then discard"), NotAccepted},
		{"next term to an accept", sets("term a from source-address 192.0.2.50/32", "term a then next term", "term b then accept"), Accepted},
		{"other addresses fall through to the implicit discard", sets("term a from source-address 203.0.113.0/24", "term a then accept"), NotAccepted},
		{"an action that is not modelled", sets("term a from source-address 192.0.2.50/32", "term a then routing-instance x"), CannotTell},
	}
	for _, c := range cases {
		if got, why := eval(t, c.stmts, "F", "192.0.2.50", Source, Lists{}); got != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got, why, c.want)
		}
	}
}

// A condition that depends on more than the address makes the term a maybe:
// an accept behind it is no certainty, and neither is a discard.
func TestEvalOtherConditions(t *testing.T) {
	cases := []struct {
		name  string
		stmts []string
		want  Answer
	}{
		{"accept only for ssh", sets("term t from source-address 192.0.2.50/32", "term t from protocol tcp", "term t from destination-port ssh", "term t then accept"), CannotTell},
		{"a condition on another address", sets("term t from source-address 203.0.113.0/24", "term t from protocol tcp", "term t then accept"), NotAccepted},
		{"maybe then a sure accept", sets("term a from protocol udp", "term a then discard", "term b then accept"), CannotTell},
		{"maybe accept then a sure accept", sets("term a from protocol tcp", "term a then accept", "term b then accept"), Accepted},
		{"maybe discard then a sure discard", sets("term a from protocol tcp", "term a then discard", "term b then discard"), NotAccepted},
		{"maybe accept then the implicit discard", sets("term a from protocol tcp", "term a then accept"), CannotTell},
	}
	for _, c := range cases {
		if got, why := eval(t, c.stmts, "F", "192.0.2.50", Source, Lists{}); got != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got, why, c.want)
		}
	}
}

func TestEvalExcept(t *testing.T) {
	ls := lists(map[string]string{"mgmt-hosts": "192.0.2.0/24", "bad": "192.0.2.50/32"})
	cases := []struct {
		name  string
		stmts []string
		want  Answer
	}{
		{"address except", sets("term t from source-address 192.0.2.0/24", "term t from source-address 192.0.2.50/32 except", "term t then accept"), NotAccepted},
		{"address except, another host", sets("term t from source-address 192.0.2.0/24", "term t from source-address 192.0.2.99/32 except", "term t then accept"), Accepted},
		{"list except", sets("term t from source-prefix-list mgmt-hosts", "term t from source-prefix-list bad except", "term t then accept"), NotAccepted},
		{"list except leaves it", sets("term t from source-prefix-list mgmt-hosts", "term t from source-prefix-list nowhere except", "term t then accept"), CannotTell},
		{"only except: not decided", sets("term t from source-prefix-list bad except", "term t then accept"), NotAccepted}, // it is in the excepted list
		{"only except, another host", sets("term t from source-prefix-list mgmt-hosts except", "term t then accept"), NotAccepted},
		{"except of an unknown list", sets("term t from source-prefix-list mgmt-hosts", "term t from source-prefix-list unknown except", "term t then accept"), CannotTell},
	}
	for _, c := range cases {
		if got, why := eval(t, c.stmts, "F", "192.0.2.50", Source, ls); got != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got, why, c.want)
		}
	}
	// only exceptions, for an address outside them, is not decided
	st := sets("term t from source-prefix-list bad except", "term t then accept")
	if got, _ := eval(t, st, "F", "192.0.2.99", Source, ls); got != CannotTell {
		t.Errorf("only exceptions, outside them: %s", got)
	}
}

// The role: an input filter asks the source, an output filter the
// destination; a condition on the other end decides nothing.
func TestEvalRoles(t *testing.T) {
	ls := lists(map[string]string{"mgmt-hosts": "192.0.2.50/32"})
	src := sets("term t from source-prefix-list mgmt-hosts", "term t then accept")
	dst := sets("term t from destination-prefix-list mgmt-hosts", "term t then accept")
	either := sets("term t from prefix-list mgmt-hosts", "term t then accept")
	both := sets("term t from source-prefix-list mgmt-hosts", "term t from destination-address 198.51.100.1/32", "term t then accept")
	cases := []struct {
		name  string
		stmts []string
		addr  string
		role  Role
		want  Answer
	}{
		{"source condition, source role", src, "192.0.2.50", Source, Accepted},
		{"source condition, destination role", src, "192.0.2.50", Destination, CannotTell},
		{"destination condition, destination role", dst, "192.0.2.50", Destination, Accepted},
		{"destination condition, source role", dst, "192.0.2.50", Source, CannotTell},
		{"destination condition, destination role, not in", dst, "192.0.2.51", Destination, NotAccepted},
		{"either, in", either, "192.0.2.50", Source, Accepted},
		{"either, not in: the other end may be", either, "192.0.2.51", Source, CannotTell},
		{"both ends, the other not known", both, "192.0.2.50", Source, CannotTell},
	}
	for _, c := range cases {
		if got, why := eval(t, c.stmts, "F", c.addr, c.role, ls); got != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got, why, c.want)
		}
	}
}

func TestEvalInet6AndFamilies(t *testing.T) {
	st := []string{
		"set firewall family inet6 filter G term t from source-prefix-list v6 ",
		"set firewall family inet6 filter G term t then accept",
	}
	ls := lists(map[string]string{"v6": "2001:db8:10::/48"})
	if got, why := eval(t, st, "G", "2001:db8:10::5", Source, ls); got != Accepted {
		t.Errorf("v6 in: %s (%s)", got, why)
	}
	if got, _ := eval(t, st, "G", "2001:db8:11::5", Source, ls); got != NotAccepted {
		t.Errorf("v6 out: %s", got)
	}
	// an IPv4 address is not asked of an inet6 filter, and the reverse
	if got, _ := eval(t, st, "G", "192.0.2.50", Source, ls); got != CannotTell {
		t.Errorf("v4 address, inet6 filter: %s", got)
	}
	v4 := sets("term t then accept")
	if got, _ := eval(t, v4, "F", "2001:db8::1", Source, Lists{}); got != CannotTell {
		t.Errorf("v6 address, inet filter: %s", got)
	}
	// a family that is not modelled
	other := []string{"set firewall family ethernet-switching filter H term t then accept"}
	if got, _ := eval(t, other, "H", "192.0.2.50", Source, Lists{}); got != CannotTell {
		t.Errorf("ethernet-switching: %s", got)
	}
	// 'any' filters take both
	anyf := []string{"set firewall family any filter A term t then accept"}
	if got, _ := eval(t, anyf, "A", "2001:db8::1", Source, Lists{}); got != Accepted {
		t.Errorf("any: %s", got)
	}
	// the older 'firewall filter' form is inet
	old := []string{"set firewall filter O term t then accept"}
	if got, _ := eval(t, old, "O", "192.0.2.50", Source, Lists{}); got != Accepted {
		t.Errorf("old form: %s", got)
	}
}

func TestEvalDeactivated(t *testing.T) {
	base := sets("term a from source-address 192.0.2.50/32", "term a then discard", "term b then accept")
	cases := []struct {
		name  string
		deact string
		want  Answer
	}{
		{"none", "", NotAccepted},
		{"the whole term", "deactivate firewall family inet filter F term a", Accepted},
		{"the discard", "deactivate firewall family inet filter F term a then discard", Accepted},
		{"the condition", "deactivate firewall family inet filter F term a from source-address 192.0.2.50/32", NotAccepted},
		{"the from block: not placed", "deactivate firewall family inet filter F term a from", CannotTell},
		{"the then block: not placed", "deactivate firewall family inet filter F term a then", CannotTell},
		{"the whole filter", "deactivate firewall family inet filter F", CannotTell},
		{"the terms: not placed", "deactivate firewall family inet filter F term", CannotTell},
	}
	for _, c := range cases {
		st := base
		if c.deact != "" {
			st = append(append([]string{}, base...), c.deact)
		}
		if got, why := eval(t, st, "F", "192.0.2.50", Source, Lists{}); got != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got, why, c.want)
		}
	}
	// a term with nothing left in force may be no term, or one that accepts
	// everything
	for _, left := range []string{"term a then discard", "term a"} {
		st := sets(left, "term z from source-address 203.0.113.0/24", "term z then accept")
		if left != "term a" {
			st = append(st, "deactivate firewall family inet filter F term a then discard")
		}
		if got, _ := eval(t, st, "F", "192.0.2.50", Source, Lists{}); got != CannotTell {
			t.Errorf("%s, nothing in force: %s", left, got)
		}
	}
	// an inactive condition makes the term wider: the answer follows
	st := append(sets("term a from source-address 203.0.113.0/24", "term a then accept"), "deactivate firewall family inet filter F term a from source-address 203.0.113.0/24")
	if got, _ := eval(t, st, "F", "192.0.2.50", Source, Lists{}); got != Accepted {
		t.Errorf("a term whose only condition is inactive matches everything: %s", got)
	}
}

func TestAttachments(t *testing.T) {
	stmts := []string{
		"set interfaces lo0 unit 0 family inet filter input F",
		"set interfaces me0 unit 0 family inet filter input F",
		"set interfaces irb unit 100 family inet filter input F",
		"set interfaces ge-0/0/1 unit 0 family inet filter output F",
		"set interfaces ge-0/0/2 unit 0 family inet filter input-list F",
		"set interfaces ge-0/0/2 unit 0 family inet filter input-list G",
		"set interfaces ge-0/0/3 unit 0 family inet filter input G",
		"set forwarding-options family inet filter input F",
		"set interfaces vme unit 0 family inet filter input F",
		"set interfaces ge-0/0/9 unit 0 family inet filter input F",
		"deactivate interfaces ge-0/0/9",
		"set firewall family inet filter F term t then accept",
	}
	got := Attachments(stmts, "F")
	type row struct {
		kind, where string
		shared      bool
	}
	var rows []row
	for _, a := range got {
		rows = append(rows, row{a.Kind, a.Where(), a.Shared})
	}
	want := []row{
		{Loopback, "lo0 unit 0 family inet input", false},
		{Management, "me0 unit 0 family inet input", false},
		{Data, "irb unit 100 family inet input", false},
		{Data, "ge-0/0/1 unit 0 family inet output", false},
		{Data, "ge-0/0/2 unit 0 family inet input", true},
		{Other, "a statement tacctl does not read as an application ('forwarding-options family inet filter input F')", false},
		{Management, "vme unit 0 family inet input", false},
	}
	if len(rows) != len(want) {
		t.Fatalf("attachments %+v", rows)
	}
	for i := range want {
		if rows[i] != want[i] {
			t.Errorf("attachment %d: %+v, want %+v", i, rows[i], want[i])
		}
	}
	if len(Attachments(stmts, "H")) != 0 {
		t.Error("a filter that is attached nowhere has attachments")
	}
	// a deactivated unit hierarchy is no attachment
	if n := len(Attachments(append(stmts, "deactivate interfaces lo0 unit 0"), "F")); n != len(want)-1 {
		t.Errorf("with lo0's unit deactivated: %d attachments", n)
	}
}
