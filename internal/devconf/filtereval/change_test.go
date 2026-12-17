package filtereval

import (
	"net/netip"
	"testing"
)

// change is the filter F with the statements and lists before and after.
func change(t *testing.T, before, after []string, lb, la Lists) *Change {
	t.Helper()
	get := func(stmts []string) *Filter {
		for k, f := range Parse(stmts) {
			if k.Name == "F" {
				return f
			}
		}
		t.Fatal("no filter F")
		return nil
	}
	return NewChange(get(before), get(after), lb, la)
}

// The rule for a list that loses an entry, for one packet: not met, certainly
// accepted afterwards, certainly not accepted before and the filter alone; and
// what is none of them is not safe.
func TestChangeOfAList(t *testing.T) {
	both := lists(map[string]string{"mgmt-hosts": "192.0.2.50/32 192.0.2.51/32"})
	one := lists(map[string]string{"mgmt-hosts": "192.0.2.50/32"})
	wide := lists(map[string]string{"mgmt-hosts": "192.0.2.0/24 192.0.2.51/32"})
	narrow := lists(map[string]string{"mgmt-hosts": "192.0.2.0/24"})
	ssh := []string{"term ssh from source-prefix-list mgmt-hosts", "term ssh from protocol tcp", "term ssh from destination-port ssh", "term ssh then accept"}
	syn := []string{"term ssh from source-prefix-list mgmt-hosts", "term ssh from tcp-flags syn", "term ssh from protocol tcp", "term ssh then accept"}
	icmp := []string{"term icmp from protocol icmp", "term icmp then accept"}
	snmp := []string{"term snmp from source-prefix-list mgmt-hosts", "term snmp from protocol udp", "term snmp from destination-port snmp", "term snmp then accept"}
	join := func(a ...[]string) []string {
		var out []string
		for _, x := range a {
			out = append(out, x...)
		}
		return out
	}
	login := tcpTo("192.0.2.51", 22, TCPInitial)
	cases := []struct {
		name          string
		stmts         []string
		before, after Lists
		pk            Packet
		// alone: the filter alone decides; beside: others have a say
		alone, beside bool
	}{
		{"the term that accepted no longer matches", ssh, both, one, login, false, false},
		{"a term for another protocol does not help", join(ssh, icmp), both, one, login, false, false},
		{"an entry that does not cover the address", ssh, both, one, tcpTo("192.0.2.50", 22, TCPInitial), true, true},
		{"another entry still covers it", ssh, wide, narrow, login, true, true},
		{"the list is read by an snmp term only", snmp, both, one, login, true, true},
		{"the snmp term, for snmp", snmp, both, one, Packet{Addr: netip.MustParseAddr("192.0.2.51"), Proto: ProtoUDP, DstPort: 161}, false, false},
		{"a catch-all accept after: still accepted", join(ssh, []string{"term rest then accept"}), both, one, login, true, true},
		{"an earlier discard for the same packet: it was not accepted, unless another filter did", join([]string{"term deny from protocol tcp", "term deny then discard"}, ssh), both, one, login, true, false},
		{"a possible accept becomes a possible discard", syn, both, one, login, false, false},
		{"a sure accept becomes a maybe", ssh, both, Lists{"mgmt-hosts": {Known: false}}, login, false, false},
		{"nothing changed, whatever is not decided", syn, both, both, login, true, true},
	}
	for _, c := range cases {
		st := inet(c.stmts...)
		ch := change(t, st, st, c.before, c.after)
		if f := ch.Judge(c.pk, true); f.Safe != c.alone {
			t.Errorf("%s: alone: %+v, want safe %v", c.name, f, c.alone)
		}
		if f := ch.Judge(c.pk, false); f.Safe != c.beside {
			t.Errorf("%s: beside others: %+v, want safe %v", c.name, f, c.beside)
		}
		if ch.Widens() && !c.alone {
			t.Errorf("%s: taken for a change that only widens", c.name)
		}
	}
}

// 'except': an entry taken from the list an accepting term excepts leaves the
// login as it was; one taken from the list it reads does not.
func TestChangeWithExcept(t *testing.T) {
	st := inet("term t from source-prefix-list ok", "term t from source-prefix-list bad except", "term t from protocol tcp", "term t from destination-port ssh", "term t then accept")
	ls := lists(map[string]string{"ok": "192.0.2.0/24", "bad": "192.0.2.99/32"})
	pk := tcpTo("192.0.2.51", 22, TCPInitial)
	if f := change(t, st, st, ls, lists(map[string]string{"ok": "192.0.2.0/24", "bad": "203.0.113.1/32"})).Judge(pk, false); !f.Safe {
		t.Errorf("an except list that changes elsewhere: %+v", f)
	}
	if f := change(t, st, st, ls, lists(map[string]string{"ok": "198.51.100.0/24", "bad": "192.0.2.99/32"})).Judge(pk, true); f.Safe {
		t.Error("the entry the term accepted by went and nothing noticed")
	}
}

// The longest prefix that holds the address decides, of the literals and the
// lists together, whichever line comes first.
func TestLongestMatch(t *testing.T) {
	ls := lists(map[string]string{"nets": "192.0.2.0/24", "out": "192.0.2.0/24", "host": "192.0.2.51/32"})
	for _, c := range []struct {
		name string
		from []string
		want Answer
	}{
		{"a host of a list inside an excepted literal range", []string{"source-address 192.0.2.0/24 except", "source-prefix-list host"}, Accepted},
		{"the same, the other way round", []string{"source-prefix-list host except", "source-address 192.0.2.0/24"}, NotAccepted},
		{"a literal inside an excepted list", []string{"source-prefix-list out except", "source-address 192.0.2.48/28"}, Accepted},
		{"excepted inside a range inside an excepted range", []string{"source-address 192.0.0.0/16 except", "source-prefix-list nets", "source-address 192.0.2.51/32 except"}, NotAccepted},
		{"the same prefix both ways is not decided", []string{"source-prefix-list nets", "source-prefix-list out except"}, CannotTell},
		{"outside everything", []string{"source-address 198.51.100.0/24", "source-prefix-list out except"}, NotAccepted},
		{"outside an only-except term is not decided", []string{"source-address 203.0.113.0/24 except"}, CannotTell},
		{"a list that is not known may hold a longer one", []string{"source-address 192.0.2.0/24", "source-prefix-list gone except"}, CannotTell},
		{"and does not matter without an except", []string{"source-address 192.0.2.0/24", "source-prefix-list gone"}, Accepted},
		{"every address", []string{"source-address 0.0.0.0/0"}, Accepted},
		{"every destination is the other end's too", []string{"destination-address 0.0.0.0/0"}, Accepted},
		{"the other end's address is not known", []string{"destination-address 192.0.2.0/24"}, CannotTell},
	} {
		st := []string{"term t then accept"}
		for _, f := range c.from {
			st = append(st, "term t from "+f)
		}
		if got := judge(t, inet(st...), "F", tcpTo("192.0.2.51", 22, TCPInitial), ls); got.Answer != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got.Answer, got.Why, c.want)
		}
	}
}

// tcp-established and tcp-initial look at the flags only: Junos does not
// check the protocol for them, so a packet that is not tcp is not decided.
func TestTCPFlagsDoNotCheckTheProtocol(t *testing.T) {
	udp := Packet{Addr: netip.MustParseAddr("192.0.2.10"), Proto: ProtoUDP, SrcPort: 1812}
	for _, flag := range []string{"tcp-established", "tcp-initial"} {
		if got := judge(t, inet("term t from "+flag, "term t then discard", "term r then accept"), "F", udp, nil); got.Answer != CannotTell {
			t.Errorf("%s, a udp packet: %s", flag, got.Answer)
		}
		if got := judge(t, inet("term t from "+flag, "term t from protocol tcp", "term t then discard", "term r then accept"), "F", udp, nil); got.Answer != Accepted {
			t.Errorf("%s with protocol tcp, a udp packet: %s", flag, got.Answer)
		}
	}
}

// A port that is only known to be an ephemeral one is 1024 or above.
func TestEphemeralPort(t *testing.T) {
	pk := Packet{Addr: netip.MustParseAddr("192.0.2.10"), Proto: ProtoTCP, SrcPort: 49, DstPort: Ephemeral, TCP: TCPEstablished}
	for cond, want := range map[string]Answer{
		"destination-port 1024-65535": Accepted, "destination-port 1-65535": Accepted, "destination-port 22": NotAccepted, "destination-port 22-1023": NotAccepted,
		"destination-port 32768-65535": CannotTell, "destination-port 1024-30000": CannotTell, "destination-port-except 22": Accepted,
		"destination-port-except 1024-65535": NotAccepted, "destination-port-except 40000": CannotTell, "port 49": Accepted, "port 22": NotAccepted,
	} {
		if got := judge(t, inet("term t from "+cond, "term t then accept"), "F", pk, nil); got.Answer != want {
			t.Errorf("%s: %s, want %s", cond, got.Answer, want)
		}
	}
}

// What only widens is told without a packet, and only when it is one of the
// three forms.
func TestWidens(t *testing.T) {
	base := []string{"term d from source-prefix-list bad", "term d then discard", "term a from source-prefix-list ok", "term a then accept", "term r then discard"}
	ls := func(ok, bad string) Lists { return lists(map[string]string{"ok": ok, "bad": bad}) }
	lb := ls("192.0.2.1/32 192.0.2.2/32", "203.0.113.1/32 203.0.113.2/32")
	with := func(first ...string) []string { return append(first, base...) }
	for _, c := range []struct {
		name   string
		before []string
		after  []string
		la     Lists
		want   bool
	}{
		{"a new accepting term", base, with("term n from protocol udp", "term n then accept"), lb, true},
		{"with a count", base, with("term n then count c", "term n then accept"), lb, true},
		{"with a condition nobody models", base, with("term n from tcp-flags syn", "term n then accept"), lb, true},
		{"a new term with no action accepts, and is not stated", base, with("term n from protocol udp"), lb, false},
		{"next term", base, with("term n then next term"), lb, false},
		{"a policer may drop", base, with("term n then policer p", "term n then accept"), lb, false},
		{"a discard", base, with("term n from protocol udp", "term n then discard"), lb, false},
		{"two actions", base, with("term n then accept", "term n then discard"), lb, false},
		{"an entry added to the accepting list", base, base, ls("192.0.2.1/32 192.0.2.2/32 192.0.2.3/32", "203.0.113.1/32 203.0.113.2/32"), true},
		{"an entry taken from the discarding list", base, base, ls("192.0.2.1/32 192.0.2.2/32", "203.0.113.1/32"), true},
		{"an entry taken from the accepting list", base, base, ls("192.0.2.1/32", "203.0.113.1/32 203.0.113.2/32"), false},
		{"an entry added to the discarding list", base, base, ls("192.0.2.1/32 192.0.2.2/32", "203.0.113.1/32 203.0.113.2/32 203.0.113.3/32"), false},
		{"the discarding list left empty", base, base, ls("192.0.2.1/32 192.0.2.2/32", ""), false},
		{"a swap", base, base, ls("192.0.2.1/32 192.0.2.3/32", "203.0.113.1/32 203.0.113.2/32"), false},
		{"a term gone", with("term n then accept"), base, lb, false},
		{"another condition", base, append(base[:len(base):len(base)], "term a from protocol tcp"), lb, false},
	} {
		if got := change(t, inet(c.before...), inet(c.after...), lb, c.la).Widens(); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// a list that an 'except' reads, or one term that accepts and one that
	// discards
	st := inet("term a from source-address 192.0.2.0/24", "term a from source-prefix-list ok except", "term a then accept")
	if change(t, st, st, lb, ls("192.0.2.1/32 192.0.2.2/32 192.0.2.3/32", "203.0.113.1/32 203.0.113.2/32")).Widens() {
		t.Error("an entry added to an excepted list")
	}
	st = inet(with("term x from source-prefix-list ok", "term x from protocol udp", "term x then discard")...)
	if change(t, st, st, lb, ls("192.0.2.1/32 192.0.2.2/32 192.0.2.3/32", "203.0.113.1/32 203.0.113.2/32")).Widens() {
		t.Error("an entry added to a list a discarding term reads too")
	}
}

// Words is the one tokenizer: quotes keep a name with a blank together.
func TestWordsAndFilterOf(t *testing.T) {
	got := Words(`set firewall filter "edge in" term 'a b' from source-prefix-list "mgmt hosts"`)
	if len(got) != 9 || got[3] != "edge in" || got[5] != "a b" || got[8] != "mgmt hosts" {
		t.Fatalf("words %q", got)
	}
	fam, name, rest, ok := FilterOf(got[1:])
	if !ok || fam != "inet" || name != "edge in" || len(rest) != 5 {
		t.Errorf("filter %q %q %q %v", fam, name, rest, ok)
	}
	if l := ListsOf(got); len(l) != 1 || l[0] != "mgmt hosts" {
		t.Errorf("lists %q", l)
	}
	if _, _, _, ok := FilterOf(Words("firewall policer p then discard")); ok {
		t.Error("a policer is a filter")
	}
}
