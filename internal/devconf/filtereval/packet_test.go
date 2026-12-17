package filtereval

import (
	"net/netip"
	"testing"
)

func judge(t *testing.T, stmts []string, name string, pk Packet, ls Lists) Verdict {
	t.Helper()
	for k, f := range Parse(stmts) {
		if k.Name == name {
			return f.Judge(pk, ls)
		}
	}
	t.Fatalf("no filter %s", name)
	return Verdict{}
}

func tcpTo(addr string, port int, st TCPState) Packet {
	return Packet{Addr: netip.MustParseAddr(addr), Role: Source, Proto: ProtoTCP, DstPort: port, TCP: st}
}

func inet(lines ...string) []string { return sets(lines...) }

func inet6(lines ...string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = "set firewall family inet6 filter F " + l
	}
	return out
}

// What a term says about protocol and port decides the packet: the same
// traffic is accepted by the ssh term, and a term for another protocol or port
// no longer clouds the answer.
func TestJudgeProtocolAndPorts(t *testing.T) {
	ls := lists(map[string]string{"mgmt-hosts": "192.0.2.50/32 192.0.2.51/32"})
	ssh := inet("term ssh from source-prefix-list mgmt-hosts", "term ssh from protocol tcp", "term ssh from destination-port ssh", "term ssh then accept")
	cases := []struct {
		name  string
		stmts []string
		pk    Packet
		want  Answer
	}{
		{"ssh term, ssh packet", ssh, tcpTo("192.0.2.51", 22, TCPInitial), Accepted},
		{"ssh term, another port", ssh, tcpTo("192.0.2.51", 830, TCPInitial), NotAccepted},
		{"ssh term, udp", ssh, Packet{Addr: netip.MustParseAddr("192.0.2.51"), Proto: ProtoUDP, DstPort: 22}, NotAccepted},
		{"ssh term, another address", ssh, tcpTo("192.0.2.99", 22, TCPInitial), NotAccepted},
		{"a number", inet("term t from protocol 6", "term t from destination-port 22", "term t then accept"), tcpTo("192.0.2.51", 22, 0), Accepted},
		{"a range", inet("term t from protocol tcp", "term t from destination-port 20-30", "term t then accept"), tcpTo("192.0.2.51", 22, 0), Accepted},
		{"outside a range", inet("term t from protocol tcp", "term t from destination-port 23-30", "term t then accept"), tcpTo("192.0.2.51", 22, 0), NotAccepted},
		{"two values are either", inet("term t from protocol tcp", "term t from destination-port telnet", "term t from destination-port ssh", "term t then accept"), tcpTo("192.0.2.51", 22, 0), Accepted},
		{"destination-port-except, in", inet("term t from protocol tcp", "term t from destination-port-except ssh", "term t then accept"), tcpTo("192.0.2.51", 22, 0), NotAccepted},
		{"destination-port-except, out", inet("term t from protocol tcp", "term t from destination-port-except telnet", "term t then accept"), tcpTo("192.0.2.51", 22, 0), Accepted},
		{"protocol-except", inet("term t from protocol-except udp", "term t then accept"), tcpTo("192.0.2.51", 22, 0), Accepted},
		{"protocol-except, the same", inet("term t from protocol-except tcp", "term t then accept"), tcpTo("192.0.2.51", 22, 0), NotAccepted},
		{"port is either port", inet("term t from protocol tcp", "term t from port ssh", "term t then accept"), tcpTo("192.0.2.51", 22, 0), Accepted},
		{"port, the source side", inet("term t from protocol tcp", "term t from port ssh", "term t then accept"),
			Packet{Addr: netip.MustParseAddr("192.0.2.51"), Proto: ProtoTCP, SrcPort: 22, TCP: TCPEstablished}, Accepted},
		{"port-except", inet("term t from protocol tcp", "term t from port-except ssh", "term t then accept"), tcpTo("192.0.2.51", 22, 0), NotAccepted},
		{"source-port, unknown port", inet("term t from protocol tcp", "term t from source-port 49", "term t then accept"), tcpTo("192.0.2.51", 22, 0), CannotTell},
		{"source-port, known", inet("term t from protocol tcp", "term t from source-port 49", "term t then accept"),
			Packet{Addr: netip.MustParseAddr("192.0.2.51"), Proto: ProtoTCP, SrcPort: 49}, Accepted},
		{"a name tacctl does not know is a maybe", inet("term t from protocol tcp", "term t from destination-port nosuchname", "term t then accept"), tcpTo("192.0.2.51", 22, 0), CannotTell},
		{"a condition tacctl does not model is a maybe", inet("term t from protocol tcp", "term t from tcp-flags syn", "term t then accept"), tcpTo("192.0.2.51", 22, 0), CannotTell},
		{"a port on icmp decides nothing: no match", inet("term t from destination-port 22", "term t then accept"), Packet{Addr: netip.MustParseAddr("192.0.2.51"), Proto: 1}, NotAccepted},
		{"icmp term does not cloud a tcp packet", append(append([]string{}, ssh...), inet("term icmp from protocol icmp", "term icmp then accept")...), tcpTo("192.0.2.51", 22, TCPInitial), Accepted},
		{"tcp-established, a connection's packet", inet("term t from protocol tcp", "term t from tcp-established", "term t then accept"), tcpTo("192.0.2.51", 22, TCPEstablished), Accepted},
		{"tcp-established, the opening packet", inet("term t from protocol tcp", "term t from tcp-established", "term t then accept"), tcpTo("192.0.2.51", 22, TCPInitial), NotAccepted},
		{"tcp-initial, the opening packet", inet("term t from protocol tcp", "term t from tcp-initial", "term t then accept"), tcpTo("192.0.2.51", 22, TCPInitial), Accepted},
		{"tcp-initial, a connection's packet", inet("term t from protocol tcp", "term t from tcp-initial", "term t then accept"), tcpTo("192.0.2.51", 22, TCPEstablished), NotAccepted},
		{"tcp-initial, state not given", inet("term t from protocol tcp", "term t from tcp-initial", "term t then accept"), tcpTo("192.0.2.51", 22, TCPUnknown), CannotTell},
		{"an earlier discard", inet("term deny from protocol tcp", "term deny then discard", "term ok from protocol tcp", "term ok then accept"), tcpTo("192.0.2.51", 22, 0), NotAccepted},
		{"an earlier discard for another port", inet("term deny from destination-port telnet", "term deny from protocol tcp", "term deny then discard", "term ok then accept"), tcpTo("192.0.2.51", 22, 0), Accepted},
		{"a later catch-all accept", inet("term ssh from source-prefix-list mgmt-hosts", "term ssh from protocol tcp", "term ssh from destination-port ssh", "term ssh then accept", "term rest then accept"), tcpTo("192.0.2.99", 22, 0), Accepted},
	}
	for _, c := range cases {
		if got := judge(t, c.stmts, "F", c.pk, ls); got.Answer != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got.Answer, got.Why, c.want)
		}
	}
}

// The families: IPv6 filters name the protocol with next-header, and an
// icmp6 term does not cloud a tcp packet.
func TestJudgeInet6(t *testing.T) {
	ls := lists(map[string]string{"mgmt6": "2001:db8::50/128 2001:db8::51/128"})
	st := inet6("term ssh from source-prefix-list mgmt6", "term ssh from next-header tcp", "term ssh from destination-port ssh", "term ssh then accept",
		"term nd from next-header icmp6", "term nd then accept")
	pk := Packet{Addr: netip.MustParseAddr("2001:db8::51"), Proto: ProtoTCP, DstPort: 22, TCP: TCPInitial}
	if got := judge(t, st, "F", pk, ls); got.Answer != Accepted {
		t.Errorf("v6 ssh: %s (%s)", got.Answer, got.Why)
	}
	after := lists(map[string]string{"mgmt6": "2001:db8::50/128"})
	before, now := judge(t, st, "F", pk, ls), judge(t, st, "F", pk, after)
	if h, ok := Lost(before, now); !ok || h.Term != "ssh" || !h.Sure {
		t.Errorf("v6 removal: %+v %v (%s)", h, ok, now.Answer)
	}
	// next-header icmpv6 is the same word
	nd := inet6("term nd from next-header icmpv6", "term nd then accept")
	if got := judge(t, nd, "F", Packet{Addr: netip.MustParseAddr("2001:db8::51"), Proto: 58}, ls); got.Answer != Accepted {
		t.Errorf("icmpv6: %s", got.Answer)
	}
}

// Lost is the rule: a term that let the packet through no longer does, and
// the answer is not certain acceptance.
func TestLost(t *testing.T) {
	both := lists(map[string]string{"mgmt-hosts": "192.0.2.50/32 192.0.2.51/32"})
	one := lists(map[string]string{"mgmt-hosts": "192.0.2.50/32"})
	wide := lists(map[string]string{"mgmt-hosts": "192.0.2.0/24 192.0.2.51/32"})
	narrow := lists(map[string]string{"mgmt-hosts": "192.0.2.0/24"})
	ssh := []string{"term ssh from source-prefix-list mgmt-hosts", "term ssh from protocol tcp", "term ssh from destination-port ssh", "term ssh then accept"}
	icmp := []string{"term icmp from protocol icmp", "term icmp then accept"}
	snmp := []string{"term snmp from source-prefix-list mgmt-hosts", "term snmp from protocol udp", "term snmp from destination-port snmp", "term snmp then accept"}
	cases := []struct {
		name          string
		stmts         []string
		before, after Lists
		pk            Packet
		want          bool
	}{
		{"the term that accepted no longer matches", ssh, both, one, tcpTo("192.0.2.51", 22, TCPInitial), true},
		{"a term for another protocol does not help", append(append([]string{}, ssh...), icmp...), both, one, tcpTo("192.0.2.51", 22, TCPInitial), true},
		{"an entry that does not cover the address", ssh, both, one, tcpTo("192.0.2.50", 22, TCPInitial), false},
		{"another entry still covers it", ssh, wide, narrow, tcpTo("192.0.2.51", 22, TCPInitial), false},
		{"the list is read by an snmp term only", snmp, both, one, tcpTo("192.0.2.51", 22, TCPInitial), false},
		{"the snmp term, for snmp", snmp, both, one, Packet{Addr: netip.MustParseAddr("192.0.2.51"), Proto: ProtoUDP, DstPort: 161}, true},
		{"a catch-all accept after: still accepted", append(append([]string{}, ssh...), "term rest then accept"), both, one, tcpTo("192.0.2.51", 22, TCPInitial), false},
		{"certainly not accepted before", ssh, one, one, tcpTo("192.0.2.51", 22, TCPInitial), false},
		{"an earlier discard for the same packet, the removal changes nothing", append([]string{"term deny from protocol tcp", "term deny then discard"}, ssh...), both, one, tcpTo("192.0.2.51", 22, TCPInitial), false},
		{"a possible accept becomes a possible discard", []string{"term ssh from source-prefix-list mgmt-hosts", "term ssh from tcp-flags syn", "term ssh from protocol tcp", "term ssh then accept"}, both, one, tcpTo("192.0.2.51", 22, TCPInitial), true},
		{"a sure accept becomes a maybe", ssh, both, Lists{"mgmt-hosts": {Known: false}}, tcpTo("192.0.2.51", 22, TCPInitial), true},
		{"a maybe that stays a maybe", []string{"term ssh from source-prefix-list mgmt-hosts", "term ssh from tcp-flags syn", "term ssh from protocol tcp", "term ssh then accept"}, both, both, tcpTo("192.0.2.51", 22, TCPInitial), false},
	}
	for _, c := range cases {
		st := inet(c.stmts...)
		b, a := judge(t, st, "F", c.pk, c.before), judge(t, st, "F", c.pk, c.after)
		if h, got := Lost(b, a); got != c.want {
			t.Errorf("%s: lost=%v (%+v) before %s after %s, want %v", c.name, got, h, b.Answer, a.Answer, c.want)
		}
	}
}

// An output filter asks the destination: the mirror image.
func TestJudgeOutput(t *testing.T) {
	ls := lists(map[string]string{"mgmt-hosts": "192.0.2.50/32 192.0.2.51/32"})
	st := inet("term back from destination-prefix-list mgmt-hosts", "term back from protocol tcp", "term back from source-port ssh", "term back then accept")
	pk := Packet{Addr: netip.MustParseAddr("192.0.2.51"), Role: Destination, Proto: ProtoTCP, SrcPort: 22, TCP: TCPEstablished}
	b := judge(t, st, "F", pk, ls)
	a := judge(t, st, "F", pk, lists(map[string]string{"mgmt-hosts": "192.0.2.50/32"}))
	if b.Answer != Accepted || a.Answer != NotAccepted {
		t.Fatalf("output: %s then %s", b.Answer, a.Answer)
	}
	if _, ok := Lost(b, a); !ok {
		t.Error("an output filter that stops accepting the reply is lost")
	}
}

// A filter that cannot be walked says so, and Lost does not decide for it.
func TestJudgeAborted(t *testing.T) {
	st := append(inet("term t then accept"), "deactivate firewall family inet filter F")
	v := judge(t, st, "F", tcpTo("192.0.2.51", 22, 0), Lists{})
	if !v.Aborted || v.Answer != CannotTell {
		t.Errorf("a deactivated filter: %+v", v)
	}
	if _, ok := Lost(v, v); ok {
		t.Error("Lost decided for an aborted verdict")
	}
}

// 'except': taking an entry out of the list an accepting term excepts only
// widens what it accepts; taking it out of the list it reads narrows it.
func TestLostWithExcept(t *testing.T) {
	st := inet("term t from source-prefix-list ok", "term t from source-prefix-list bad except", "term t from protocol tcp", "term t from destination-port ssh", "term t then accept")
	ls := lists(map[string]string{"ok": "192.0.2.0/24", "bad": "192.0.2.99/32"})
	pk := tcpTo("192.0.2.51", 22, TCPInitial)
	b := judge(t, st, "F", pk, ls)
	if b.Answer != Accepted {
		t.Fatalf("before: %s (%s)", b.Answer, b.Why)
	}
	// 192.0.2.99 leaves the except list: the term accepts at least as much
	a := judge(t, st, "F", pk, lists(map[string]string{"ok": "192.0.2.0/24", "bad": "203.0.113.1/32"}))
	if _, ok := Lost(b, a); ok {
		t.Error("an except list that shrinks was taken for a loss")
	}
	// the covering entry of the accepted list goes
	a = judge(t, st, "F", pk, lists(map[string]string{"ok": "198.51.100.0/24", "bad": "192.0.2.99/32"}))
	if _, ok := Lost(b, a); !ok {
		t.Error("the entry the term accepted by went and nothing noticed")
	}
}

// A term whose deactivated part is not placed may do anything: an accept
// behind it does not make the answer one.
func TestJudgeUnplacedDeactivateIsAnUnknownAction(t *testing.T) {
	st := append(inet("term a from source-address 192.0.2.51/32", "term a then accept", "term b then accept"), "deactivate firewall family inet filter F term a then")
	v := judge(t, st, "F", tcpTo("192.0.2.51", 22, 0), Lists{})
	if v.Answer != CannotTell || v.Aborted {
		t.Errorf("an unplaced deactivate: %+v", v)
	}
}
