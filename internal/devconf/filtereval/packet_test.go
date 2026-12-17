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
		{"a port is compared whatever the protocol is, and an icmp packet's is not known", inet("term t from destination-port 22", "term t then accept"), Packet{Addr: netip.MustParseAddr("192.0.2.51"), Proto: 1}, CannotTell},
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
	if f := change(t, st, st, ls, after).Judge(pk, true); f.Safe || f.Meets != "ssh" || f.Before.Term != "ssh" {
		t.Errorf("v6 removal: %+v", f)
	}
	// next-header icmpv6 is the same word
	nd := inet6("term nd from next-header icmpv6", "term nd then accept")
	if got := judge(t, nd, "F", Packet{Addr: netip.MustParseAddr("2001:db8::51"), Proto: 58}, ls); got.Answer != Accepted {
		t.Errorf("icmpv6: %s", got.Answer)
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
}

// A filter that cannot be walked says so, before anything is asked of a term.
func TestJudgeAFilterThatIsNotPlaced(t *testing.T) {
	st := append(inet("term t then accept"), "deactivate firewall family inet filter F")
	if v := judge(t, st, "F", tcpTo("192.0.2.51", 22, 0), Lists{}); v.Answer != CannotTell || v.Term != "" || v.Why == "" {
		t.Errorf("a deactivated filter: %+v", v)
	}
	var none *Filter
	if v := none.Judge(tcpTo("192.0.2.51", 22, 0), Lists{}); v.Answer != CannotTell || v.Why == "" {
		t.Errorf("no filter: %+v", v)
	}
}

// A term whose deactivated part is not placed may do anything: an accept
// behind it does not make the answer one.
func TestJudgeUnplacedDeactivateIsAnUnknownAction(t *testing.T) {
	st := append(inet("term a from source-address 192.0.2.51/32", "term a then accept", "term b then accept"), "deactivate firewall family inet filter F term a then")
	if v := judge(t, st, "F", tcpTo("192.0.2.51", 22, 0), Lists{}); v.Answer != CannotTell || v.Term == "" {
		t.Errorf("an unplaced deactivate: %+v", v)
	}
}

// A range stands for every address of a prefix: a match is decided only when
// it is the same for all of them. A prefix that holds a part of the range
// splits it, and a range of length 0 is an address that is not known.
func TestJudgeARange(t *testing.T) {
	ls := lists(map[string]string{"pollers": "198.51.100.0/24"})
	st := inet("term snmp from source-prefix-list pollers", "term snmp from protocol udp", "term snmp then accept")
	udp := func(pf string) Packet {
		p := netip.MustParsePrefix(pf)
		return Packet{Addr: p.Addr(), Range: p, Role: Source, Proto: ProtoUDP, DstPort: 161}
	}
	for pf, want := range map[string]Answer{
		"198.51.100.0/24":  Accepted,
		"198.51.100.64/26": Accepted,
		"198.51.100.7/32":  Accepted,
		"198.51.101.0/24":  NotAccepted,
		// the list holds a half of it: neither answer is the whole prefix's
		"198.51.100.0/23": CannotTell,
		"0.0.0.0/0":       CannotTell,
	} {
		if v := judge(t, st, "F", udp(pf), ls); v.Answer != want {
			t.Errorf("%s: %s (%s), want %s", pf, v.Answer, v.Why, want)
		}
	}
	// a term that holds every address decides for an address that is not
	// known, and one for another protocol does not meet it
	all := inet("term icmp from protocol icmp", "term icmp then discard", "term rest from source-address 0.0.0.0/0", "term rest then accept")
	if v := judge(t, all, "F", udp("0.0.0.0/0"), ls); v.Answer != Accepted {
		t.Errorf("every address: %s (%s)", v.Answer, v.Why)
	}
	// an except that holds a part of the range
	half := inet("term t from source-address 198.51.100.0/24", "term t from source-address 198.51.100.128/25 except", "term t then accept")
	if v := judge(t, half, "F", udp("198.51.100.0/24"), ls); v.Answer != CannotTell {
		t.Errorf("an except of a part: %s", v.Answer)
	}
	if v := judge(t, half, "F", udp("198.51.100.0/25"), ls); v.Answer != Accepted {
		t.Errorf("the half outside the except: %s (%s)", v.Answer, v.Why)
	}
}
