// Package filtereval says what a Junos firewall filter does with a packet
// (D337): it is a pure function of the filter's statements, the prefix lists
// it names and the packet, and it answers Accepted, NotAccepted or
// CannotTell, never a guess.
//
// The removal of a prefix list entry uses it to refuse a lock-out (an attached
// filter that accepted the traffic of the address tacctl reaches the device
// from, or of an authentication server, and would not after the change), and
// the firewall block that follows uses the same function for the terms it
// adds.
//
// What it reads is the filter as 'show configuration | display set' prints
// it: 'firewall family <inet|inet6|any> filter <name> term <term> from|then
// ...' statements, in the order of the device, and the 'deactivate' lines that
// cover them. A packet is its address and the role of the address (source or
// destination), its protocol, its source and destination port and, for tcp,
// whether it opens a connection (tcp-initial) or belongs to one
// (tcp-established); a part of the packet that is not given is unknown. A
// term is evaluated on what it decides by those: the address matches
// (source-address, destination-address, address and the prefix lists of the
// same three, each with 'except'), protocol and next-header, port,
// source-port and destination-port (a number, a name as Junos prints it, a
// range, and the '-except' forms), tcp-established and tcp-initial; every
// other match condition (a flag, a fragment, an icmp type) is a condition it
// cannot evaluate, so a term that has one may or may not match. What a term
// does is accept, discard, reject, next term or a non-terminating action,
// which accepts implicitly, as Junos does. A filter ends in an implicit
// discard. The answer is Accepted only when every way the walk can go
// accepts, NotAccepted only when every way discards; anything else, and
// anything it does not model (a list it does not know, an action it does not
// know, a deactivated part it cannot place), is CannotTell.
//
// A Verdict also lists the terms that accepted, or may have accepted, the
// packet, so that two verdicts of one filter (before a change and after it)
// can be compared: Lost says whether the change took the packet away from a
// term that let it through and the filter is not certain to accept it now.
package filtereval

import (
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Answer is what a filter does with a packet.
type Answer int

// The answers.
const (
	// CannotTell: the statements do not decide it, or are not understood.
	CannotTell Answer = iota
	// Accepted: the filter lets the packet through on every path.
	Accepted
	// NotAccepted: the filter discards it on every path.
	NotAccepted
)

func (a Answer) String() string {
	switch a {
	case Accepted:
		return "accepted"
	case NotAccepted:
		return "not accepted"
	}
	return "cannot tell"
}

// Role is the place of the address in the packets asked about.
type Role int

const (
	// Source: the address sends the packets (an input filter).
	Source Role = iota
	// Destination: the address receives them (an output filter).
	Destination
)

// The protocols the callers ask about, by their numbers.
const (
	ProtoTCP  = 6
	ProtoUDP  = 17
	ProtoSCTP = 132
)

// TCPState is what is known of a tcp packet's place in a connection.
type TCPState int

const (
	// TCPUnknown: not known, or not tcp.
	TCPUnknown TCPState = iota
	// TCPInitial: the packet opens a connection (syn, no ack): the packets
	// 'tcp-initial' matches.
	TCPInitial
	// TCPEstablished: the packet belongs to one (ack or rst set): the packets
	// 'tcp-established' matches.
	TCPEstablished
)

// Packet is the traffic asked about. A zero Proto, port or TCP is unknown, and
// a condition on it makes a term a maybe.
type Packet struct {
	// Addr is the address whose role is given.
	Addr netip.Addr
	Role Role
	// Proto is the protocol number (ProtoTCP, ProtoUDP, ...).
	Proto            int
	SrcPort, DstPort int
	TCP              TCPState
}

// List is a prefix list as the device holds it. A list that is not Known (its
// entries are not all read, or it is built by apply-path) decides nothing.
type List struct {
	Entries []netip.Prefix
	Known   bool
}

// Lists are the prefix lists by name; a name that is not in the map is not
// known.
type Lists map[string]List

// Clone is a copy that can be changed without changing the original.
func (l Lists) Clone() Lists {
	out := make(Lists, len(l))
	for k, v := range l {
		v.Entries = slices.Clone(v.Entries)
		out[k] = v
	}
	return out
}

// Cond is one address match of a term's from clause.
type Cond struct {
	// Kind is "source", "destination" or "either".
	Kind string
	// Prefix is a literal prefix, List the name of a prefix list (one is set).
	Prefix netip.Prefix
	List   string
	Except bool
}

// rng is a closed range of numbers (a protocol, a port).
type rng struct{ lo, hi int }

// numCond is the conditions of one kind on a number: the packet's number must
// be in one of pos (when there is any condition of the kind without
// 'except') and in none of neg.
type numCond struct {
	hasPos bool
	pos    []rng
	neg    []rng
}

func (c numCond) empty() bool { return !c.hasPos && len(c.neg) == 0 }

func inRanges(rs []rng, v int) bool {
	return slices.ContainsFunc(rs, func(r rng) bool { return v >= r.lo && v <= r.hi })
}

// test says whether the packet's number v (0: unknown) satisfies the
// conditions.
func (c numCond) test(v int) tri {
	switch {
	case c.empty():
		return yes
	case v == 0:
		return maybe
	case c.hasPos && !inRanges(c.pos, v):
		return no
	case inRanges(c.neg, v):
		return no
	}
	return yes
}

// testEither is test for the 'port' conditions, which hold for either port of
// the packet.
func (c numCond) testEither(src, dst int) tri {
	if c.empty() {
		return yes
	}
	res := yes
	if c.hasPos {
		switch {
		case src != 0 && inRanges(c.pos, src), dst != 0 && inRanges(c.pos, dst):
		case src == 0 || dst == 0:
			res = maybe
		default:
			return no
		}
	}
	if len(c.neg) > 0 {
		switch {
		case src != 0 && inRanges(c.neg, src), dst != 0 && inRanges(c.neg, dst):
			return no
		case src == 0 || dst == 0:
			res = min(res, maybe)
		}
	}
	return res
}

// Term is one term of a filter.
type Term struct {
	Name string
	From []Cond
	// Other is set when the term has a match condition that is not modelled.
	Other bool
	// Then are the words of the actions ('accept', 'next term', 'count').
	Then []string
	// Unsure is set when a deactivate line covers part of the term that is not
	// a whole condition or the whole term.
	Unsure bool
	// Inactive is set for a deactivated term.
	Inactive bool

	// raw are the words of the from statements, as printed; the conditions
	// below are made from them.
	raw []string
	// proto, srcPort, dstPort and port are the numeric conditions.
	proto, srcPort, dstPort, port numCond
	// tcpEst and tcpInit are 'tcp-established' and 'tcp-initial'.
	tcpEst, tcpInit bool
}

// Filter is a parsed filter.
type Filter struct {
	Family, Name string
	Terms        []Term
	// Unsure is set when a deactivate line covers the filter in a way that is
	// not understood.
	Unsure bool
}

// Key identifies a filter.
type Key struct{ Family, Name string }

// path splits a statement into its verb and words.
func splitStmt(s string) (verb string, words []string) {
	f := strings.Fields(s)
	if len(f) < 2 {
		return "", nil
	}
	return f[0], f[1:]
}

// filterOf is the family and name of a filter statement's path, the words
// after them, and whether it is one ('firewall family F filter N ...', or the
// older 'firewall filter N ...').
func filterOf(p []string) (fam, name string, rest []string, ok bool) {
	switch {
	case len(p) >= 5 && p[0] == "firewall" && p[1] == "family" && p[3] == "filter":
		return p[2], p[4], p[5:], true
	case len(p) >= 3 && p[0] == "firewall" && p[1] == "filter":
		return "inet", p[2], p[3:], true
	}
	return "", "", nil, false
}

func parsePrefixWord(w string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(w); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(w); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// Parse reads the statements ('set ...' and 'deactivate ...' lines) of the
// filters among them, in the order of the lines; every other statement is
// ignored.
func Parse(stmts []string) map[Key]*Filter {
	out := map[Key]*Filter{}
	get := func(fam, name string) *Filter {
		k := Key{fam, name}
		f := out[k]
		if f == nil {
			f = &Filter{Family: fam, Name: name}
			out[k] = f
		}
		return f
	}
	term := func(f *Filter, name string) *Term {
		for i := range f.Terms {
			if f.Terms[i].Name == name {
				return &f.Terms[i]
			}
		}
		f.Terms = append(f.Terms, Term{Name: name})
		return &f.Terms[len(f.Terms)-1]
	}
	// the sets first, in order, then the deactivates (a deactivate line may
	// come before the statement it covers)
	var deacts [][]string
	for _, s := range stmts {
		verb, p := splitStmt(s)
		fam, name, rest, ok := filterOf(p)
		if !ok {
			continue
		}
		switch verb {
		case "deactivate":
			deacts = append(deacts, p)
			continue
		case "set":
		default:
			continue
		}
		f := get(fam, name)
		if len(rest) < 2 || rest[0] != "term" {
			// a statement of the filter that is not a term's (an interface
			// specific or physical-interface-filter flag, say) decides nothing
			continue
		}
		t := term(f, rest[1])
		switch {
		case len(rest) == 2:
		case rest[2] == "from" && len(rest) >= 4:
			t.raw = append(t.raw, strings.Join(rest[3:], " "))
		case rest[2] == "then" && len(rest) >= 4:
			t.Then = append(t.Then, strings.Join(rest[3:], " "))
		default:
			t.Unsure = true
		}
	}
	for _, p := range deacts {
		fam, name, rest, _ := filterOf(p)
		f := out[Key{fam, name}]
		if f == nil {
			continue
		}
		switch {
		case len(rest) == 0:
			f.Unsure = true
		case rest[0] != "term" || len(rest) == 1:
			f.Unsure = true
		case len(rest) == 2:
			for i := range f.Terms {
				if f.Terms[i].Name == rest[1] {
					f.Terms[i].Inactive = true
				}
			}
		default:
			for i := range f.Terms {
				if f.Terms[i].Name != rest[1] {
					continue
				}
				t := &f.Terms[i]
				if rest[2] == "from" && len(rest) >= 4 {
					w := strings.Join(rest[3:], " ")
					if j := slices.Index(t.raw, w); j >= 0 {
						t.raw = slices.Delete(t.raw, j, j+1)
						continue
					}
				}
				if rest[2] == "then" && len(rest) >= 4 {
					w := strings.Join(rest[3:], " ")
					if j := slices.Index(t.Then, w); j >= 0 {
						t.Then = slices.Delete(t.Then, j, j+1)
						continue
					}
				}
				t.Unsure = true
			}
		}
	}
	for _, f := range out {
		for i := range f.Terms {
			f.Terms[i].compile()
		}
	}
	return out
}

// compile makes the conditions of the term from its from statements.
func (t *Term) compile() {
	t.From, t.Other = nil, false
	for _, s := range t.raw {
		w := strings.Fields(s)
		switch {
		case len(w) == 0:
			t.Other = true
		case w[0] == "tcp-established" && len(w) == 1:
			t.tcpEst = true
		case w[0] == "tcp-initial" && len(w) == 1:
			t.tcpInit = true
		default:
			if c, ok := parseCond(w); ok {
				t.From = append(t.From, c)
			} else if !t.parseNum(w) {
				t.Other = true
			}
		}
	}
}

// parseCond reads the words after 'from' of one statement. modelled is false
// for a condition that is not an address match.
func parseCond(w []string) (Cond, bool) {
	except := len(w) >= 3 && w[len(w)-1] == "except"
	if except {
		w = w[:len(w)-1]
	}
	if len(w) != 2 {
		return Cond{}, false
	}
	var kind string
	switch w[0] {
	case "source-address", "source-prefix-list":
		kind = "source"
	case "destination-address", "destination-prefix-list":
		kind = "destination"
	case "address", "prefix-list":
		kind = "either"
	default:
		return Cond{}, false
	}
	if strings.HasSuffix(w[0], "prefix-list") || w[0] == "prefix-list" {
		return Cond{Kind: kind, List: w[1], Except: except}, true
	}
	p, ok := parsePrefixWord(w[1])
	if !ok {
		return Cond{}, false
	}
	return Cond{Kind: kind, Prefix: p, Except: except}, true
}

// protocolNames are the protocol names Junos prints, by their numbers.
var protocolNames = map[string]int{
	"ah": 51, "dstopts": 60, "egp": 8, "esp": 50, "fragment": 44, "gre": 47, "icmp": 1, "icmp6": 58, "icmpv6": 58,
	"igmp": 2, "ipip": 4, "ipv6": 41, "no-next-header": 59, "ospf": 89, "pim": 103, "routing": 43, "rsvp": 46,
	"sctp": 132, "tcp": 6, "udp": 17, "vrrp": 112,
}

// portNames are the port names Junos prints, by their numbers.
var portNames = map[string]int{
	"afs": 1483, "bgp": 179, "biff": 512, "bootpc": 68, "bootps": 67, "cmd": 514, "cvspserver": 2401, "dhcp": 67,
	"domain": 53, "eklogin": 2105, "ekshell": 2106, "exec": 512, "finger": 79, "ftp": 21, "ftp-data": 20, "http": 80,
	"https": 443, "ident": 113, "imap": 143, "kerberos-sec": 88, "klogin": 543, "kpasswd": 761, "krb-prop": 754,
	"krbupdate": 760, "kshell": 544, "ldap": 389, "ldp": 646, "login": 513, "mobileip-agent": 434, "mobileip-mn": 435,
	"msdp": 639, "netbios-dgm": 138, "netbios-ns": 137, "netbios-ssn": 139, "nfsd": 2049, "nntp": 119, "ntalk": 518,
	"ntp": 123, "pop3": 110, "pptp": 1723, "printer": 515, "radacct": 1813, "radius": 1812, "rip": 520, "rkinit": 2108,
	"smtp": 25, "snmp": 161, "snmptrap": 162, "snpp": 444, "socks": 1080, "ssh": 22, "sunrpc": 111, "syslog": 514,
	"tacacs": 49, "tacacs-ds": 65, "talk": 517, "telnet": 23, "tftp": 69, "timed": 525, "who": 513, "xdmcp": 177,
}

// parseRange reads a number, a name or a range ('1000-2000') of the table.
func parseRange(s string, names map[string]int, max int) (rng, bool) {
	if n, ok := names[s]; ok {
		return rng{n, n}, true
	}
	num := func(x string) (int, bool) {
		n, err := strconv.Atoi(x)
		return n, err == nil && n >= 1 && n <= max
	}
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		a, ok1 := num(lo)
		b, ok2 := num(hi)
		if ok1 && ok2 && a <= b {
			return rng{a, b}, true
		}
		return rng{}, false
	}
	if n, ok := num(s); ok {
		return rng{n, n}, true
	}
	return rng{}, false
}

// parseNum reads a protocol or port condition ('protocol tcp', 'next-header
// icmp6', 'destination-port 1000-2000', 'port-except ssh') into the term. It
// returns false for any other statement and for a value it does not know.
func (t *Term) parseNum(w []string) bool {
	if len(w) != 2 {
		return false
	}
	key, except := strings.CutSuffix(w[0], "-except")
	var c *numCond
	names, max := portNames, 65535
	switch key {
	case "protocol", "next-header":
		c, names, max = &t.proto, protocolNames, 255
	case "port":
		c = &t.port
	case "source-port":
		c = &t.srcPort
	case "destination-port":
		c = &t.dstPort
	default:
		return false
	}
	r, ok := parseRange(w[1], names, max)
	if !ok {
		return false
	}
	if except {
		c.neg = append(c.neg, r)
	} else {
		c.hasPos = true
		c.pos = append(c.pos, r)
	}
	return true
}

type tri int

const (
	no tri = iota
	maybe
	yes
)

// match says whether the conditions of one kind hold for the address.
func (c Cond) member(a netip.Addr, lists Lists) (in, known bool) {
	if c.List == "" {
		return c.Prefix.Contains(a), true
	}
	l, ok := lists[c.List]
	if !ok || !l.Known {
		return false, false
	}
	for _, e := range l.Entries {
		if e.Contains(a) {
			return true, true
		}
	}
	return false, true
}

func matchKind(cs []Cond, a netip.Addr, either bool, lists Lists) tri {
	var anyIn, maybePos, maybeNeg, pos bool
	for _, c := range cs {
		in, known := c.member(a, lists)
		switch {
		case c.Except && known && in:
			if either {
				return maybe
			}
			return no
		case c.Except && !known:
			maybeNeg = true
		case c.Except:
		default:
			pos = true
			switch {
			case !known:
				maybePos = true
			case in:
				anyIn = true
			}
		}
	}
	switch {
	case !pos:
		// only exceptions: what they leave is not decided here
		return maybe
	case anyIn && !maybeNeg:
		return yes
	case anyIn || maybePos || either:
		return maybe
	}
	return no
}

// matches says whether the term matches the packet.
func (t Term) matches(pk Packet, lists Lists) tri {
	res := yes
	lower := func(r tri) {
		if r < res {
			res = r
		}
	}
	for _, kind := range []string{"source", "destination", "either"} {
		var cs []Cond
		for _, c := range t.From {
			if c.Kind == kind {
				cs = append(cs, c)
			}
		}
		if len(cs) == 0 {
			continue
		}
		switch {
		case kind == "either":
			lower(matchKind(cs, pk.Addr, true, lists))
		case (kind == "source") == (pk.Role == Source):
			lower(matchKind(cs, pk.Addr, false, lists))
		default:
			// the other end of the packet is not known
			lower(maybe)
		}
	}
	lower(t.proto.test(pk.Proto))
	if !t.srcPort.empty() || !t.dstPort.empty() || !t.port.empty() {
		if pk.Proto != 0 && pk.Proto != ProtoTCP && pk.Proto != ProtoUDP && pk.Proto != ProtoSCTP {
			// ports are those of tcp, udp and sctp
			lower(no)
		}
		lower(t.srcPort.test(pk.SrcPort))
		lower(t.dstPort.test(pk.DstPort))
		lower(t.port.testEither(pk.SrcPort, pk.DstPort))
	}
	if t.tcpEst || t.tcpInit {
		switch {
		case pk.Proto != 0 && pk.Proto != ProtoTCP:
			lower(no)
		case pk.TCP == TCPUnknown:
			lower(maybe)
		case t.tcpEst && pk.TCP != TCPEstablished, t.tcpInit && pk.TCP != TCPInitial:
			lower(no)
		}
	}
	if t.Other && res == yes {
		res = maybe
	}
	return res
}

// nonTerminating are the actions of a term that do not end the filter; a
// term with only these accepts.
var nonTerminating = []string{"count", "log", "syslog", "sample", "loss-priority", "forwarding-class", "policer",
	"three-color-policer", "packet-length", "traffic-class", "port-mirror", "service-accounting", "dscp", "prefix-action"}

type action int

const (
	actAccept action = iota
	actDiscard
	actNext
	actUnknown
)

// termAction is what a term does with the packets it matches.
func (t Term) termAction() action {
	acc, dis, next, unk := false, false, false, false
	for _, w := range t.Then {
		f := strings.Fields(w)
		switch {
		case f[0] == "accept":
			acc = true
		case f[0] == "discard" || f[0] == "reject":
			dis = true
		case w == "next term":
			next = true
		case slices.Contains(nonTerminating, f[0]):
		default:
			unk = true
		}
	}
	switch {
	case unk:
		return actUnknown
	case dis:
		return actDiscard
	case acc:
		return actAccept
	case next:
		return actNext
	}
	return actAccept
}

// Hit is a term that accepted, or may have accepted, the packet.
type Hit struct {
	Term string
	// Sure is set when the term certainly matches the packet.
	Sure bool
}

// Verdict is what a filter does with a packet.
type Verdict struct {
	Answer Answer
	// Why says why the answer is not decided (empty when it is).
	Why string
	// Hits are the terms the walk reached that accept the packet or may, in
	// the order of the filter.
	Hits []Hit
	// Aborted is set when the filter could not be walked at all (it is not
	// known, a deactivate line covers it in a way that is not told apart, or
	// its family is not modelled for the packet): Answer is CannotTell and
	// there are no Hits.
	Aborted bool
}

// Eval is what the filter does with packets that have the address in the role
// (a packet from the address for an input filter, to it for an output filter)
// whatever their protocol and ports, and why the answer is not decided when it
// is not.
func (f *Filter) Eval(a netip.Addr, role Role, lists Lists) (Answer, string) {
	v := f.Judge(Packet{Addr: a, Role: role}, lists)
	return v.Answer, v.Why
}

// Judge is what the filter does with the packet. The family of the address
// must be the filter's (a filter of another family is not asked: the caller
// does not ask it); a filter of a family that is not inet, inet6 or any is
// CannotTell and Aborted.
func (f *Filter) Judge(pk Packet, lists Lists) Verdict {
	a := pk.Addr
	abort := func(why string) Verdict { return Verdict{Answer: CannotTell, Why: why, Aborted: true} }
	switch {
	case f == nil:
		return abort("the filter is not known")
	case f.Unsure:
		return abort("a deactivate line covers filter " + f.Name + " in a way that is not told apart here")
	}
	switch f.Family {
	case "inet":
		if !a.Is4() {
			return abort("filter " + f.Name + " is of family inet and the address is not IPv4")
		}
	case "inet6":
		if !a.Is6() || a.Is4In6() {
			return abort("filter " + f.Name + " is of family inet6 and the address is not IPv6")
		}
	case "any":
	default:
		return abort("filter " + f.Name + " is of family " + f.Family + ", which is not modelled")
	}
	var acc, dis bool
	var hits []Hit
	reach := true
	why := ""
	for _, t := range f.Terms {
		if t.Inactive {
			continue
		}
		m := t.matches(pk, lists)
		if m == no {
			continue
		}
		act := t.termAction()
		if t.Unsure {
			// a deactivate line covers part of the term that is not placed:
			// it may match wider and do something else
			m, act = min(m, maybe), actUnknown
			if why == "" {
				why = "a deactivate line covers term " + t.Name + " in a way that is not told apart here"
			}
		}
		if act == actUnknown && why == "" {
			why = "term " + t.Name + " has an action that is not modelled"
		}
		if m == maybe && why == "" {
			why = "term " + t.Name + " may or may not match (a match condition that depends on more than the address)"
		}
		switch act {
		case actAccept:
			acc = true
			hits = append(hits, Hit{t.Name, m == yes})
		case actDiscard:
			dis = true
		case actUnknown:
			acc, dis = true, true
			hits = append(hits, Hit{t.Name, m == yes})
		}
		if m == yes && act != actNext {
			// every packet that gets here ends here
			reach = false
			break
		}
	}
	if reach {
		dis = true
	}
	switch {
	case acc && !dis:
		return Verdict{Answer: Accepted, Hits: hits}
	case dis && !acc:
		return Verdict{Answer: NotAccepted, Hits: hits}
	}
	if why == "" {
		why = "the filter's terms can go either way for this packet"
	}
	return Verdict{Answer: CannotTell, Why: why, Hits: hits}
}

// Lost says whether a change of the lists the filter reads (before and after
// are the verdicts of one filter for one packet) is for the worse: a term
// that accepted the packet, or may have, no longer does, or is no longer
// certain to, and the filter is not certain to accept it now. It is false when
// the packet was certainly not accepted before, when it is certainly accepted
// after, and when nothing changed for it (the entry does not cover the address,
// or another entry still does). The term is the one that lets go of it. An
// aborted verdict says nothing: the caller decides what that means.
func Lost(before, after Verdict) (Hit, bool) {
	if before.Aborted || after.Aborted || before.Answer == NotAccepted || after.Answer == Accepted {
		return Hit{}, false
	}
	for _, h := range before.Hits {
		i := slices.IndexFunc(after.Hits, func(x Hit) bool { return x.Term == h.Term })
		if i < 0 || h.Sure && !after.Hits[i].Sure {
			return h, true
		}
	}
	return Hit{}, false
}

// Kind of an attachment.
const (
	// Loopback: lo0, which filters all the traffic to the routing engine.
	Loopback = "lo0"
	// Management: a management port (me0, fxp0, em0, vme), which filters what
	// enters there.
	Management = "management"
	// Data: any other interface, whose filter also drops the traffic that
	// passes through.
	Data = "data"
	// Other: an attachment that is not an interface unit's, or whose words
	// are not understood.
	Other = "other"
)

// Attachment is where a filter is applied.
type Attachment struct {
	Kind      string
	Interface string
	Unit      string
	// Family is the family of the interface unit's statement.
	Family string
	// Output is set for an output filter (or list), clear for an input one.
	Output bool
	// Shared is set when the unit applies other filters in the same list (an
	// input-list of several, or an input and a list): the answer of one of
	// them is not the unit's.
	Shared bool
	// Stmt is the statement, as recorded.
	Stmt string
}

// Where is the attachment in words, for a reason: "lo0 unit 0 family inet
// input".
func (a Attachment) Where() string {
	if a.Interface == "" {
		return strings.TrimPrefix(a.Stmt, "set ")
	}
	dir := "input"
	if a.Output {
		dir = "output"
	}
	return a.Interface + " unit " + a.Unit + " family " + a.Family + " " + dir
}

var managementPorts = []string{"me0", "fxp0", "fxp1", "em0", "em1", "vme"}

// Attachments are the places the named filter is applied to, from the
// statements outside the firewall hierarchy that name it: an interface unit's
// 'family <f> filter input|output|input-list|output-list <name>', and any other
// statement that names it (reported as Other). A statement a deactivate line
// covers is not one. It is in the order of the statements.
func Attachments(stmts []string, filter string) []Attachment {
	var deacts [][]string
	for _, s := range stmts {
		if v, p := splitStmt(s); v == "deactivate" {
			deacts = append(deacts, p)
		}
	}
	covered := func(p []string) bool {
		return slices.ContainsFunc(deacts, func(d []string) bool { return len(d) <= len(p) && slices.Equal(d, p[:len(d)]) })
	}
	type unitKey struct{ ifd, unit, fam, dir string }
	count := map[unitKey]int{}
	var out []Attachment
	for _, s := range stmts {
		verb, p := splitStmt(s)
		if verb != "set" || len(p) == 0 || p[0] == "firewall" || !slices.Contains(p, filter) || covered(p) {
			continue
		}
		a := Attachment{Kind: Other, Stmt: s}
		if len(p) == 9 && p[0] == "interfaces" && p[2] == "unit" && p[4] == "family" && p[6] == "filter" && p[8] == filter &&
			slices.Contains([]string{"input", "output", "input-list", "output-list"}, p[7]) {
			a.Interface, a.Unit, a.Family = p[1], p[3], p[5]
			a.Output = strings.HasPrefix(p[7], "output")
			switch {
			case p[1] == "lo0":
				a.Kind = Loopback
			case slices.Contains(managementPorts, p[1]):
				a.Kind = Management
			case p[1] == "interface-range":
				a.Kind = Other
			default:
				a.Kind = Data
			}
		}
		out = append(out, a)
	}
	// a unit that applies another filter beside this one in the same
	// direction shares the decision
	for _, s := range stmts {
		verb, p := splitStmt(s)
		if verb != "set" || len(p) != 9 || p[0] != "interfaces" || p[2] != "unit" || p[4] != "family" || p[6] != "filter" || covered(p) {
			continue
		}
		if !slices.Contains([]string{"input", "output", "input-list", "output-list"}, p[7]) {
			continue
		}
		count[unitKey{p[1], p[3], p[5], strings.TrimSuffix(p[7], "-list")}]++
	}
	for i := range out {
		a := &out[i]
		if a.Interface == "" {
			continue
		}
		dir := "input"
		if a.Output {
			dir = "output"
		}
		if count[unitKey{a.Interface, a.Unit, a.Family, dir}] > 1 {
			a.Shared = true
		}
	}
	return out
}

// ProtocolNames are the protocol names Junos prints, by their numbers (a
// copy): the block that states a protocol uses the same table, so the name it
// writes is the one the device prints and the one this package evaluates.
func ProtocolNames() map[string]int { return maps.Clone(protocolNames) }

// PortNames are the port names Junos prints, by their numbers (a copy).
func PortNames() map[string]int { return maps.Clone(portNames) }
