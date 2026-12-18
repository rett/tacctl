// Package filtereval says what a Junos firewall filter does with a packet
// (D337), and whether a change of a filter and of the prefix lists it reads is
// proved harmless for one (D343). It is a pure function of the filter's
// statements, the lists and the packet, and it answers Accepted, NotAccepted or
// CannotTell, never a guess.
//
// What it reads is the filter as 'show configuration | display set' prints
// it: 'firewall family <inet|inet6|any> filter <name> term <term> from|then
// ...' statements (and the older 'firewall filter <name> ...', which is family
// inet), in the order of the device, and the 'deactivate' lines that cover
// them. A packet is its address and the role of the address (source or
// destination), its protocol, its ports and, for tcp, whether it opens a
// connection (tcp-initial) or belongs to one (tcp-established); a part that is
// not given is unknown, and so is the address of the other end, always. A
// condition is yes, no or undecided:
//
//   - Addresses (source, destination or either, literal and by list together):
//     the longest prefix that holds the address decides, with or without
//     'except'. Undecided: a list that is not known or has no entry of the
//     packet's family, the same prefix with and without 'except', an address
//     outside a term that has only 'except' prefixes (Juniper documents the
//     longest match and not what is left there), and the other end, unless a
//     term without 'except' takes every address.
//   - Protocol and next-header, port, source-port and destination-port, each
//     with its '-except' form, as a number, a name as Junos prints it or a
//     range. A port may be known only to be an ephemeral one (Ephemeral).
//   - tcp-established and tcp-initial. Junos does not check the protocol for
//     them, so they are undecided for a packet that is not tcp.
//   - Every other condition (a fragment, a tcp flag, an icmp type) is
//     undecided.
//
// A term without a terminating action accepts, and a filter ends in an
// implicit discard. A term that refers to another filter ('term t filter x') is
// undecided whole. The answer is Accepted only when every way the walk can go
// accepts and NotAccepted only when every way discards.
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

// Ephemeral is a port that is known only to be one a system takes by itself
// for a connection it opens: 1024 or above.
const Ephemeral = -1

// Packet is the traffic asked about. A zero Proto, port or TCP is unknown, and
// a condition on it makes a term a maybe.
type Packet struct {
	// Addr is the address whose role is given.
	Addr netip.Addr
	// Range, when it is set, stands the packet for every address of the
	// prefix (Addr is its first): an address match is decided only when it is
	// the same for all of them. A prefix of length 0 is an address that is
	// not known, only its family.
	Range netip.Prefix
	Role  Role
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

// cond is one address match of a term's from clause.
type cond struct {
	// kind is "source", "destination" or "either".
	kind string
	// prefix is a literal prefix, list the name of a prefix list.
	prefix netip.Prefix
	list   string
	except bool
	// bad is set for an address match whose value is not understood.
	bad bool
}

// rng is a closed range of numbers (a protocol, a port).
type rng struct{ lo, hi int }

// in says whether the number v (0: unknown, Ephemeral: 1024 or above) is in
// one of the ranges.
func in(rs []rng, v int) tri {
	res := no
	for _, r := range rs {
		switch {
		case v == 0, v == Ephemeral && r.lo > 1024 && r.hi >= 1024, v == Ephemeral && r.hi >= 1024 && r.hi < 65535:
			res = max(res, maybe)
		case v == Ephemeral && r.hi >= 1024, v != Ephemeral && v >= r.lo && v <= r.hi:
			return yes
		}
	}
	return res
}

// numCond is the conditions of one kind on a number: the packet's number must
// be in one of pos or, for the '-except' form, in none of neg.
type numCond struct {
	pos, neg []rng
	// unsure is set when a value is not understood, and when both forms are
	// stated.
	unsure bool
}

func (c numCond) empty() bool { return len(c.pos)+len(c.neg) == 0 && !c.unsure }

// test says whether one of the packet's numbers satisfies the conditions (the
// 'port' conditions are asked with both ports).
func (c numCond) test(vs ...int) tri {
	if c.empty() {
		return yes
	}
	if c.unsure || len(c.pos) > 0 && len(c.neg) > 0 {
		return maybe
	}
	res := no
	for _, v := range vs {
		res = max(res, in(append(c.pos, c.neg...), v))
	}
	if len(c.neg) > 0 {
		return yes - res
	}
	return res
}

// Term is one term of a filter.
type Term struct {
	Name string
	// raw and then are the words of the from and then statements, as printed;
	// the conditions below are made from raw.
	raw, then [][]string
	// nested is the filter the term refers to ('term t filter x').
	nested string
	// unsure is set when a statement of the term, or a deactivate line that
	// covers a part of it, is not understood.
	unsure bool
	// inactive is set for a deactivated term.
	inactive bool

	from []cond
	// other is set when the term has a match condition that is not modelled.
	other bool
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

// Words are the words of a statement: a blank ends one, and double or single
// quotes keep a name with a blank together and are dropped. Inside double
// quotes a backslash and the character after it stay together, as the device
// prints them. It is the one tokenizer of everything that reads filters: a
// name that two readers cut differently is a filter neither of them sees.
func Words(s string) []string {
	var out []string
	var b strings.Builder
	in := rune(0)
	has, esc := false, false
	for _, r := range s {
		switch {
		case esc:
			b.WriteRune(r)
			esc = false
		case in == '"' && r == '\\':
			b.WriteRune(r)
			esc = true
		case in != 0:
			if r == in {
				in = 0
			} else {
				b.WriteRune(r)
			}
		case r == '"' || r == '\'':
			in, has = r, true
		case r == ' ' || r == '\t':
			if has || b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
				has = false
			}
		default:
			b.WriteRune(r)
		}
	}
	if has || b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

// splitStmt splits a statement into its verb and words.
func splitStmt(s string) (verb string, words []string) {
	f := Words(s)
	if len(f) < 2 {
		return "", nil
	}
	return f[0], f[1:]
}

// FilterOf is the family and name of a filter statement's path (its words
// after the verb), the words after them, and whether it is one ('firewall
// family F filter N ...', or the older 'firewall filter N ...', family inet).
func FilterOf(p []string) (fam, name string, rest []string, ok bool) {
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
		fam, name, rest, ok := FilterOf(p)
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
			t.raw = append(t.raw, rest[3:])
		case rest[2] == "then" && len(rest) >= 4:
			t.then = append(t.then, rest[3:])
		case rest[2] == "filter" && len(rest) == 4:
			t.nested = rest[3]
		default:
			t.unsure = true
		}
	}
	for _, p := range deacts {
		fam, name, rest, _ := FilterOf(p)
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
					f.Terms[i].inactive = true
				}
			}
		default:
			for i := range f.Terms {
				if f.Terms[i].Name != rest[1] {
					continue
				}
				t := &f.Terms[i]
				part := &t.raw
				if rest[2] == "then" {
					part = &t.then
				}
				j := -1
				if rest[2] == "from" || rest[2] == "then" {
					j = slices.IndexFunc(*part, func(w []string) bool { return len(rest) >= 4 && slices.Equal(w, rest[3:]) })
				}
				if j < 0 {
					t.unsure = true
					continue
				}
				*part = slices.Delete(*part, j, j+1)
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
	if len(t.raw)+len(t.then) == 0 && t.nested == "" {
		// nothing of the term is in force: whether it is still a term, which
		// takes every packet, is not told
		t.unsure = true
	}
	for _, w := range t.raw {
		switch {
		case w[0] == "tcp-established" && len(w) == 1:
			t.tcpEst = true
		case w[0] == "tcp-initial" && len(w) == 1:
			t.tcpInit = true
		default:
			if c, ok := parseCond(w); ok {
				t.from = append(t.from, c)
			} else if !t.parseNum(w) {
				t.other = true
			}
		}
	}
}

// addressKinds are the address matches and the end of the packet each asks.
var addressKinds = map[string]string{
	"source-address": "source", "source-prefix-list": "source",
	"destination-address": "destination", "destination-prefix-list": "destination",
	"address": "either", "prefix-list": "either",
}

// parseCond reads the words after 'from' of one statement; ok is false for a
// condition that is not an address match.
func parseCond(w []string) (c cond, ok bool) {
	if c.kind, ok = addressKinds[w[0]]; !ok {
		return c, false
	}
	if len(w) == 3 && w[2] == "except" {
		w, c.except = w[:2], true
	}
	switch {
	case len(w) != 2:
		c.bad = true
	case takesList(w[0]):
		c.list = w[1]
	default:
		var good bool
		c.prefix, good = parsePrefixWord(w[1])
		c.bad = !good
	}
	return c, true
}

// takesList says whether the word after the keyword is the name of a prefix
// list.
func takesList(key string) bool { return strings.HasSuffix(key, "prefix-list") }

// ListsOf are the prefix lists the words of a statement name.
func ListsOf(words []string) []string {
	var out []string
	for i, w := range words {
		if takesList(w) && i+1 < len(words) && !slices.Contains(out, words[i+1]) {
			out = append(out, words[i+1])
		}
	}
	return out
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
// returns false for any other statement; a value it does not know leaves the
// conditions of its kind undecided.
func (t *Term) parseNum(w []string) bool {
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
	if len(w) != 2 {
		c.unsure = true
		return true
	}
	r, ok := parseRange(w[1], names, max)
	switch {
	case !ok:
		c.unsure = true
	case except:
		c.neg = append(c.neg, r)
	default:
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

// prefixes are the prefixes of the condition that are of the address's family,
// and whether they are all known: a list that has none decides nothing.
func (c cond) prefixes(a netip.Addr, lists Lists) ([]netip.Prefix, bool) {
	if c.bad {
		return nil, false
	}
	if c.list == "" {
		return []netip.Prefix{c.prefix}, true
	}
	l := lists[c.list]
	ps := ofFamily(l.Entries, a.Is4())
	return ps, l.Known && len(ps) > 0
}

func ofFamily(ps []netip.Prefix, v4 bool) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ps {
		if p.Addr().Is4() == v4 {
			out = append(out, p)
		}
	}
	return out
}

// address says whether the address conditions of one kind hold for the packet.
func (t *Term) address(kind string, pk Packet, lists Lists) tri {
	// the longest prefix with the known address, without and with 'except'
	in, out := -1, -1
	var stated, positive, except, all, unknown, split bool
	for _, c := range t.from {
		if c.kind != kind {
			continue
		}
		stated = true
		positive, except = positive || !c.except, except || c.except
		ps, known := c.prefixes(pk.Addr, lists)
		unknown = unknown || !known
		for _, p := range ps {
			all = all || p.Bits() == 0 && !c.except && p.Addr().Is4() == pk.Addr.Is4()
			holds := p.Contains(pk.Addr)
			if pk.Range.IsValid() {
				// a prefix that holds a part of the range only splits it
				holds = p.Bits() <= pk.Range.Bits() && p.Contains(pk.Range.Addr())
				split = split || !holds && p.Overlaps(pk.Range)
			}
			switch {
			case !holds:
			case c.except:
				out = max(out, p.Bits())
			default:
				in = max(in, p.Bits())
			}
		}
	}
	otherEnd := kind == "source" && pk.Role != Source || kind == "destination" && pk.Role != Destination
	switch {
	case !stated:
		return yes
	case !except && (all || in >= 0 && !otherEnd):
		return yes // one prefix is enough, whatever the others are
	case split, unknown, otherEnd, kind == "either":
		return maybe
	case in > out:
		return yes
	case out > in:
		return no
	case in >= 0, !positive:
		return maybe
	}
	return no
}

// matches says whether the term matches the packet.
func (t *Term) matches(pk Packet, lists Lists) tri {
	if t.unsure || t.nested != "" {
		return maybe
	}
	res := min(t.address("source", pk, lists), t.address("destination", pk, lists), t.address("either", pk, lists),
		t.proto.test(pk.Proto), t.srcPort.test(pk.SrcPort), t.dstPort.test(pk.DstPort), t.port.test(pk.SrcPort, pk.DstPort))
	if t.tcpEst || t.tcpInit {
		switch {
		case pk.Proto != ProtoTCP || pk.TCP == TCPUnknown:
			res = min(res, maybe)
		case t.tcpEst && pk.TCP != TCPEstablished, t.tcpInit && pk.TCP != TCPInitial:
			return no
		}
	}
	if t.other {
		res = min(res, maybe)
	}
	return res
}

// nonTerminating are the actions of a term that do not end the filter; a
// term with only these accepts.
var nonTerminating = []string{"count", "log", "syslog", "sample", "loss-priority", "forwarding-class", "policer",
	"three-color-policer", "packet-length", "traffic-class", "port-mirror", "service-accounting", "dscp", "prefix-action"}

// limiting are those of them that may drop a packet the term accepts.
var limiting = []string{"policer", "three-color-policer", "prefix-action"}

type action int

const (
	actAccept action = iota
	actDiscard
	actNext
	actUnknown
)

// action is what a term does with the packets it matches: unknown when it has
// two terminating actions, or one that is not modelled.
func (t *Term) action() action {
	act, ends := actAccept, 0
	for _, w := range t.then {
		switch {
		case slices.Contains(nonTerminating, w[0]):
			continue
		case w[0] == "accept" && len(w) == 1:
		case w[0] == "discard", w[0] == "reject":
			act = actDiscard
		case len(w) == 2 && w[0] == "next" && w[1] == "term":
			act = actNext
		default:
			return actUnknown
		}
		ends++
	}
	if ends > 1 || t.unsure || t.nested != "" {
		return actUnknown
	}
	return act
}

// limits are the policers the term sends its packets through.
func (t *Term) limits() []string {
	var out []string
	for _, w := range t.then {
		if slices.Contains(limiting, w[0]) {
			out = append(out, strings.Join(w, "\x00"))
		}
	}
	slices.Sort(out)
	return out
}

// Verdict is what a filter does with a packet.
type Verdict struct {
	Answer Answer
	// Why says why the answer is not decided (empty when it is).
	Why string
	// Term is the term that accepts the packet, or the first that may.
	Term string
	// limited are the terms with a policer the packet goes through, and how
	// surely.
	limited map[string]tri
}

// covers reports whether a filter of the family sees packets of the address,
// and whether the family is one that is modelled.
func covers(family string, a netip.Addr) (sees, modelled bool) {
	switch family {
	case "inet":
		return a.Is4(), true
	case "inet6":
		return a.Is6() && !a.Is4In6(), true
	case "any":
		return true, true
	}
	return false, false
}

// Modelled reports whether the filters of the family are evaluated.
func Modelled(family string) bool {
	_, ok := covers(family, netip.Addr{})
	return ok
}

// Sees reports whether a filter of the family sees packets of the address.
func Sees(family string, a netip.Addr) bool {
	sees, _ := covers(family, a)
	return sees
}

// Judge is what the filter does with the packet. A filter that is not known or
// not placed, of a family that is not modelled or is not the packet's, is
// CannotTell.
func (f *Filter) Judge(pk Packet, lists Lists) Verdict {
	switch {
	case f == nil:
		return Verdict{Why: "the filter is not known"}
	case f.Unsure:
		return Verdict{Why: "a deactivate line covers filter " + f.Name + " in a way that is not told apart here"}
	case !Modelled(f.Family):
		return Verdict{Why: "filter " + f.Name + " is of family " + f.Family + ", which is not modelled"}
	case !Sees(f.Family, pk.Addr):
		return Verdict{Why: "filter " + f.Name + " is of family " + f.Family + " and the address is not"}
	}
	v := Verdict{limited: map[string]tri{}}
	doubt := func(why string) {
		if v.Why == "" {
			v.Why = why
		}
	}
	// accepts and discards are whether a way through the terms does
	accepts, discards, sure, open := false, false, false, true
	for i := range f.Terms {
		t := &f.Terms[i]
		if t.inactive {
			continue
		}
		m := t.matches(pk, lists)
		if m == no {
			continue
		}
		act := t.action()
		switch {
		case t.unsure:
			doubt("a deactivate line covers term " + t.Name + " in a way that is not told apart here, or a statement of it is not read")
		case t.nested != "":
			doubt("term " + t.Name + " refers to the filter " + t.nested + ", which is not followed")
		case act == actUnknown:
			doubt("term " + t.Name + " has an action that is not modelled")
		case m == maybe:
			doubt("term " + t.Name + " may or may not match (a match condition that depends on more than tacctl knows of the packet)")
		}
		if act != actDiscard && len(t.limits()) > 0 {
			v.limited[t.Name+"\x00"+strings.Join(t.limits(), "\x00")] = m
		}
		if act == actAccept || act == actUnknown {
			accepts = true
			if certain := m == yes && act == actAccept; v.Term == "" || certain && !sure {
				v.Term, sure = t.Name, certain
			}
		}
		if act == actDiscard || act == actUnknown {
			discards = true
		}
		if m == yes && act != actNext {
			open = false // every packet that gets here ends here
			break
		}
	}
	switch discards = discards || open; {
	case accepts && !discards:
		v.Answer, v.Why = Accepted, ""
	case !accepts:
		v.Answer, v.Why = NotAccepted, ""
	case v.Why == "":
		v.Why = "the filter's terms can go either way for this packet"
	}
	return v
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
	// Hidden: the places the login that read the device was not shown; Stmt
	// says which.
	Hidden = "hidden"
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
	// Both is set when the statement does not say the direction.
	Both bool
	// Nested is the filter of the place, when this one is applied by a term
	// of it ('term t filter x') or of a filter nested in it.
	Nested string
	// Stmt is the statement, as recorded.
	Stmt string
}

// Outputs are the directions the filter is to be judged in (true: output).
func (a Attachment) Outputs() []bool {
	if a.Both {
		return []bool{false, true}
	}
	return []bool{a.Output}
}

// Alone says whether the filter alone decides what passes there.
func (a Attachment) Alone() bool {
	return a.Interface != "" && a.Kind != Other && a.Kind != Hidden && !a.Shared && !a.Both && a.Nested == ""
}

// Where is the attachment in words, for a reason: "lo0 unit 0 family inet
// input".
func (a Attachment) Where() string {
	var s string
	switch dir := "input"; {
	case a.Kind == Hidden:
		s = a.Stmt
	case a.Interface == "":
		s = "a statement tacctl does not read as an application ('" + strings.TrimPrefix(a.Stmt, "set ") + "')"
	default:
		if a.Output {
			dir = "output"
		}
		s = a.Interface + " unit " + a.Unit + " family " + a.Family + " " + dir
	}
	if a.Nested != "" {
		s += ", nested in the filter " + a.Nested
	}
	return s
}

// Direction reads a word that applies a filter: whether it says output, and
// whether it says a direction at all.
func Direction(word string) (output, known bool) {
	switch word {
	case "input", "input-list":
		return false, true
	case "output", "output-list":
		return true, true
	}
	return false, false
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
	type unitKey struct {
		ifd, unit, fam string
		output         bool
	}
	// unit is the interface unit and direction a statement applies a filter to
	unit := func(p []string) (unitKey, bool) {
		if len(p) != 9 || p[0] != "interfaces" || p[2] != "unit" || p[4] != "family" || p[6] != "filter" {
			return unitKey{}, false
		}
		out, ok := Direction(p[7])
		return unitKey{p[1], p[3], p[5], out}, ok
	}
	count := map[unitKey]int{}
	var out []Attachment
	for _, s := range stmts {
		verb, p := splitStmt(s)
		if verb != "set" || len(p) == 0 || p[0] == "firewall" || covered(p) {
			continue
		}
		u, ok := unit(p)
		if ok {
			count[u]++
		}
		// the name as a word after the first; of a unit's statement, the last
		a := Attachment{Kind: Other, Stmt: s, Both: true}
		named := false
		for i := 1; i < len(p); i++ {
			if p[i] != filter || ok && i != 8 {
				continue
			}
			named = true
			if output, known := Direction(p[i-1]); known {
				a.Output, a.Both = output, false
			}
		}
		if !named {
			continue
		}
		if ok {
			a.Interface, a.Unit, a.Family = u.ifd, u.unit, u.fam
			switch {
			case p[1] == "lo0":
				a.Kind = Loopback
			case slices.Contains(managementPorts, p[1]):
				a.Kind = Management
			default:
				a.Kind = Data
			}
		}
		out = append(out, a)
	}
	// a unit that applies another filter beside this one in the same
	// direction shares the decision
	for i := range out {
		a := &out[i]
		a.Shared = a.Interface != "" && count[unitKey{a.Interface, a.Unit, a.Family, a.Output}] > 1
	}
	return out
}

// ProtocolNames are the protocol names Junos prints, by their numbers (a
// copy): the block that states a protocol uses the same table, so the name it
// writes is the one the device prints and the one this package evaluates.
func ProtocolNames() map[string]int { return maps.Clone(protocolNames) }

// PortNames are the port names Junos prints, by their numbers (a copy).
func PortNames() map[string]int { return maps.Clone(portNames) }
