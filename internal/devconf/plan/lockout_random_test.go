package plan

// The rule of the lock-out guard (D342) against an evaluator that shares
// nothing with it: random filters (except, destination conditions, next term,
// ports, tcp flags, lists), applied alone, in an input-list, nested in another
// filter and on an output, with random changes of terms and lists. No plan
// may lose a packet that must keep passing, and a change that can only widen
// what a filter accepts is always typed.

import (
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/blocks"
	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devices"
)

// rfPacket is a whole packet: nothing of it is unknown.
type rfPacket struct {
	src, dst             netip.Addr
	proto                int
	sport, dport         int
	established, initial bool
}

// rfConfig is a configuration as the reference evaluator reads it, with what
// Juniper's documentation leaves open decided one way or the other.
type rfConfig struct {
	terms map[string][]string // filter -> its terms, in order
	from  map[string][]string // filter/term -> conditions
	then  map[string][]string
	lists map[string][]netip.Prefix
	// tie: the same prefix with and without 'except' matches, and a term whose
	// every statement is deactivated is one (it accepts). outside: an address
	// outside a term of only 'except' prefixes matches.
	tie, outside bool
}

func rfRead(stmts []string, tie, outside bool) *rfConfig {
	c := &rfConfig{terms: map[string][]string{}, from: map[string][]string{}, then: map[string][]string{}, lists: map[string][]netip.Prefix{}, tie: tie, outside: outside}
	var off []string
	for _, s := range stmts {
		if d, ok := strings.CutPrefix(s, "deactivate "); ok {
			off = append(off, "set "+d+" ")
		}
	}
	covered := func(s string) bool {
		return slices.ContainsFunc(off, func(d string) bool { return strings.HasPrefix(s+" ", d) })
	}
	for _, s := range stmts {
		bare := covered(s)
		if i := strings.Index(s, " term "); bare && tie && i > 0 {
			// the term is there, unless it is deactivated itself
			bare = covered(strings.Join(strings.Fields(s)[:len(strings.Fields(s[:i]))+2], " "))
			s = strings.Join(strings.Fields(s)[:len(strings.Fields(s[:i]))+2], " ")
		}
		if strings.HasPrefix(s, "deactivate ") || bare {
			continue
		}
		// the older form is of family inet
		w := strings.Fields(strings.Replace(s, "set firewall filter ", "set firewall family inet filter ", 1))
		switch {
		case len(w) == 5 && w[1] == "policy-options":
			c.lists[w[3]] = append(c.lists[w[3]], netip.MustParsePrefix(w[4]))
		case len(w) >= 8 && w[1] == "firewall" && w[6] == "term":
			k := w[5] + "/" + w[7]
			if !slices.Contains(c.terms[w[5]], w[7]) {
				c.terms[w[5]] = append(c.terms[w[5]], w[7])
			}
			switch {
			case len(w) == 8:
			case w[8] == "from":
				c.from[k] = append(c.from[k], strings.Join(w[9:], " "))
			default:
				c.then[k] = append(c.then[k], strings.Join(w[8:], " "))
			}
		}
	}
	return c
}

// addr is the longest match of the conditions for one address.
func (c *rfConfig) addr(conds []string, a netip.Addr) bool {
	best, match, plain := -1, false, false
	for _, s := range conds {
		w := strings.Fields(s)
		except := len(w) == 3
		plain = plain || !except
		ps := c.lists[w[1]]
		if !strings.HasSuffix(w[0], "prefix-list") {
			ps = []netip.Prefix{netip.MustParsePrefix(w[1])}
		}
		for _, p := range ps {
			switch {
			case !p.Contains(a) || p.Bits() < best:
			case p.Bits() > best:
				best, match = p.Bits(), !except
			case match == except:
				match = c.tie
			}
		}
	}
	if best < 0 {
		return !plain && c.outside
	}
	return match
}

var rfNumbers = map[string]int{"tcp": 6, "udp": 17, "ssh": 22, "snmp": 161, "tacacs": 49, "radius": 1812}

func rfNumber(conds []string, vs ...int) bool {
	for _, s := range conds {
		w := strings.Fields(s)
		lo, hi, isRange := strings.Cut(w[1], "-")
		a, ok := rfNumbers[lo]
		if !ok {
			a, _ = strconv.Atoi(lo)
		}
		b := a
		if isRange {
			b, _ = strconv.Atoi(hi)
		}
		for _, v := range vs {
			if v >= a && v <= b {
				return true
			}
		}
	}
	return false
}

func (c *rfConfig) matches(key string, p rfPacket) bool {
	by := map[string][]string{}
	for _, s := range c.from[key] {
		kind := strings.Fields(s)[0]
		kind = strings.Replace(kind, "prefix-list", "address", 1)
		by[kind] = append(by[kind], s)
	}
	for kind, conds := range by {
		ok := false
		switch kind {
		case "source-address":
			ok = c.addr(conds, p.src)
		case "destination-address":
			ok = c.addr(conds, p.dst)
		case "address":
			ok = c.addr(conds, p.src) || c.addr(conds, p.dst)
		case "protocol":
			ok = rfNumber(conds, p.proto)
		case "protocol-except":
			ok = !rfNumber(conds, p.proto)
		case "source-port":
			ok = rfNumber(conds, p.sport)
		case "destination-port":
			ok = rfNumber(conds, p.dport)
		case "destination-port-except":
			ok = !rfNumber(conds, p.dport)
		case "port":
			ok = rfNumber(conds, p.sport, p.dport)
		case "tcp-established":
			ok = p.established
		case "tcp-initial":
			ok = p.initial
		default:
			panic(kind)
		}
		if !ok {
			return false
		}
	}
	return true
}

// walk is what a filter does with the packet: "accept", "discard", or "" when
// no term ended it.
func (c *rfConfig) walk(filter string, p rfPacket, depth int) string {
	for _, tm := range c.terms[filter] {
		if depth > 5 || !c.matches(filter+"/"+tm, p) {
			continue
		}
		end := "accept"
		for _, a := range c.then[filter+"/"+tm] {
			switch {
			case strings.HasPrefix(a, "filter "):
				end = c.walk(strings.TrimPrefix(a, "filter "), p, depth+1)
			case a == "then next term":
				end = ""
			case a == "then discard" || strings.HasPrefix(a, "then reject"):
				end = "discard"
			}
		}
		if end != "" {
			return end
		}
	}
	return ""
}

// passes says whether the filters applied together let the packet through.
func (c *rfConfig) passes(filters []string, p rfPacket) bool {
	for _, f := range filters {
		if end := c.walk(f, p, 0); end != "" {
			return end == "accept"
		}
	}
	return false
}

// rfGen makes random terms.
type rfGen struct{ *rand.Rand }

func (g rfGen) of(ss ...string) string { return ss[g.Intn(len(ss))] }

func (g rfGen) term(filter, name string, acts ...string) string {
	pre := "set firewall family inet filter " + filter + " term " + name + " "
	out := ""
	for k := g.Intn(4); k > 0; k-- {
		var c string
		switch g.Intn(9) {
		case 0, 1:
			c = g.of("source-address ", "source-address ", "destination-address ", "address ") +
				g.of("198.51.100.0/24", "198.51.100.7/32", "198.0.0.0/8", "203.0.113.0/24", "192.0.2.0/24", "192.0.2.10/32", "192.0.2.30/32", "0.0.0.0/0") + g.of("", "", " except")
		case 2, 3:
			c = g.of("source-prefix-list ", "source-prefix-list ", "destination-prefix-list ", "prefix-list ") + g.of("l1", "l2", "l3") + g.of("", "", " except")
		case 4, 5:
			c = g.of("protocol tcp", "protocol tcp", "protocol udp", "protocol-except udp")
		case 6:
			c = g.of("destination-port ssh", "destination-port snmp", "destination-port 1024-65535", "destination-port 40000-50000", "destination-port-except ssh")
		case 7:
			c = g.of("source-port tacacs", "source-port ssh", "source-port radius", "port ssh", "port tacacs", "source-port 1024-65535")
		case 8:
			c = g.of("tcp-established", "tcp-initial")
		}
		if !strings.Contains(out, " from "+c+"\n") {
			out += pre + "from " + c + "\n"
		}
	}
	return out + pre + "then " + g.of(acts...) + "\n"
}

// twist writes fb in the older form, or deactivates a statement, a term or a
// list, now and then.
func (g rfGen) twist(device string) string {
	if g.Intn(6) == 0 {
		device = strings.ReplaceAll(device, "set firewall family inet filter fb ", "set firewall filter fb ")
	}
	if g.Intn(4) == 0 {
		var can []string
		for _, l := range strings.Split(device, "\n") {
			if w := strings.Fields(l); strings.Contains(l, " term ") || strings.Contains(l, " prefix-list ") {
				can = append(can, strings.Join(w[1:], " "))
				if i := slices.Index(w, "term"); i > 0 {
					can = append(can, strings.Join(w[1:i+2], " "))
				}
			}
		}
		device += "deactivate " + g.of(can...) + "\n"
	}
	return device
}

// lists makes the prefix lists of a device.
func (g rfGen) lists() string {
	out := ""
	for _, l := range []string{"l1", "l2", "l3"} {
		for _, p := range g.Perm(len(rfEntries))[:1+g.Intn(3)] {
			out += "set policy-options prefix-list " + l + " " + rfEntries[p] + "\n"
		}
	}
	return out
}

var rfEntries = []string{"198.51.100.0/24", "198.51.100.7/32", "203.0.113.0/24", "192.0.2.0/24", "192.0.2.10/32", "192.0.2.30/32", "192.0.2.31/32", "10.0.0.0/8"}

var rfPlaces = []struct {
	stmts, filters string
	output         bool
}{
	{"set interfaces lo0 unit 0 family inet filter input fa\n", "fa", false},
	{"set interfaces lo0 unit 0 family inet filter output fa\n", "fa", true},
	{"set interfaces lo0 unit 0 family inet filter input-list fb\nset interfaces lo0 unit 0 family inet filter input-list fa\n", "fb fa", false},
	{"set interfaces me0 unit 0 family inet filter input-list fa\nset interfaces me0 unit 0 family inet filter input-list fb\n", "fa fb", false},
	{"set interfaces lo0 unit 0 family inet filter input outer\nset firewall family inet filter outer term s1 filter fb\nset firewall family inet filter outer term s2 filter fa\n" +
		"set firewall family inet filter outer term last from source-address 198.51.100.7/32\nset firewall family inet filter outer term last then accept\n", "outer", false},
	{"set interfaces lo0 unit 0 family inet filter input outer\nset firewall family inet filter outer term s1 filter mid\n" +
		"set firewall family inet filter mid term m filter fa\nset firewall family inet filter mid term n filter fb\n", "outer", false},
}

const (
	rfLogin  = "198.51.100.7"
	rfDevice = "192.0.2.10"
	rfServer = "192.0.2.30" // the rendering's tacplus server
	rfOwn    = "192.0.2.31" // a radius server only the device has
)

// rfPackets are whole packets of every flow that must keep passing in the
// direction, with the parts tacctl does not know taking several values.
func rfPackets(output bool) []rfPacket {
	var out []rfPacket
	for _, own := range []string{rfDevice, "203.0.113.200"} {
		me := netip.MustParseAddr(own)
		for _, eph := range []int{1024, 1812, 45000, 65535} {
			add := func(peer string, proto, peerPort, myPort int, opens bool) {
				a := netip.MustParseAddr(peer)
				p := rfPacket{src: a, dst: me, proto: proto, sport: peerPort, dport: myPort}
				if output {
					p = rfPacket{src: me, dst: a, proto: proto, sport: myPort, dport: peerPort}
				}
				if proto == 17 {
					// the bits where tcp has its flags are anything
					for _, e := range []bool{false, true} {
						p.established, p.initial = e, !e
						out = append(out, p)
					}
					p.established, p.initial = false, false
					out = append(out, p)
					return
				}
				p.established = true
				out = append(out, p)
				if opens {
					p.established, p.initial = false, true
					out = append(out, p)
				}
			}
			add(rfLogin, 6, eph, 22, !output)
			add(rfServer, 6, 49, eph, output)
			add(rfOwn, 17, 1812, eph, false)
			add(rfOwn, 17, 1813, eph, false)
		}
	}
	return out
}

// rfSections is the rendering: the firewall block, the list entries and the
// removals, and the authentication server. ok is false for a block the check
// refuses.
func rfSections(block string, adds []string, rms []devices.Removal) (secs []devices.Section, ok bool) {
	secs = []devices.Section{aaaRendering(rfServer)}
	if len(adds)+len(rms) > 0 {
		secs = append(secs, poRendering(adds, rms...))
	}
	if block == "" {
		return secs, true
	}
	b, fs := blocks.LintFirewall(block, blocks.LayerScope)
	if blocks.HasErrors(fs) {
		return nil, false
	}
	st := blocks.FirewallStatements(b)
	s := devices.Section{Name: devconf.SectionFirewall, Lines: st, Secret: make([]bool, len(st)), Block: allTrue(len(st))}
	for _, in := range blocks.FirewallInserts(b) {
		s.Inserts = append(s.Inserts, devices.Insert(in))
	}
	return append(secs, s), true
}

func rfPlan(t *testing.T, device string, secs []devices.Section) Delta {
	t.Helper()
	return absPlan(t, "set system radius-server "+rfOwn+" timeout 3\n"+device, Options{From: rfLogin, Apply: true}, secs...)
}

func rfTyped(d Delta) int { return len(lines(d, "firewall")) + len(lines(d, "policy-options")) }

func TestRandomPlansNeverLoseAFlow(t *testing.T) { randomPlans(t, 342, 1500) }

func randomPlans(t *testing.T, seed int64, rounds int) {
	g := rfGen{rand.New(rand.NewSource(seed))}
	typed, held, narrowed := 0, 0, 0
	for n := range rounds {
		at := rfPlaces[g.Intn(len(rfPlaces))]
		acts := []string{"accept", "accept", "discard", "next term", "reject", "count c"}
		device := g.lists() + at.stmts
		for _, f := range []string{"fa", "fb"} {
			for _, tm := range []string{"a", "b", "c"}[:1+g.Intn(3)] {
				device += g.term(f, tm, acts...)
			}
		}
		device = g.twist(device)
		// the change: a new term, a changed one, entries added and removed
		block := ""
		if g.Intn(3) > 0 {
			f := g.of("fa", "fb")
			block += g.term(f, "n1", acts...) + "insert firewall family inet filter " + f + " term n1 before term a\n"
		}
		if g.Intn(3) == 0 {
			block += g.term(g.of("fa", "fb"), "a", acts...)
		}
		var adds []string
		var rms []devices.Removal
		for range g.Intn(3) {
			e, l := g.of(rfEntries...), g.of("l1", "l2", "l3")
			if has := strings.Contains(device, "prefix-list "+l+" "+e+"\n"); has && g.Intn(2) == 0 {
				rms = append(rms, poRemoval(l, e))
			} else if !has {
				adds = append(adds, l+" "+e)
			}
		}
		secs, ok := rfSections(block, adds, rms)
		if !ok || len(secs) == 1 {
			continue
		}
		d := rfPlan(t, device, secs)
		if len(d.Withheld) > 0 {
			held++
		}
		if rfTyped(d) == 0 {
			continue
		}
		typed++
		after := ParseJunos(absBase + device)
		if err := after.Apply(d.Lines); err != nil {
			t.Fatalf("round %d: %v", n, err)
		}
		was, is := ParseJunos(absBase+device).Statements(), after.Statements()
		for _, open := range []int{0, 1, 2, 3} {
			b, a := rfRead(was, open&1 != 0, open&2 != 0), rfRead(is, open&1 != 0, open&2 != 0)
			for _, p := range rfPackets(at.output) {
				wasOK, isOK := b.passes(strings.Fields(at.filters), p), a.passes(strings.Fields(at.filters), p)
				if !wasOK && isOK {
					narrowed++
				}
				if wasOK && !isOK {
					t.Fatalf("round %d: the plan loses %+v (reading %d)\ndevice:\n%s\ntyped:\n%s", n, p, open, device, strings.Join(typedLines(d), "\n"))
				}
			}
		}
	}
	// the test says something only when plans are typed and plans are held
	if typed < rounds/5 || held < rounds/10 || narrowed == 0 {
		t.Errorf("%d plans typed something, %d held something back, %d packets gained", typed, held, narrowed)
	}
	t.Logf("%d plans typed something, %d held something back, none lost a packet", typed, held)
}

// New terms that accept, entries added to lists only accepting terms read,
// entries taken from lists only discarding terms read: typed whatever else the
// filters say and wherever they are applied, and whoever logs in.
func TestRandomPlansTypeWhatOnlyWidens(t *testing.T) {
	g := rfGen{rand.New(rand.NewSource(1))}
	for n := range 300 {
		at := rfPlaces[g.Intn(len(rfPlaces))]
		device := "set policy-options prefix-list ok 203.0.113.0/24\nset policy-options prefix-list bad 203.0.113.0/24\nset policy-options prefix-list bad 198.51.100.0/24\n" + g.lists() + at.stmts
		for _, f := range []string{"fa", "fb"} {
			for _, tm := range []string{"a", "b"} {
				device += g.term(f, tm, "accept", "discard", "next term", "reject", "routing-instance x")
			}
			pre := "set firewall family inet filter " + f + " term "
			device += pre + "ok from " + g.of("source", "destination") + "-prefix-list ok\n" + pre + "ok from tcp-flags syn\n" + pre + "ok then accept\n" +
				pre + "bad from " + g.of("source", "destination") + "-prefix-list bad\n" + pre + "bad then " + g.of("discard", "reject") + "\n"
		}
		f := g.of("fa", "fb")
		block := g.term(f, "n1", "accept") + "insert firewall family inet filter " + f + " term n1 " + g.of("before term a", "after term bad", "before term ok") + "\n"
		secs, ok := rfSections(block, []string{"ok " + g.of("198.51.100.7/32", "10.0.0.0/8")}, []devices.Removal{poRemoval("bad", g.of("203.0.113.0/24", "198.51.100.0/24"))})
		if !ok {
			t.Fatalf("round %d: the block is refused:\n%s", n, block)
		}
		for _, from := range []string{rfLogin, ""} {
			d := absPlan(t, device, Options{From: from, Apply: true}, secs...)
			want := strings.Count(block, "\n") + 2
			if rfTyped(d) != want || len(d.Withheld) > 0 {
				t.Fatalf("round %d, from %q: typed %d of %d, withheld %q\ndevice:\n%s\nblock:\n%s", n, from, rfTyped(d), want, d.Withheld, device, block)
			}
		}
	}
}

// The reference evaluator reads the cases the rule was corrected for as
// Juniper documents them.
func TestTheReferenceEvaluator(t *testing.T) {
	c := rfRead([]string{
		"set policy-options prefix-list host 198.51.100.7/32",
		"set firewall family inet filter fa term a from source-address 198.51.100.0/24 except",
		"set firewall family inet filter fa term a from source-prefix-list host",
		"set firewall family inet filter fa term a then accept",
		"set firewall family inet filter outer term s filter fa",
		"set firewall family inet filter outer term r then discard",
	}, false, false)
	for src, want := range map[string]bool{"198.51.100.7": true, "198.51.100.8": false, "203.0.113.1": false} {
		p := rfPacket{src: netip.MustParseAddr(src), dst: netip.MustParseAddr(rfDevice), proto: 6, sport: 45000, dport: 22, established: true}
		for _, f := range [][]string{{"fa"}, {"outer"}, {"none", "fa"}} {
			if got := c.passes(f, p); got != want {
				t.Errorf("%s through %v: %v, want %v", src, fmt.Sprint(f), got, want)
			}
		}
	}
}
