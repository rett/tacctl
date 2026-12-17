package plan

// The entries a block requires to be absent (D337: 'absent policy-options
// prefix-list <name> <prefix>' and 'absent snmp community <string> clients
// <prefix>'): the one place a plan of these two sections deletes.
//
// The plan deletes exactly the named entry, on each device that has it, and
// only when nothing it can tell says the delete could lock anybody out or
// leave a statement of the device pointing at nothing. Where it cannot be
// sure it types nothing: the entry is named with the reason, and the reason is
// a warning too, so the review shows it. The rules, in the order they are
// held:
//
//   - the login's class must see the hierarchy, the read must not be in doubt,
//     and the record must have been made with the line in force (the lists it
//     looked for the uses of, the removals it labelled), else the plan says to
//     pull;
//   - an entry that is deactivated (or whose list or hierarchy is), that a
//     configuration group supplies, or that a masked login cannot see is
//     named and left alone;
//   - a prefix list that a statement of the configuration uses (or may: a
//     statement that has its name as a word) is never left without an entry,
//     and a removal never takes a firewall filter that is attached somewhere
//     away from a term that let through the traffic that must keep passing:
//     the person's login (tcp to ssh, and to NETCONF's port where it is used)
//     from the address tacctl reaches the device from, and the answers of the
//     authentication servers (tacplus tcp from port 49, radius udp from its
//     ports); an output filter is asked the mirror image. The reasoning is
//     devconf/filtereval, over the statements the pull recorded (nothing is a
//     special name), and it refuses whenever the removal changes what the
//     filter does with one of those packets for the worse and the filter is
//     not certain to accept it afterwards, a unit that applies other filters
//     beside it or a statement that may apply the filter included. Without
//     the address the person comes from a plan only warns; the plan of an
//     apply, which has the address of its connection, does not type the
//     removal;
//   - a community is never left without a permit client when it had one (it
//     would answer every address), unless it names a client list that holds an
//     address in force once the plan is typed: that is judged last, over the
//     lines every guard left (settleLastClients).
//
// A device that does not have the entry has nothing to do. The deletes come
// after every set of the section, and each is marked (Line.Removal).

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/filtereval"
	"github.com/rett/tacctl/internal/devices"
)

// remItem is one removal of a section's rendering and what the plan found of
// it on the device.
type remItem struct {
	rm devices.Removal
	// path is the statement as the comparison has it: a community's string
	// is its label.
	path []string
	// entry is the device's statement, when it has it (live, not deactivated).
	entry *jl
	// why is the reason it is not typed ("" when it is).
	why string
}

func (r *remItem) shown() string { return joinTokens(r.path) }

func (r *remItem) isPolicy() bool { return len(r.path) > 0 && r.path[0] == "policy-options" }

// list is the prefix list of a policy-options removal, label the community of
// an snmp one.
func (r *remItem) list() string { return r.path[2] }

func (r *remItem) prefix() string {
	if r.isPolicy() {
		return r.path[3]
	}
	return r.path[4]
}

// removalOut is what the removals of a section give the section's output.
type removalOut struct {
	lines    []Line
	warnings []string
	withheld []string
	held     []Held
}

// removalHeldPrefix starts the Delta.Withheld entry of a removal that is not
// typed: the reason and the statement (a community's string as its label)
// follow.
const removalHeldPrefix = "removal not typed ("

// HeldRemovals are the removals of the block the plan does not type on this
// device, each with its reason, for the lines of a plan or an apply that has
// nothing else to say.
func (d Delta) HeldRemovals() []string {
	var out []string
	for _, w := range d.Withheld {
		if strings.HasPrefix(w, removalHeldPrefix) {
			out = append(out, w)
		}
	}
	return out
}

// requiredKey is the key of the reason a required-absent statement is not
// typed.
func requiredKey(section, stem string) string { return section + "|" + stem }

// junosRemovals plans the removals of a section: policy-options or snmp.
// sets are the lines the section types before them.
func (p *planner) junosRemovals(name string, exp devices.Section, r devconf.SectionResult, live []jl, sets []Line) removalOut {
	var out removalOut
	if len(exp.Removals) == 0 || name != devconf.SectionPolicyOptions && name != devconf.SectionSNMP {
		return out
	}
	var items []*remItem
	for _, rm := range exp.Removals {
		it := &remItem{rm: rm}
		if rm.Secret {
			stem, ok := devconf.RemovalStem(exp, rm)
			if !ok {
				it.path = slices.Clone(rm.Words)
				if len(it.path) > 2 {
					it.path[2] = "<secret>"
				}
				it.why = "the community string cannot be labelled for the comparison: pull the device again"
			} else {
				it.path = splitTokens(stem)
			}
		} else {
			it.path = slices.Clone(rm.Words)
		}
		items = append(items, it)
	}
	held := p.recorded(name)
	for _, it := range items {
		it.entry = removalEntry(live, it)
		if it.why == "" {
			it.why = p.removalBlocked(name, it, r, held)
		}
	}
	if name == devconf.SectionPolicyOptions {
		p.guardPolicy(items, r, held, sets, &out)
	} else {
		p.guardSNMP(items, live, held, sets, &out)
	}
	for _, it := range items {
		switch {
		case it.why != "":
			out.withheld = append(out.withheld, removalHeldPrefix+it.why+"): "+it.shown())
			subject := snmpHeldSubject
			if it.isPolicy() {
				subject = listSubject(it.list())
			}
			out.held = addHeld(out.held, subject, it.why, "delete "+it.shown())
			out.warnings = append(out.warnings, "not removed: '"+it.shown()+"' is required absent by the block, and "+it.why)
			if p.removalWhy == nil {
				p.removalWhy = map[string]string{}
			}
			if it.entry != nil {
				p.removalWhy[requiredKey(name, it.entry.stem)] = it.why
			}
			for _, x := range live {
				if x.required && x.deact && slices.Equal(x.path, it.path) {
					p.removalWhy[requiredKey(name, x.stem)] = it.why
				}
			}
		case it.entry != nil:
			out.lines = append(out.lines, p.removalLine(name, it))
			if !it.isPolicy() && len(it.entry.path) == 6 {
				out.warnings = appendNew(out.warnings, "'"+it.shown()+"' is held with restrict (the address is denied today): removing it lets the address use the community")
			}
		}
	}
	return out
}

// recorded are the statements of the section as the pull recorded them, in the
// form the comparison's lines have: what the device holds, whatever the
// rendering names (a section of removals only compares nothing but them).
func (p *planner) recorded(name string) []jl {
	return statementsOf(p.cur.Sections[name].Lines)
}

// statementsOf are 'set' and 'deactivate' statements in the form the
// comparison's lines have.
func statementsOf(lines []string) []jl {
	var out []jl
	for _, s := range lines {
		x := jl{op: devconf.OpSame, stem: s}
		rest := s
		switch {
		case strings.HasPrefix(s, "set "):
			rest = strings.TrimPrefix(s, "set ")
		case strings.HasPrefix(s, "deactivate "):
			rest, x.deact, x.op = strings.TrimPrefix(s, "deactivate "), true, devconf.OpExtra
		}
		x.path = splitTokens(rest)
		out = append(out, x)
	}
	return out
}

// removalEntry is the device's live statement the removal names: the entry as
// it is, or for a community's client with the restrict flag.
func removalEntry(live []jl, it *remItem) *jl {
	for i := range live {
		x := &live[i]
		if !x.required || x.deact || x.op != devconf.OpExtra {
			continue
		}
		if slices.Equal(x.path, it.path) || !it.isPolicy() && len(x.path) == len(it.path)+1 && x.path[len(x.path)-1] == "restrict" && slices.Equal(x.path[:len(it.path)], it.path) {
			return x
		}
	}
	return nil
}

// removalBlocked is why the plan must not type the removal on this device
// whatever else holds ("" when nothing stands against it).
func (p *planner) removalBlocked(name string, it *remItem, r devconf.SectionResult, held []jl) string {
	cls := p.opt.Class
	if ok, rule := cls.canSee(it.path); !ok {
		return "class " + cls.Name + " cannot see '" + rule.Prefix + "'"
	}
	pull := " (run `tacctl device config pull " + p.deviceName() + "`)"
	if it.isPolicy() {
		switch {
		case r.Doubt:
			return "the section was read empty and the pull cannot say whether its login could see the lists, so the entry may be there" + pull
		case slices.Contains(r.UnreadLists, it.list()):
			return "the pull did not read the list " + it.list() + pull
		case !p.cur.Refs.Reads(it.list()):
			return "the pull of this device did not record what uses the list " + it.list() + pull
		case p.cur.Refs.Truncated:
			return "the list " + it.list() + " is used by more statements than a pull records, so a lock-out cannot be ruled out"
		}
	} else {
		stem := strings.Join(it.path, " ")
		switch {
		case !p.cur.SecretsVisible:
			return "this login is shown the device's communities masked, so whether the device has the client cannot be told" + pull
		case !slices.Contains(p.cur.Removals, stem):
			return "the pull of this device was made before this line was in the block, so its communities are not labelled for it" + pull
		case len(p.cur.Sections[devconf.SectionSNMP].Lines) == 0 && p.opt.Class == nil:
			return "the snmp section was read empty and the pull cannot say whether its login could see it" + pull
		}
	}
	if deactivatedOver(held, it.path) {
		return "it is deactivated on the device (the entry, its list or a hierarchy above it): a delete does not change that, activate or delete it by hand"
	}
	if !it.isPolicy() && restrictOff(held, it.path) {
		return "the restrict flag of the client is deactivated on the device, so the address is let in today, and the back-out could not put the flag back as it is: delete the client by hand"
	}
	if it.entry != nil {
		switch {
		case !p.checked:
			return "the pull holds no plain view of the configuration, so whether a configuration group supplies the entry cannot be told" + pull
		case !p.inPlain(name, it.entry.stem):
			return "a configuration group supplies it: change the group by hand"
		}
	}
	return ""
}

func (p *planner) deviceName() string {
	if p.opt.Device == "" {
		return "<name>"
	}
	return p.opt.Device
}

// removalLine is the delete of an entry, marked.
func (p *planner) removalLine(name string, it *remItem) Line {
	var l Line
	if it.isPolicy() {
		l = Line{Op: OpDelete, Text: "delete " + joinTokens(it.path)}
	} else {
		l = p.objectDelete("community", it.rm.Words[2], it.list(), []string{"clients", it.prefix()}, false)
	}
	l.Removal = true
	l.For = []string{it.entry.stem}
	return l
}

// --- the guards: prefix lists -------------------------------------------------------------

// entryOf is the prefix of a 'set policy-options prefix-list <list> <prefix>'
// statement of the list ("" for any other).
func entryOf(stmt, list string) string {
	t := splitTokens(stmt)
	if len(t) == 5 && t[0] == "set" && t[1] == "policy-options" && t[2] == "prefix-list" && t[3] == list {
		return t[4]
	}
	return ""
}

// usesOf are the recorded statements that use the list.
func usesOf(refs *devconf.PolicyRefs, list string) []string {
	var out []string
	for _, u := range refs.Uses {
		if slices.Contains(splitTokens(u), list) {
			out = append(out, u)
		}
	}
	return out
}

// mayUsesOf are the recorded statements that have the list's name as a word
// and may use it.
func mayUsesOf(refs *devconf.PolicyRefs, list string) []string {
	var out []string
	for _, l := range refs.MayUse {
		if l.Name == list {
			out = append(out, l.Where)
		}
	}
	return out
}

func (p *planner) guardPolicy(items []*remItem, r devconf.SectionResult, held []jl, sets []Line, out *removalOut) {
	refs := p.cur.Refs
	if refs == nil {
		return // every removal was held back for it
	}
	// the entries of each list the device has and the plan types, by list
	have := map[string][]string{}
	for _, s := range p.cur.Sections[devconf.SectionPolicyOptions].Lines {
		if t := splitTokens(s); len(t) == 5 && t[0] == "set" && t[1] == "policy-options" && t[2] == "prefix-list" {
			have[t[3]] = append(have[t[3]], t[4])
		}
	}
	for _, l := range sets {
		if t := splitTokens(l.Text); len(t) == 5 && t[0] == "set" && t[1] == "policy-options" && t[2] == "prefix-list" && !slices.Contains(have[t[3]], t[4]) {
			have[t[3]] = append(have[t[3]], t[4])
		}
	}
	typed := func(it *remItem) bool { return it.why == "" && it.entry != nil }

	// a list the configuration uses is never left empty
	byList := map[string][]*remItem{}
	for _, it := range items {
		if typed(it) {
			byList[it.list()] = append(byList[it.list()], it)
		}
	}
	for list, its := range byList {
		left := slices.Clone(have[list])
		for _, it := range its {
			left = slices.DeleteFunc(left, func(s string) bool { return s == it.prefix() })
		}
		uses, may := usesOf(refs, list), mayUsesOf(refs, list)
		if len(left) == 0 && len(uses)+len(may) > 0 {
			var why string
			if len(uses) > 0 {
				why = fmt.Sprintf("it would leave the prefix list %s with no entry while %s of the configuration use it (%s): "+
					"keep an entry, or take the use away first", list, plural(len(uses), "statement", "statements"), strings.TrimPrefix(uses[0], "set "))
			} else {
				why = fmt.Sprintf("it would leave the prefix list %s with no entry while %s of the configuration may use it (%s has the name, and tacctl cannot tell "+
					"whether it is a use): keep an entry, or check it by hand", list, plural(len(may), "statement", "statements"), strings.TrimPrefix(may[0], "set "))
			}
			for _, it := range its {
				it.why = why
			}
		}
	}

	// the lock-out of the address tacctl reaches the device from, and of the
	// authentication servers, through each filter that uses a list
	ctx := p.lockContext(r, held, have, out)
	cur := ctx.lists
	for _, it := range items {
		if !typed(it) || it.why != "" {
			continue
		}
		next := cur.Clone()
		l := next[it.list()]
		l.Entries = slices.DeleteFunc(slices.Clone(l.Entries), func(x netip.Prefix) bool { return x.String() == it.prefix() })
		next[it.list()] = l
		if why := ctx.lockout(it, cur, next, out); why != "" {
			it.why = why
			continue
		}
		cur = next
		// a wider entry of the same list still covers it
		pf, err := netip.ParsePrefix(it.prefix())
		if err != nil {
			continue
		}
		for _, w := range next[it.list()].Entries {
			if w.Bits() < pf.Bits() && w.Contains(pf.Addr()) {
				out.warnings = append(out.warnings, fmt.Sprintf("after '%s' the list %s still holds %s, which covers it: the address stays permitted", it.shown(), it.list(), w))
				break
			}
		}
	}
	// a use that is not a filter's term is not judged
	for _, it := range items {
		if !typed(it) || it.why != "" {
			continue
		}
		for _, u := range usesOf(refs, it.list()) {
			if f := splitTokens(u); len(f) > 1 && f[1] != "firewall" {
				out.warnings = appendNew(out.warnings, "the prefix list "+it.list()+" is also used by '"+strings.TrimPrefix(u, "set ")+
					"': what the removal changes there is not judged")
			}
		}
	}
}

// lockCtx is what the lock-out reasoning holds of a device.
type lockCtx struct {
	filters map[filtereval.Key]*filtereval.Filter
	lists   filtereval.Lists
	// flows are the traffic that must keep passing: the person's login and
	// what the authentication servers answer (or are asked).
	flows  []flow
	attach []string
	// loose are the statements that have a filter's name as a word where no
	// keyword applies it: they may apply it.
	loose []devconf.Loose
	// fromGiven is set when the address the person logs in from is known.
	fromGiven bool
	// apply is set for the plan of an apply, which knows the address it
	// connects from and never goes on without it.
	apply bool
	// after names the change judged ("the removal" when empty).
	after string
	// names are the filters' names, in the order of their statements.
	names []filtereval.Key
	// uses are the lists each filter names.
	uses map[filtereval.Key][]string
}

// flow is one kind of traffic that must keep passing between the device and
// a peer: a connection to a port of the device that the peer opens (a login),
// or one the device opens to a port of the peer (an authentication server).
type flow struct {
	what  string
	peer  netip.Addr
	proto int
	// port is the port of the service, at the device for a login, at the peer
	// for a server.
	port      int
	peerOpens bool
}

// packets are the packets of the flow that cross a filter: an input filter
// sees what enters the device, an output filter what leaves it (the mirror
// image). The one that opens a tcp connection sends its first packet (tcp
// initial) and the rest (established) to the service's port; the other end
// answers from it, established.
func (f flow) packets(output bool) []filtereval.Packet {
	role := filtereval.Source
	if output {
		role = filtereval.Destination
	}
	// the packets of the one that opens the connection are the request
	request := f.peerOpens == !output
	pk := filtereval.Packet{Addr: f.peer, Role: role, Proto: f.proto}
	if request {
		pk.DstPort = f.port
	} else {
		pk.SrcPort = f.port
	}
	if f.proto != filtereval.ProtoTCP {
		return []filtereval.Packet{pk}
	}
	if !request {
		pk.TCP = filtereval.TCPEstablished
		return []filtereval.Packet{pk}
	}
	first, rest := pk, pk
	first.TCP, rest.TCP = filtereval.TCPInitial, filtereval.TCPEstablished
	return []filtereval.Packet{first, rest}
}

// describe is a packet in words, for a reason.
func describe(pk filtereval.Packet) string {
	proto := map[int]string{filtereval.ProtoTCP: "tcp", filtereval.ProtoUDP: "udp"}[pk.Proto]
	if proto == "" {
		proto = "ip"
	}
	dir := "from"
	if pk.Role == filtereval.Destination {
		dir = "to"
	}
	s := proto + " " + dir + " " + pk.Addr.String()
	switch {
	case pk.DstPort != 0:
		s += " to port " + strconv.Itoa(pk.DstPort)
	case pk.SrcPort != 0:
		s += " from port " + strconv.Itoa(pk.SrcPort)
	}
	switch pk.TCP {
	case filtereval.TCPInitial:
		s += " (opening a connection)"
	case filtereval.TCPEstablished:
		s += " (within a connection)"
	}
	return s
}

// loginPorts are the tcp ports of the device the person's session may use: ssh
// (22, and the port the registry has when it is another), and NETCONF's 830
// where the device or the scope uses NETCONF.
func (p *planner) loginPorts() []int {
	ports := []int{22}
	if p.opt.SSHPort > 0 && !slices.Contains(ports, p.opt.SSHPort) {
		ports = append(ports, p.opt.SSHPort)
	}
	netconf := slices.ContainsFunc(p.expected(devconf.SectionNetconf).Lines, func(l string) bool { return strings.Contains(l, "netconf") }) ||
		slices.ContainsFunc(p.cur.Sections[devconf.SectionNetconf].Lines, func(l string) bool { return strings.Contains(l, "netconf") })
	if netconf && !slices.Contains(ports, 830) {
		ports = append(ports, 830)
	}
	return ports
}

// authFlows are the flows of the authentication servers of the rendering: a
// tacplus server answers from tcp port 49 (or the port the rendering states),
// a radius server from its authentication and accounting ports (1812 and 1813
// unless it states them), over udp.
func (p *planner) authFlows() []flow {
	type server struct {
		addr          netip.Addr
		radius        bool
		port, acctort int
	}
	var servers []*server
	find := func(a netip.Addr, radius bool) *server {
		for _, s := range servers {
			if s.addr == a && s.radius == radius {
				return s
			}
		}
		s := &server{addr: a, radius: radius, port: 49}
		if radius {
			s.port, s.acctort = 1812, 1813
		}
		servers = append(servers, s)
		return s
	}
	for _, raw := range p.expected(devconf.SectionAAA).Lines {
		t := splitTokens(raw)
		if len(t) < 4 || t[0] != "set" || t[1] != "system" || t[2] != "tacplus-server" && t[2] != "radius-server" {
			continue
		}
		a, err := netip.ParseAddr(t[3])
		if err != nil {
			continue
		}
		s := find(a.Unmap(), t[2] == "radius-server")
		if len(t) == 6 {
			if n, err := strconv.Atoi(t[5]); err == nil && n > 0 && n < 65536 {
				switch t[4] {
				case "port":
					s.port = n
				case "accounting-port":
					s.acctort = n
				}
			}
		}
	}
	var out []flow
	for _, s := range servers {
		if s.radius {
			out = append(out, flow{what: fmt.Sprintf("the radius server %s (udp from port %d)", s.addr, s.port), peer: s.addr, proto: filtereval.ProtoUDP, port: s.port})
			if s.acctort != s.port {
				out = append(out, flow{what: fmt.Sprintf("the radius server %s (udp from port %d)", s.addr, s.acctort), peer: s.addr, proto: filtereval.ProtoUDP, port: s.acctort})
			}
			continue
		}
		out = append(out, flow{what: fmt.Sprintf("the tacplus server %s (tcp from port %d)", s.addr, s.port), peer: s.addr, proto: filtereval.ProtoTCP, port: s.port})
	}
	return out
}

// lockContext reads the recorded filters, the lists they use (as the device
// has them, with what the plan types) and the traffic that must stay accepted:
// the person's login from the address tacctl reaches the device from, and the
// authentication servers'.
func (p *planner) lockContext(r devconf.SectionResult, held []jl, have map[string][]string, out *removalOut) *lockCtx {
	refs := p.cur.Refs
	c := &lockCtx{filters: filtereval.Parse(refs.Filters), lists: filtereval.Lists{}, attach: refs.Attach, loose: refs.MayAttach,
		uses: map[filtereval.Key][]string{}, apply: p.opt.Apply}
	known := func(name string) bool {
		return slices.Contains(p.cur.PolicyLists, name) && !r.Doubt &&
			!slices.ContainsFunc(held, func(x jl) bool {
				return x.deact && len(x.path) <= 3 && slices.Equal(x.path, []string{"policy-options", "prefix-list", name}[:len(x.path)])
			})
	}
	for name, prefixes := range have {
		l := filtereval.List{Known: known(name)}
		for _, s := range prefixes {
			if pf, err := netip.ParsePrefix(s); err == nil {
				l.Entries = append(l.Entries, pf)
			} else {
				l.Known = false
			}
		}
		c.lists[name] = l
	}
	for _, name := range p.cur.PolicyLists {
		if _, ok := c.lists[name]; !ok {
			c.lists[name] = filtereval.List{Known: known(name)}
		}
	}
	// the lists a filter uses and the section does not read: complete only
	// when every statement of them is an entry
	other := map[string]filtereval.List{}
	for _, s := range refs.Other {
		t := splitTokens(s)
		if len(t) < 4 || t[1] != "policy-options" || t[2] != "prefix-list" {
			continue
		}
		l, ok := other[t[3]]
		if !ok {
			l = filtereval.List{Known: true}
		}
		pf, err := netip.ParsePrefix(func() string {
			if len(t) == 5 {
				return t[4]
			}
			return ""
		}())
		if t[0] != "set" || len(t) != 5 || err != nil {
			l.Known = false
		} else {
			l.Entries = append(l.Entries, pf)
		}
		other[t[3]] = l
	}
	for name, l := range other {
		if _, ok := c.lists[name]; !ok {
			c.lists[name] = l
		}
	}
	for k := range c.filters {
		c.names = append(c.names, k)
	}
	slices.SortFunc(c.names, func(a, b filtereval.Key) int { return strings.Compare(a.Family+" "+a.Name, b.Family+" "+b.Name) })
	for _, s := range refs.Filters {
		t := splitTokens(s)
		fam, name := "", ""
		switch {
		case len(t) >= 6 && t[1] == "firewall" && t[2] == "family" && t[4] == "filter":
			fam, name = t[3], t[5]
		case len(t) >= 4 && t[1] == "firewall" && t[2] == "filter":
			fam, name = "inet", t[3]
		}
		k := filtereval.Key{Family: fam, Name: name}
		for i, w := range t {
			if slices.Contains(listRefWords, w) && i+1 < len(t) && !slices.Contains(c.uses[k], t[i+1]) {
				c.uses[k] = append(c.uses[k], t[i+1])
			}
		}
	}
	var bad bool
	c.flows, c.fromGiven, bad = p.flows()
	if bad {
		out.warnings = appendNew(out.warnings, "--from "+p.opt.From+" is not an address: the filters that use the lists were not checked for it")
	}
	return c
}

// changeWords names the change a lock-out reason speaks of.
func (c *lockCtx) changeWords() string {
	if c.after == "" {
		return "the removal"
	}
	return c.after
}

var listRefWords = []string{"source-prefix-list", "destination-prefix-list", "prefix-list"}

// attachments are the places the filter is applied: the statements that apply
// it, and those that may.
func (c *lockCtx) attachments(k filtereval.Key) []filtereval.Attachment {
	var out []filtereval.Attachment
	for _, at := range filtereval.Attachments(c.attach, k.Name) {
		if at.Family != "" && k.Family != "any" && at.Family != k.Family {
			continue // the unit's filter of another family has this name
		}
		out = append(out, at)
	}
	for _, l := range c.loose {
		if l.Name == k.Name {
			out = append(out, filtereval.Attachment{Kind: filtereval.Other, Stmt: l.Where})
		}
	}
	return out
}

// lockout says, for the removal of an entry, whether a filter applied on the
// device would stop accepting traffic it accepted, or may have (cur is the
// lists before, next after): the person's login and the authentication
// servers' answers, whatever the filter says of other protocols and ports. It
// returns the reason when so. A filter whose application is not clear (a unit
// that applies other filters beside it, a statement that may apply it) is no
// excuse: what the filter would do is what it says, and the removal is held
// back all the same.
func (c *lockCtx) lockout(it *remItem, cur, next filtereval.Lists, out *removalOut) string {
	list := it.list()
	attached := false
	for _, k := range c.names {
		if !slices.Contains(c.uses[k], list) {
			continue
		}
		if k.Family != "inet" && k.Family != "inet6" && k.Family != "any" {
			out.warnings = appendNew(out.warnings, "the firewall filter "+k.Name+" uses the prefix list "+list+" and is of family "+k.Family+
				", which carries no traffic to the device that tacctl evaluates: it was not considered")
			continue
		}
		ats := c.attachments(k)
		if len(ats) == 0 {
			out.warnings = appendNew(out.warnings, "the firewall filter "+k.Name+" uses the prefix list "+list+" and is applied nowhere on this device: it was not considered")
			continue
		}
		attached = true
		if !cur[list].Known {
			return "the entries of the prefix list " + list + " are not all known, so what the firewall filter " + k.Name + " does with it cannot be told"
		}
		f := c.filters[k]
		for _, at := range ats {
			where := at.Where()
			if at.Kind == filtereval.Other {
				where = "a statement tacctl does not read as an application ('" + strings.TrimPrefix(at.Stmt, "set ") + "')"
			}
			for _, fl := range c.flows {
				if k.Family == "inet" && !fl.peer.Is4() || k.Family == "inet6" && !fl.peer.Is6() {
					continue
				}
				for _, pk := range fl.packets(at.Output) {
					before, after := f.Judge(pk, cur), f.Judge(pk, next)
					if before.Aborted {
						return fmt.Sprintf("tacctl cannot tell what the firewall filter %s (applied on %s) does with %s: %s", k.Name, where, describe(pk), before.Why)
					}
					hit, lost := filtereval.Lost(before, after)
					if !lost {
						continue
					}
					verb := "accepts"
					if !hit.Sure {
						verb = "may accept"
					}
					msg := fmt.Sprintf("the firewall filter %s (applied on %s) %s %s by its term %s and would not after %s: %s could be cut off",
						k.Name, where, verb, describe(pk), hit.Term, c.changeWords(), fl.what)
					if at.Shared {
						msg += " (the unit applies other filters in the same direction, which may accept it, and tacctl does not combine them)"
					}
					return msg
				}
			}
		}
	}
	if attached && !c.fromGiven {
		why := "no usable --from address was given: whether the firewall filters that use the prefix list " + list +
			" still accept the address you are logged in from was not checked"
		if c.apply {
			return "the address tacctl reaches the device from is not known, so " + strings.TrimPrefix(why, "no usable --from address was given: ")
		}
		out.warnings = appendNew(out.warnings, why+" (--from <address>); apply checks it with the address it connects from")
	}
	return ""
}

// --- the guards: communities ---------------------------------------------------------------

func (p *planner) guardSNMP(items []*remItem, live, held []jl, sets []Line, out *removalOut) {
	type state struct {
		permit int
		list   string
	}
	byLabel := map[string]*state{}
	get := func(label string) *state {
		s := byLabel[label]
		if s == nil {
			s = &state{}
			byLabel[label] = s
			for _, x := range held {
				if len(x.path) < 5 || x.path[0] != "snmp" || x.path[1] != "community" || x.path[2] != label || x.deact {
					continue
				}
				switch {
				case permitClient(held, x.path):
					s.permit++
				case x.path[3] == "client-list-name" && len(x.path) == 5 && !deactivatedOver(held, x.path):
					s.list = x.path[4]
				}
			}
			// a client the plan types (a missing statement some set answers)
			for _, x := range live {
				if x.op != devconf.OpMissing || len(x.path) != 5 || x.path[0] != "snmp" || x.path[1] != "community" || x.path[2] != label || x.path[3] != "clients" {
					continue
				}
				if slices.ContainsFunc(sets, func(l Line) bool { return slices.Contains(l.For, x.stem) }) {
					s.permit++
				}
			}
		}
		return s
	}
	for _, it := range items {
		if it.why == "" && it.entry != nil {
			get(it.list())
		}
	}
	for label, s := range byLabel {
		var its []*remItem
		for _, it := range items {
			if it.list() == label && it.why == "" && it.entry != nil && len(it.entry.path) == 5 {
				its = append(its, it)
			}
		}
		if len(its) == 0 {
			continue
		}
		// with a client list the answer needs the lines of the whole plan:
		// settleLastClients gives it
		if s.permit-len(its) <= 0 && s.list == "" {
			for _, it := range its {
				it.why = "it would leave community " + label + " with no client, and a community with none answers every address: keep one, or state the community with set in the block"
			}
		}
	}
}

// permitClient reports whether a statement of the list is a client of a
// community that is let in: it is live, and it has no restrict flag or one that
// is deactivated.
func permitClient(ls []jl, path []string) bool {
	if len(path) < 5 || path[0] != "snmp" || path[1] != "community" || path[3] != "clients" || deactivatedOver(ls, path[:5]) {
		return false
	}
	return len(path) == 5 || len(path) == 6 && path[5] == "restrict" && deactivatedOver(ls, path)
}

// restrictOff reports whether the device holds the client with a restrict flag
// that is deactivated while the client itself is live: the address is let in.
func restrictOff(ls []jl, client []string) bool {
	flag := append(slices.Clone(client), "restrict")
	return !deactivatedOver(ls, client) && deactivatedOver(ls, flag)
}

// settleLastClients judges, once every other guard is done, the removals that
// take the last permit client of a community that names a client list: they are
// typed only when that list holds an address in force on the device as the plan
// leaves it. The device is the pull's snmp and policy-options statements with
// the lines of this plan typed, so an entry a guard held back, one of a section
// the plan leaves out, a deactivated one and a list with nothing in it do not
// count, and one this very plan types does. A list the pull did not read is not
// known to hold anything.
func (p *planner) settleLastClients(d *Delta) {
	labelled := func(l Line) Line {
		if l.Elided != "" { // the pull's statements have the community's label
			l.Text = l.Elided
		}
		return l
	}
	community := func(l Line) string {
		t := splitTokens(labelled(l).Text)
		if l.Section != devconf.SectionSNMP || !l.Removal || len(t) < 4 {
			return ""
		}
		return t[3]
	}
	var lines []Line
	any := false
	for _, l := range d.Lines {
		if (l.Section == devconf.SectionSNMP || l.Section == devconf.SectionPolicyOptions) && (l.Op == OpSet || l.Op == OpDelete) {
			lines = append(lines, labelled(l))
		}
		any = any || community(l) != ""
	}
	if !any {
		return
	}
	after := ParseJunos(strings.Join(slices.Concat(p.cur.Sections[devconf.SectionSNMP].Lines, p.cur.Sections[devconf.SectionPolicyOptions].Lines), "\n"))
	err := after.Apply(lines)
	stmts := statementsOf(after.Statements())
	why := func(label string) string {
		if err != nil {
			return "tacctl cannot work out the device after the plan (" + err.Error() + "), so whether community " + label + " keeps a client cannot be told"
		}
		list := ""
		for _, x := range stmts {
			if x.deact || len(x.path) < 5 || x.path[0] != "snmp" || x.path[1] != "community" || x.path[2] != label {
				continue
			}
			if permitClient(stmts, x.path) {
				return ""
			}
			if x.path[3] == "client-list-name" && len(x.path) == 5 && !deactivatedOver(stmts, x.path) {
				list = x.path[4]
			}
		}
		if list == "" || listInForce(stmts, list) {
			return "" // with no list at all the section's own guard has judged it
		}
		return "it would leave community " + label + " with no client, and its client list " + list + " is not known to hold an address in force on the device once this plan is typed, " +
			"so the community may answer every address: add an address to the list first (the removal is typed by a plan made once the device has it), keep a client, or state the community with set in the block"
	}
	var keep []Line
	for _, l := range d.Lines {
		label := community(l)
		reason := ""
		if label != "" {
			reason = why(label)
		}
		if reason == "" {
			keep = append(keep, l)
			continue
		}
		shown := strings.TrimPrefix(l.Shown(), "delete ")
		d.Withheld = appendNew(d.Withheld, removalHeldPrefix+reason+"): "+shown)
		d.Held = addHeld(d.Held, snmpHeldSubject, reason, "delete "+shown)
		d.Warnings = appendNew(d.Warnings, "not removed: '"+shown+"' is required absent by the block, and "+reason)
		if p.removalWhy == nil {
			p.removalWhy = map[string]string{}
		}
		for _, f := range l.For {
			p.removalWhy[requiredKey(devconf.SectionSNMP, f)] = reason
		}
	}
	gone := len(d.Lines) - len(keep)
	d.Lines = keep
	for i := range d.Sections {
		if sp := &d.Sections[i]; gone > 0 && sp.Name == devconf.SectionSNMP && sp.State == StatePlanned {
			if sp.Statements -= gone; sp.Statements <= 0 {
				sp.Statements, sp.State, sp.Why = 0, StateNoChange, ""
			}
		}
	}
}

// listInForce reports whether a client list (a prefix list of policy-options or
// an snmp client-list of that name) holds an address that is let in: a live
// entry with nothing after it.
func listInForce(stmts []jl, list string) bool {
	return slices.ContainsFunc(stmts, func(x jl) bool {
		if x.deact || len(x.path) != 4 || x.path[2] != list || deactivatedOver(stmts, x.path) ||
			!(x.path[0] == "policy-options" && x.path[1] == "prefix-list" || x.path[0] == "snmp" && x.path[1] == "client-list") {
			return false
		}
		_, err := netip.ParsePrefix(x.path[3])
		return err == nil
	})
}

// removalBackout is the back-out of a removal: the entry typed again with the
// flag the pull showed it with, and nothing when the pull did not show it.
func (p *planner) removalBackout(l Line, lab []string, before *JunosConfig, push func(Line)) {
	for _, st := range before.stmts {
		if st.head != "set" {
			continue
		}
		flagged := len(st.path) == len(lab)+1 && st.path[len(st.path)-1] == "restrict"
		if len(st.path) != len(lab) && !flagged || !pathHasPrefix(st.path, lab) {
			continue
		}
		if lab[0] == "policy-options" {
			push(Line{Op: OpSet, Text: "set " + joinTokens(st.path)})
			return
		}
		// a community's client: its string is the secret, so the line holds it
		// as the delete did and shows its label
		real := splitTokens(l.Text)
		if len(real) < 3 || len(real) != len(lab)+1 {
			return
		}
		path := slices.Clone(st.path)
		path[2] = real[3]
		u := Line{Op: OpSet, Text: "set " + joinTokens(path), Secret: true, HasValue: l.HasValue, Elided: "set " + joinTokens(st.path)}
		if !l.HasValue {
			u.Text = placeholderOf(u.Elided)
		}
		push(u)
		return
	}
}
