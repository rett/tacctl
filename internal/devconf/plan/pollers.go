package plan

// The poller warning (D342, 0.2.31; the filters are read as the lock-out guard
// of D343 reads them): an SNMP client states which address may poll a
// community, and a filter on lo0 or a management port may turn that address
// away before the agent sees it. It is one rule for every Junos plan, with or
// without --blocks. The clients are those the device will have after the plan
// of the communities and client lists tacctl renders and of the blocks (the
// rendering's 'snmp community ... clients' and 'snmp client-list' entries
// that are on the device, live and not restricted, once the plan's snmp lines
// are typed). For each of them and each input filter on lo0 or a management
// port the plan warns when the plan changes the answer for udp port 161 from
// the client from certainly accepted to not certainly accepted, and when a
// client the plan adds is not certainly accepted. A client prefix is judged
// whole: it is certainly accepted only when every address of it is. A plan
// that touches neither the client nor the filter or its lists changes no
// answer and says nothing. It is a warning and nothing more: nothing is held
// for SNMP (the owner removes pollers on purpose), and only what the pull
// recorded of the device's filters is read, never a name. A device whose
// filters were not recorded whole is not judged.

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/filtereval"
)

// snmpAgentPort is the port a poller asks.
const snmpAgentPort = 161

// pollerAdded is the words of the warning for a client the plan adds.
const pollerAdded = "a client this plan adds to an SNMP community"

// renderedPollers are the client prefixes the rendering states: the clients
// of its communities (tacctl's and the blocks') and the entries of its client
// lists, without the restricted ones.
func renderedPollers(lines []string) []netip.Prefix {
	var out []netip.Prefix
	for _, l := range lines {
		t := splitTokens(l)
		var p string
		switch {
		case len(t) == 6 && t[0] == "set" && t[1] == "snmp" && t[2] == "community" && t[4] == "clients":
			p = t[5]
		case len(t) == 5 && t[0] == "set" && t[1] == "snmp" && t[2] == "client-list":
			p = t[4]
		default:
			continue
		}
		if pf, err := netip.ParsePrefix(p); err == nil && pf.Bits() > 0 && !slices.Contains(out, pf.Masked()) {
			out = append(out, pf.Masked())
		}
	}
	return out
}

// pollersOn are the prefixes of candidates the statements let poll: a live
// client of a community with no restrict flag in force, or a live entry of an
// snmp client list that a live community names.
func pollersOn(stmts []jl, candidates []netip.Prefix) []netip.Prefix {
	live := func(path []string) bool { return !deactivatedOver(stmts, path) }
	named := func(list string) bool {
		return slices.ContainsFunc(stmts, func(x jl) bool {
			return !x.deact && len(x.path) == 5 && x.path[0] == "snmp" && x.path[1] == "community" && x.path[3] == "client-list-name" && x.path[4] == list && live(x.path)
		})
	}
	var out []netip.Prefix
	for _, x := range stmts {
		if x.deact || len(x.path) < 4 || x.path[0] != "snmp" {
			continue
		}
		var p string
		switch {
		case len(x.path) == 5 && x.path[1] == "community" && x.path[3] == "clients" && permitClient(stmts, x.path):
			p = x.path[4]
		case len(x.path) == 4 && x.path[1] == "client-list" && live(x.path) && named(x.path[2]):
			p = x.path[3]
		default:
			continue
		}
		if pf, err := netip.ParsePrefix(p); err == nil && slices.Contains(candidates, pf.Masked()) && !slices.Contains(out, pf.Masked()) {
			out = append(out, pf.Masked())
		}
	}
	return out
}

// pollers are the rendering's clients the device lets poll before the plan
// and after it (its snmp statements with the plan's snmp lines typed).
func (p *planner) pollers(d *Delta) (before, after []netip.Prefix, err error) {
	candidates := renderedPollers(p.expected(devconf.SectionSNMP).Lines)
	if len(candidates) == 0 {
		return nil, nil, nil
	}
	cur := p.cur.Sections[devconf.SectionSNMP].Lines
	var lines []Line
	for _, l := range d.Lines {
		if l.Section == devconf.SectionSNMP && (l.Op == OpSet || l.Op == OpDelete) {
			if l.Elided != "" { // the pull's statements have the community's label
				l.Text = l.Elided
			}
			lines = append(lines, l)
		}
	}
	c := ParseJunos(strings.Join(cur, "\n"))
	if err := c.Apply(lines); err != nil {
		return nil, nil, err
	}
	return pollersOn(statementsOf(cur), candidates), pollersOn(statementsOf(c.Statements()), candidates), nil
}

// pollerWarnings says, per input filter on lo0 or a management port and per
// SNMP client, when the plan leaves the client not certainly accepted where it
// was, or adds a client the filter does not certainly accept.
func (p *planner) pollerWarnings(d *Delta) []string {
	if p.fam != devconf.FamilyJunos || p.usableRefs() == nil && p.usableFWRefs() == nil {
		return nil
	}
	before, after, err := p.pollers(d)
	if err != nil || len(after) == 0 {
		return nil // the device after the plan cannot be worked out, or it has no client: nothing is said
	}
	// the filters before the plan and after its own policy-options and
	// firewall lines, read as the lock-out guard reads them (joint.go)
	g := p.newGuard(d.Lines)
	var typed []int
	for i, l := range d.Lines {
		if jointSection(l.Section) && (l.Op == OpSet || l.Op == OpDelete || l.Op == OpInsert) {
			typed = append(typed, i)
		}
	}
	filters, lists, err := g.with(typed)
	if err != nil {
		return nil
	}
	var keys []filtereval.Key
	for k := range filters {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b filtereval.Key) int { return strings.Compare(a.Family+" "+a.Name, b.Family+" "+b.Name) })
	var out []string
	for _, k := range keys {
		if k.Family != "inet" && k.Family != "inet6" {
			continue
		}
		var ats []filtereval.Attachment
		for _, at := range devconf.AppliedAt(g.attach, g.may, k.Family, k.Name) {
			if !at.Output && (at.Kind == filtereval.Loopback || at.Kind == filtereval.Management) {
				ats = append(ats, at)
			}
		}
		if len(ats) == 0 {
			continue
		}
		for _, pf := range after {
			if !filtereval.Sees(k.Family, pf.Addr()) {
				continue
			}
			pk := filtereval.Packet{Addr: pf.Addr(), Range: pf, Role: filtereval.Source, Proto: filtereval.ProtoUDP, DstPort: snmpAgentPort}
			if filters[k].Judge(pk, lists).Answer == filtereval.Accepted {
				continue
			}
			may := "may"
			if pf.Bits() < pf.Addr().BitLen() {
				may = "may, for some or all of its addresses,"
			}
			switch {
			case !slices.Contains(before, pf):
				out = append(out, fmt.Sprintf("the filter %s (applied on %s) does not certainly accept udp port %d from %s, %s: "+
					"the poller %s be turned away before the agent answers it; look at the term of the filter that accepts the pollers, or its list",
					k.Name, wheres(ats), snmpAgentPort, pf, pollerAdded, may))
			case g.filters[k].Judge(pk, g.lists).Answer == filtereval.Accepted:
				out = append(out, fmt.Sprintf("the filter %s (applied on %s) accepts udp port %d from %s, an SNMP client of the device, and would not certainly "+
					"accept it after this plan: the poller %s be turned away before the agent answers it (nothing is held back for SNMP)",
					k.Name, wheres(ats), snmpAgentPort, pf, may))
			}
		}
	}
	return out
}
