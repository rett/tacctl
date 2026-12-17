package plan

// The poller warning of --blocks (D342, 0.2.31): an SNMP block states which
// addresses may poll a community, and a filter of the device's own that reads a
// prefix list may turn that address away before the agent sees it. When the
// plan adds a client to a community and a filter applied on lo0 or a
// management port reads a prefix list and does not certainly accept udp port
// 161 from the address (the device after the plan's own policy-options and
// firewall lines), the plan says so, naming the device's filter. It is a
// warning and nothing more: it types nothing, holds nothing back and reads only
// what the pull recorded of the device's own filters, never a name. A device
// whose filters were not recorded whole is not judged.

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

// newPollers are the client prefixes the typed lines add to a community.
func newPollers(d *Delta) []netip.Prefix {
	var out []netip.Prefix
	for _, l := range d.Lines {
		t := splitTokens(l.Text)
		if l.Section != devconf.SectionSNMP || l.Op != OpSet || len(t) != 6 || t[1] != "snmp" || t[2] != "community" || t[4] != "clients" {
			continue
		}
		if pf, err := netip.ParsePrefix(t[5]); err == nil && pf.Bits() > 0 && !slices.Contains(out, pf.Masked()) {
			out = append(out, pf.Masked())
		}
	}
	return out
}

// pollerWarnings says, per filter the device applies on the place that sees
// its SNMP traffic, which new poller it may turn away.
func (p *planner) pollerWarnings(d *Delta) []string {
	if p.fam != devconf.FamilyJunos || p.usableRefs() == nil && p.usableFWRefs() == nil {
		return nil
	}
	pollers := newPollers(d)
	if len(pollers) == 0 {
		return nil
	}
	base, attach, loose := p.jointBase()
	after := ParseJunos(strings.Join(base, "\n"))
	var typed []Line
	for _, l := range d.Lines {
		if jointSection(l.Section) && (l.Op == OpSet || l.Op == OpDelete || l.Op == OpInsert) {
			typed = append(typed, l)
		}
	}
	if err := after.Apply(typed); err != nil {
		return nil // the device after the plan cannot be worked out: nothing is said
	}
	stmts := after.Statements()
	filters := filtereval.Parse(firewallOnly(stmts))
	lists, _ := fwReadLists(stmts)
	ctx := &lockCtx{attach: attach, loose: loose}
	var keys []filtereval.Key
	for k := range filters {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b filtereval.Key) int { return strings.Compare(a.Family+" "+a.Name, b.Family+" "+b.Name) })
	var out []string
	for _, k := range keys {
		if k.Family != "inet" && k.Family != "inet6" && k.Family != "any" {
			continue
		}
		var own []string
		for _, s := range firewallOnly(stmts) {
			if t := splitTokens(s); len(t) >= 6 && t[2] == "family" && t[3] == k.Family && t[5] == k.Name {
				own = append(own, s)
			}
		}
		if len(listsRead(own)) == 0 {
			continue // a filter that reads no list is not the one a list entry decides
		}
		for _, at := range ctx.attachments(k) {
			if at.Output || at.Kind != filtereval.Loopback && at.Kind != filtereval.Management {
				continue
			}
			for _, pf := range pollers {
				if k.Family == "inet" && !pf.Addr().Is4() || k.Family == "inet6" && !pf.Addr().Is6() {
					continue
				}
				v := filters[k].Judge(filtereval.Packet{Addr: pf.Addr(), Role: filtereval.Source, Proto: filtereval.ProtoUDP, DstPort: snmpAgentPort}, lists)
				if !v.Aborted && v.Answer == filtereval.Accepted {
					continue
				}
				out = append(out, fmt.Sprintf("the filter %s (applied on %s) reads a prefix list and does not certainly accept udp port %d from %s, a client this plan adds to an SNMP community: "+
					"the poller may be turned away before the agent answers it; look at the term of the filter that accepts the pollers, or its list",
					k.Name, fwWhere(at), snmpAgentPort, pf))
			}
		}
	}
	return out
}
