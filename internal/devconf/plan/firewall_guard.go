package plan

// What the firewall section says of a filter it changes, beside the lock-out
// judgement (D339): where the filter is applied, a term that is never reached,
// ssh accepted from every address, and the address tacctl reaches the device
// from. Whether the plan loses the traffic that must keep passing is not
// judged here but once for the whole plan, with the other sections' changes to
// the filter and its lists (joint.go).

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/rett/tacctl/internal/blocks"
	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/filtereval"
)

// probes are addresses no list or term of the examples and tests covers; the
// first that no prefix of the filter or its lists contains is asked about.
var probes = []string{"198.18.0.1", "100.64.0.1", "240.0.0.1", "3fff:ffff::1", "2001:db8:ffff:ffff::1"}

// fwAddrs are the prefixes the statements of the filter and the lists name.
func fwPrefixes(stmts []string, lists filtereval.Lists) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range stmts {
		for _, w := range splitTokens(s) {
			if pf, err := netip.ParsePrefix(w); err == nil && pf.Bits() > 0 {
				out = append(out, pf)
			}
		}
	}
	for _, l := range lists {
		out = append(out, l.Entries...)
	}
	return out
}

// firewallWhere says where the filter is applied and what the plan leaves it
// with: a term that is never reached, ssh from every address.
func (p *planner) firewallWhere(o *secOut, lists fwListSet, wf, df *fwmFilter, lines []Line, refs *devconf.FirewallRefs) {
	var stmts []string
	for _, t := range df.terms {
		stmts = append(stmts, t.lines...)
	}
	stmts = append(stmts, df.deact...)
	before := ParseJunos(strings.Join(stmts, "\n"))
	after := &JunosConfig{stmts: slices.Clone(before.stmts)}
	if err := after.Apply(lines); err != nil {
		return // the lock-out guard holds the lines back for it
	}
	fwShadow(o, wf, df, after.Statements())
	key := filtereval.Key{Family: wf.fam, Name: wf.name}
	ats := p.places(refs.Attach, refs.MayAttach, key)
	if len(ats) == 0 {
		o.why = appendNew(o.why, "the filter "+wf.name+" ("+wf.fam+") is applied nowhere on this device: it filters nothing, whatever the plan changes in it")
		return
	}
	o.why = appendNew(o.why, "the filter "+wf.name+" ("+wf.fam+") is applied on "+wheres(ats))

	// the login accepted from everywhere is no refusal: it is said
	fb, fa := filtereval.Parse(before.Statements())[key], filtereval.Parse(after.Statements())[key]
	pre := fwPrefixes(append(before.Statements(), after.Statements()...), lists.after)
	i := slices.IndexFunc(probes, func(s string) bool {
		a := netip.MustParseAddr(s)
		return filtereval.Sees(wf.fam, a) && !slices.ContainsFunc(pre, func(pf netip.Prefix) bool { return pf.Contains(a) })
	})
	if i < 0 {
		return
	}
	fl := flow{peer: netip.MustParseAddr(probes[i]), proto: filtereval.ProtoTCP, port: 22, peerOpens: true}
	for _, at := range ats {
		pk := fl.packets(at.Output)[0]
		if fb.Judge(pk, lists.before).Answer != filtereval.Accepted && fa.Judge(pk, lists.after).Answer == filtereval.Accepted {
			o.warnings = appendNew(o.warnings, fmt.Sprintf("after this plan the firewall filter %s (applied on %s) accepts ssh (tcp port 22) from every address, %s included: check that is meant",
				wf.name, at.Where(), fl.peer))
		}
	}
}

// fwShadow warns of a new term that stands after a term that matches every
// packet and ends the filter's walk: it is never reached.
func fwShadow(o *secOut, wf, df *fwmFilter, after []string) {
	f := fwParse(after).find(wf.fam, wf.name)
	if f == nil {
		return
	}
	for i, t := range f.terms {
		if df.term(t.name) != nil {
			continue
		}
		for _, e := range f.terms[:i] {
			from, ends := false, false
			for _, l := range e.lines {
				k, w := fwKind(l)
				from = from || k == "from"
				ends = ends || k == "then" && blocks.EndsTerm(w) && w != "next term"
			}
			if !from && ends {
				o.warnings = appendNew(o.warnings, "the term "+t.name+" of the firewall filter "+wf.name+" ("+wf.fam+") stands after the term "+e.name+
					", which matches every packet: it is never reached")
				break
			}
		}
	}
}

// fwKindWords says what the place means for the traffic the filter sees.
func fwKindWords(at filtereval.Attachment) string {
	switch at.Kind {
	case filtereval.Loopback:
		return " (lo0 filters all the traffic to the routing engine)"
	case filtereval.Management:
		return " (a management port filters what enters there)"
	case filtereval.Data:
		return " (a data interface filters what enters there, and the traffic that passes through the device too)"
	}
	return ""
}
