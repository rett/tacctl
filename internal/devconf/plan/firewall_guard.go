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
			if pf, err := netip.ParsePrefix(w); err == nil {
				out = append(out, pf)
			}
		}
	}
	for _, l := range lists {
		out = append(out, l.Entries...)
	}
	return out
}

// firewallGuard says where the filter is applied and what the plan leaves it
// with (a term that is never reached, ssh from every address), and returns the
// reason to hold the filter's lines back when it cannot work the filter out
// after the plan or, for an apply, when the address tacctl reaches the device
// from is not known; "" otherwise.
func (p *planner) firewallGuard(o *secOut, fromGiven bool, lists fwListSet, wf, df *fwmFilter, lines []Line, refs *devconf.FirewallRefs) string {
	key := filtereval.Key{Family: wf.fam, Name: wf.name}
	var stmts []string
	for _, t := range df.terms {
		stmts = append(stmts, t.lines...)
	}
	stmts = append(stmts, df.deact...)
	before := ParseJunos(strings.Join(stmts, "\n"))
	after := &JunosConfig{stmts: slices.Clone(before.stmts)}
	if err := after.Apply(lines); err != nil {
		return "tacctl cannot work out the filter as it would be after the plan (" + err.Error() + "), so what it does with your login cannot be checked"
	}
	fwShadow(o, wf, df, after.Statements())
	ats := devconf.FirewallAttachments(refs, wf.fam, wf.name)
	for _, l := range refs.MayApply(wf.name) {
		ats = append(ats, filtereval.Attachment{Kind: filtereval.Other, Stmt: l.Where})
	}
	if len(ats) == 0 {
		o.why = appendNew(o.why, "the filter "+wf.name+" ("+wf.fam+") is applied nowhere on this device: it filters nothing, whatever the plan changes in it")
		return ""
	}
	var where []string
	for _, at := range ats {
		where = append(where, fwWhere(at))
	}
	o.why = appendNew(o.why, "the filter "+wf.name+" ("+wf.fam+") is applied on "+strings.Join(where, "; "))

	fb := filtereval.Parse(before.Statements())[key]
	fa := filtereval.Parse(after.Statements())[key]
	if fb == nil || fa == nil {
		return "the filter has no term tacctl can read, so what it does with your login cannot be checked"
	}
	pre := fwPrefixes(append(before.Statements(), after.Statements()...), lists.after)
	for _, at := range ats {
		w := fwWhere(at)
		// the login accepted from everywhere is no refusal: it is said
		var probe netip.Addr
		for _, s := range probes {
			a := netip.MustParseAddr(s)
			if a.Is4() != (wf.fam == "inet") || slices.ContainsFunc(pre, func(pf netip.Prefix) bool { return pf.Contains(a) }) {
				continue
			}
			probe = a
			break
		}
		if probe.IsValid() {
			pk := filtereval.Packet{Addr: probe, Role: filtereval.Source, Proto: filtereval.ProtoTCP, DstPort: 22, TCP: filtereval.TCPInitial}
			if at.Output {
				pk.Role = filtereval.Destination
			}
			vb, va := fb.Judge(pk, lists.before), fa.Judge(pk, lists.after)
			if !vb.Aborted && !va.Aborted && vb.Answer != filtereval.Accepted && va.Answer == filtereval.Accepted {
				o.warnings = appendNew(o.warnings, fmt.Sprintf("after this plan the firewall filter %s (applied on %s) accepts ssh (tcp port 22) from every address, %s included: check that is meant",
					wf.name, w, probe))
			}
		}
	}
	if !fromGiven {
		why := "no usable --from address was given: whether the firewall filter " + wf.name + " (applied on " + strings.Join(where, "; ") +
			") still accepts the address you are logged in from was not checked"
		if p.opt.Apply {
			return "the address tacctl reaches the device from is not known, so " + strings.TrimPrefix(why, "no usable --from address was given: ")
		}
		o.warnings = appendNew(o.warnings, why+" (--from <address>); apply checks it with the address it connects from")
	}
	return ""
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
				ends = ends || k == "then" && blocks.IsTerminating(w) && w != "next term"
			}
			if !from && ends {
				o.warnings = appendNew(o.warnings, "the term "+t.name+" of the firewall filter "+wf.name+" ("+wf.fam+") stands after the term "+e.name+
					", which matches every packet: it is never reached")
				break
			}
		}
	}
}

// fwWhere is an attachment in words.
func fwWhere(at filtereval.Attachment) string {
	if at.Kind == filtereval.Other {
		return "a statement tacctl does not read as an application ('" + strings.TrimPrefix(at.Stmt, "set ") + "')"
	}
	return at.Where()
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
