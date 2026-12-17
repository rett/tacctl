package plan

// The lock-out guard of the firewall section (D339): what a filter does with
// the traffic that must keep passing, before and after the whole plan.

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/rett/tacctl/internal/blocks"
	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devconf/filtereval"
)

// fwCtx is the traffic that must keep passing: the person's login from the
// address tacctl reaches the device from, and what the authentication servers
// answer (or are asked).
type fwCtx struct {
	flows     []flow
	fromGiven bool
}

func (p *planner) fwContext(o *secOut) *fwCtx {
	c := &fwCtx{}
	if p.opt.From != "" {
		if a, err := netip.ParseAddr(p.opt.From); err == nil {
			a = a.Unmap()
			c.fromGiven = true
			for _, port := range p.loginPorts() {
				c.flows = append(c.flows, flow{what: fmt.Sprintf("the address you are logged in from (%s) reaching tcp port %d", a, port),
					peer: a, proto: filtereval.ProtoTCP, port: port, peerOpens: true})
			}
		} else {
			o.warnings = appendNew(o.warnings, "--from "+p.opt.From+" is not an address: the firewall filters were not checked for it")
		}
	}
	c.flows = append(c.flows, p.authFlows()...)
	return c
}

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

// worseThan says whether the filter's answer for the packet is for the worse:
// the packet was or may have been accepted and certainly is not now.
func worseThan(before, after filtereval.Verdict) bool {
	return before.Answer != filtereval.NotAccepted && after.Answer == filtereval.NotAccepted
}

// firewallGuard judges the filter as it would be after the plan against the
// filter as it is: for every place the filter is applied (an input and an
// output filter of any unit, lo0, a management port, a data interface, a
// statement tacctl does not read as an application), every flow of the
// context. It returns the reason to hold the filter's lines back, or "".
func (p *planner) firewallGuard(o *secOut, c *fwCtx, lists fwListSet, wf, df *fwmFilter, lines []Line, refs *devconf.FirewallRefs) string {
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
		for _, fl := range c.flows {
			if wf.fam == "inet" && !fl.peer.Is4() || wf.fam == "inet6" && !fl.peer.Is6() {
				continue
			}
			for _, pk := range fl.packets(at.Output) {
				vb, va := fb.Judge(pk, lists.before), fa.Judge(pk, lists.after)
				switch {
				case vb.Aborted:
					o.warnings = appendNew(o.warnings, fmt.Sprintf("tacctl cannot tell what the firewall filter %s (applied on %s) does with %s: %s", wf.name, w, describe(pk), vb.Why))
					continue
				case va.Aborted:
					return fmt.Sprintf("tacctl cannot tell what the firewall filter %s (applied on %s) would do with %s after the plan: %s", wf.name, w, describe(pk), va.Why)
				}
				if worseThan(vb, va) {
					hit := ""
					if len(vb.Hits) > 0 {
						hit = " by its term " + vb.Hits[0].Term
					}
					verb := "accepts"
					if vb.Answer != filtereval.Accepted {
						verb = "may accept"
					}
					msg := fmt.Sprintf("the filter %s (applied on %s) %s %s%s and would not after this plan: %s could be cut off", wf.name, w, verb, describe(pk), hit, fl.what)
					if at.Shared {
						msg += " (the unit applies other filters in the same direction, which may accept it, and tacctl does not combine them)"
					}
					return msg + fwKindWords(at)
				}
				if vb.Answer == filtereval.Accepted && va.Answer == filtereval.CannotTell {
					o.warnings = appendNew(o.warnings, fmt.Sprintf("after this plan tacctl cannot tell whether the firewall filter %s (applied on %s) still accepts %s: %s",
						wf.name, w, describe(pk), va.Why))
				}
			}
		}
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
	if !c.fromGiven {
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
