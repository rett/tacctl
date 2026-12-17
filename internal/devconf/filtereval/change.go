package filtereval

// The rule of the lock-out guard (D343): a change of a filter, or of a prefix
// list it reads, is proved harmless or it is not. For a packet that must keep
// passing it is when one of these holds:
//
//  1. The change can only widen what the filter accepts (Widens): new terms
//     that only accept, entries added to a list that only accepting terms read,
//     entries taken from a list that only discarding terms read. This needs no
//     model of the packet.
//  2. The packet does not meet the change: every term that is new, is not what
//     it was, or reads a changed list certainly does not match it, before and
//     after. (A term that is what it was and reads a changed list is also not
//     met when its address match is decided, and the same, before and after.)
//  3. The filter certainly accepts the packet afterwards.
//  4. The filter certainly did not accept it before, and no other filter or
//     statement has a say where it is applied.
//
// 1, 2 and 3 hold for a filter that is one of several (an input-list, a nested
// filter): a packet the filter does not see differently, or that it accepts, is
// let go by it as before, whatever the others do.

import (
	"net/netip"
	"slices"
	"strings"
)

// listChange is how a prefix list differs, for the packets of one family.
type listChange int

const (
	same listChange = iota
	// grew and shrank: entries were only added, only removed, and the list
	// had an entry all along (what an empty one matches is not decided).
	grew
	shrank
	// mixed: anything else, a list that is not known included.
	mixed
)

// pair is a term as it is after the change and as it was before (nil: new).
type pair struct {
	before, after *Term
	// unchanged is set when the two match and do the same, the entries of the
	// lists aside.
	unchanged bool
}

// Change is a filter before and after a plan.
type Change struct {
	before, after           *Filter
	listsBefore, listsAfter Lists
	pairs                   []pair
	// moved is set when a term is gone or the terms both have are in another
	// order.
	moved bool
	lists map[string]listChange
}

// NewChange compares the filter and the lists as they are with the filter and
// the lists as they would be.
func NewChange(before, after *Filter, listsBefore, listsAfter Lists) *Change {
	c := &Change{before: before, after: after, listsBefore: listsBefore, listsAfter: listsAfter, lists: map[string]listChange{}}
	if before == nil || after == nil {
		c.moved = true
		return c
	}
	was, is := before.active(), after.active()
	var common []string
	for _, a := range is {
		p := pair{after: a}
		if i := slices.IndexFunc(was, func(b *Term) bool { return b.Name == a.Name }); i >= 0 {
			p.before = was[i]
			p.unchanged = was[i].does() == a.does()
			common = append(common, a.Name)
		}
		c.pairs = append(c.pairs, p)
		for _, l := range a.lists() {
			c.lists[l] = compareLists(before.Family, listsBefore[l], listsAfter[l])
		}
	}
	c.moved = !slices.EqualFunc(was, common, func(t *Term, name string) bool { return t.Name == name })
	return c
}

// active are the terms that are not deactivated.
func (f *Filter) active() []*Term {
	var out []*Term
	for i := range f.Terms {
		if !f.Terms[i].inactive {
			out = append(out, &f.Terms[i])
		}
	}
	return out
}

// Lists are the prefix lists the filter's terms read.
func (f *Filter) Lists() []string {
	var out []string
	if f == nil {
		return nil
	}
	for _, t := range f.active() {
		out = append(out, t.lists()...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (t *Term) lists() []string {
	var out []string
	for _, w := range t.raw {
		out = append(out, ListsOf(w)...)
	}
	return out
}

// does is what decides the packets the term matches and what becomes of them,
// in a form that compares: its conditions in any order, its action, its
// policers and, when the action is not modelled, every word of it.
func (t *Term) does() string {
	lines := func(ws [][]string) string {
		var out []string
		for _, w := range ws {
			out = append(out, strings.Join(w, "\x00"))
		}
		slices.Sort(out)
		return strings.Join(out, "\x01")
	}
	act := t.action()
	s := []string{lines(t.raw), t.nested, string(rune('0' + act)), strings.Join(t.limits(), "\x01")}
	if act == actUnknown {
		s = append(s, lines(t.then))
	}
	return strings.Join(s, "\x02")
}

// compareLists says how a list differs for a filter of the family: the entries
// of the other address family are no part of an inet or inet6 filter.
func compareLists(family string, before, after List) listChange {
	entries := func(l List) []string {
		var out []string
		for _, p := range l.Entries {
			if family == "inet" && !p.Addr().Is4() || family == "inet6" && p.Addr().Is4() {
				continue
			}
			out = append(out, p.Masked().String())
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	b, a := entries(before), entries(after)
	within := func(x, y []string) bool {
		return !slices.ContainsFunc(x, func(e string) bool { return !slices.Contains(y, e) })
	}
	switch {
	case slices.Equal(b, a) && before.Known == after.Known:
		return same
	case !before.Known || !after.Known || len(b) == 0 || len(a) == 0:
		return mixed
	case within(b, a):
		return grew
	case within(a, b):
		return shrank
	}
	return mixed
}

// readsChanged says whether the term reads a list that differs.
func (c *Change) readsChanged(t *Term) bool {
	return slices.ContainsFunc(t.lists(), func(l string) bool { return c.lists[l] != same })
}

// Touched says whether anything the filter decides by differs at all.
func (c *Change) Touched() bool {
	return c.moved || slices.ContainsFunc(c.pairs, func(p pair) bool { return !p.unchanged || c.readsChanged(p.after) })
}

// Widens says whether the change can only widen what the filter accepts,
// whatever the rest of it says (1 of the rule). It is strict: anything that is
// not one of the three forms, or not understood, is no.
func (c *Change) Widens() bool {
	if c.moved || c.before.Unsure || c.after.Unsure {
		return false
	}
	for _, p := range c.pairs {
		t := p.after
		switch {
		case p.before == nil:
			// a new term: a stated accept, and nothing that may drop
			stated := slices.ContainsFunc(t.then, func(w []string) bool { return w[0] == "accept" })
			if !stated || t.action() != actAccept || len(t.limits()) > 0 {
				return false
			}
		case !p.unchanged:
			return false
		default:
			for _, l := range t.lists() {
				how := c.lists[l]
				if how == same {
					continue
				}
				plain := !slices.ContainsFunc(t.from, func(x cond) bool { return x.except || x.bad }) &&
					slices.ContainsFunc(t.from, func(x cond) bool { return x.list == l })
				accepts := how == grew && t.action() == actAccept && len(t.limits()) == 0
				discards := how == shrank && t.action() == actDiscard
				if !plain || !accepts && !discards {
					return false
				}
			}
		}
	}
	return true
}

// meets is the first term of the change that the packet meets, or may ("" when
// it meets none: 2 of the rule).
func (c *Change) meets(pk Packet) string {
	for _, p := range c.pairs {
		changed := !p.unchanged || c.readsChanged(p.after)
		if !changed || p.after.matches(pk, c.listsAfter) == no && (p.before == nil || p.before.matches(pk, c.listsBefore) == no) {
			continue
		}
		if p.unchanged && c.sameAddresses(p.after, pk) {
			continue
		}
		return p.after.Name
	}
	return ""
}

// sameAddresses says whether every address match of the term that reads a
// changed list is decided for the packet, and the same before and after.
func (c *Change) sameAddresses(t *Term, pk Packet) bool {
	if t.unsure || t.nested != "" {
		return false
	}
	for _, kind := range []string{"source", "destination", "either"} {
		if !slices.ContainsFunc(t.from, func(x cond) bool { return x.kind == kind && x.list != "" && c.lists[x.list] != same }) {
			continue
		}
		b, a := t.address(kind, pk, c.listsBefore), t.address(kind, pk, c.listsAfter)
		if b != a || a == maybe {
			return false
		}
	}
	// a list named by a condition that is no address match is not placed
	for _, l := range t.lists() {
		if c.lists[l] != same && !slices.ContainsFunc(t.from, func(x cond) bool { return x.list == l }) {
			return false
		}
	}
	return true
}

// Finding is what the rule says of one packet.
type Finding struct {
	// Safe is set when the change is proved harmless for the packet.
	Safe bool
	// Meets is the term of the change the packet meets, or may ("" when the
	// terms themselves were moved).
	Meets         string
	Before, After Verdict
}

// Judge asks the rule about one packet. alone says whether the filter alone
// decides where it is applied. (That the change only widens is the caller's to
// ask first: it needs no packet.)
func (c *Change) Judge(pk Packet, alone bool) Finding {
	f := Finding{Before: c.before.Judge(pk, c.listsBefore), After: c.after.Judge(pk, c.listsAfter)}
	if f.After.Answer == Accepted {
		// a policer the packet did not go through before may drop it
		for k, m := range f.After.limited {
			if f.Before.limited[k] < m {
				name, _, _ := strings.Cut(k, "\x00")
				f.After.Answer, f.After.Why = CannotTell, "term "+name+" sends it through a policer it does not go through now"
			}
		}
	}
	if !c.moved {
		f.Meets = c.meets(pk)
	}
	f.Safe = !c.moved && f.Meets == "" || f.After.Answer == Accepted || alone && f.Before.Answer == NotAccepted
	return f
}

// Wider is an entry of the list that covers the prefix and is not the prefix
// itself, and whether there is one.
func (l List) Wider(pf netip.Prefix) (netip.Prefix, bool) {
	for _, e := range l.Entries {
		if e.Bits() < pf.Bits() && e.Contains(pf.Addr()) {
			return e, true
		}
	}
	return netip.Prefix{}, false
}
