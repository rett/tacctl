package blocks

// The draft of 'block adopt policy-options': the prefix-list entries of a
// device's own 'show configuration policy-options | display set', turned into
// the text of a block to prune. Only prefix-list entries are taken; every
// other statement of the hierarchy (a policy-statement, a community, an
// as-path, a prefix list written as apply-path, ...) is the device's own and
// is named as left out by the kind it is, with a count and never a line each,
// so a device with a large policy does not flood the draft.
//
// An entry that is inactive on the device (a 'deactivate' line covers it) is
// not adopted: the block would state a statement the device does not hold
// live.

import (
	"fmt"
	"sort"
	"strings"
)

// AdoptPolicyOptions is the draft of a policy-options block from raw, the text
// of 'show configuration policy-options | display set', with the same meaning
// of same and up as AdoptSNMP: an entry the block in force at the level
// (same) or the layer beneath (up) states already is not repeated.
func AdoptPolicyOptions(raw string, same, up *PolicyOptionsBlock, layer Layer) AdoptResult {
	var res AdoptResult
	dev := &PolicyOptionsBlock{}
	outside := map[string]int{}
	var inactive []string
	var refused int
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "deactivate policy-options"):
			inactive = append(inactive, strings.TrimPrefix(line, "deactivate "))
			continue
		case !strings.HasPrefix(line, "set policy-options "):
			continue
		}
		w, ok := deviceWords(line)
		if !ok {
			outside["statement"]++
			continue
		}
		kind := "statement"
		if len(w) > 2 {
			kind = w[2].s
		}
		if len(w) != 5 || w[2].s != "prefix-list" || w[3].quoted || w[4].quoted || w[3].comment || w[4].comment {
			outside[kind]++
			continue
		}
		stmt := "set policy-options prefix-list " + w[3].s + " " + w[4].s
		b, fs := ParsePolicyOptions(stmt + "\n")
		if HasErrors(fs) {
			// an entry the grammar refuses (a /0, host bits, a name that is
			// too long, an apply-path)
			refused++
			continue
		}
		for _, l := range b.Lists {
			for _, e := range l.Entries {
				dst := dev.List(l.Name)
				if dst == nil {
					dev.Lists = append(dev.Lists, PrefixList{Name: l.Name})
					dst = &dev.Lists[len(dev.Lists)-1]
				}
				dst.Entries = append(dst.Entries, e)
			}
		}
	}
	// an entry covered by a deactivate line is inactive: the list, the
	// entry, or the whole hierarchy
	inactiveCount := 0
	live := &PolicyOptionsBlock{}
	for _, l := range dev.Lists {
		for _, e := range l.Entries {
			if coveredByDeactivate(inactive, l.Name, e.Prefix.String()) {
				inactiveCount++
				continue
			}
			dst := live.List(l.Name)
			if dst == nil {
				live.Lists = append(live.Lists, PrefixList{Name: l.Name})
				dst = &live.Lists[len(live.Lists)-1]
			}
			dst.Entries = append(dst.Entries, e)
		}
	}
	incl := &PolicyOptionsBlock{}
	already := 0
	has := func(b *PolicyOptionsBlock, name string, e PrefixEntry) bool {
		l := b.List(name)
		if l == nil {
			return false
		}
		for _, x := range l.Entries {
			if x.Prefix == e.Prefix {
				return true
			}
		}
		return false
	}
	for _, l := range live.Lists {
		for _, e := range l.Entries {
			if has(same, l.Name, e) || has(up, l.Name, e) {
				already++
				continue
			}
			dst := incl.List(l.Name)
			if dst == nil {
				incl.Lists = append(incl.Lists, PrefixList{Name: l.Name})
				dst = &incl.Lists[len(incl.Lists)-1]
			}
			dst.Entries = append(dst.Entries, PrefixEntry{Prefix: e.Prefix})
		}
	}
	res.Text = incl.String(false)
	res.Statements = len(PolicyOptionsStatements(incl))
	res.Objects = len(incl.Lists)

	note := func(n int, format string, a ...any) {
		if n > 0 {
			res.Notes = append(res.Notes, fmt.Sprintf(format, a...))
		}
	}
	if len(outside) > 0 {
		kinds := make([]string, 0, len(outside))
		for k := range outside {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		var parts []string
		total := 0
		for _, k := range kinds {
			parts = append(parts, fmt.Sprintf("%s %d", k, outside[k]))
			total += outside[k]
		}
		res.Notes = append(res.Notes, fmt.Sprintf("outside what a policy-options block takes (%d %s: %s; a block takes prefix-list entries only): not adopted",
			total, count(total, "statement", "statements"), strings.Join(parts, ", ")))
	}
	note(refused, "prefix-list entries the grammar refuses (a /0, host bits set, a name over %d characters or another form): %d, not adopted", MaxPrefixListName, refused)
	note(inactiveCount, "entries that are inactive on the device (deactivated): %d, not adopted (activate them first if the block should state them)", inactiveCount)
	note(already, "entries stated already by this block or the scope's: %d, not repeated", already)
	return res
}

// coveredByDeactivate reports whether a 'deactivate policy-options ...' line
// (its words without the verb) makes the entry of the list inactive: the
// whole hierarchy, the prefix-list statement, the list or the entry itself.
func coveredByDeactivate(deactivated []string, list, prefix string) bool {
	for _, d := range deactivated {
		f := strings.Fields(d)
		switch {
		case len(f) == 1,
			len(f) == 2 && f[1] == "prefix-list",
			len(f) == 3 && f[1] == "prefix-list" && f[2] == list,
			len(f) == 4 && f[1] == "prefix-list" && f[2] == list && f[3] == prefix:
			return true
		}
	}
	return false
}
