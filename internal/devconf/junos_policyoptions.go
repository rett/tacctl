package devconf

// The Junos policy-options section: the prefix lists the policy-options block
// names, as 'display set' prints them and as the block renders them, in one
// compared form.
//
//   - Only the lists the rendering names are extracted: the device's other
//     lists, and every other statement of policy-options (a policy-statement,
//     a community), are its own and are never part of the section, so they can
//     never make it differ. The other entries of a list the rendering names
//     are extracted too, and are the device's own (unmanaged: unmanaged.go).
//   - A prefix is compared canonically: Junos prints 192.0.2.50/32, an IPv6
//     prefix in lower case and compressed, and the rendering's text, written
//     any other way the grammar admits, is brought to the same form
//     (canonPolicyPrefix).
//   - An entry that is inactive on the device does not read as present: a
//     'deactivate' line that covers it (the entry, its list, the prefix-list
//     statement or the whole of policy-options) takes its 'set' statement out
//     of the section, and the deactivate line stays in it, as a statement the
//     rendering does not have. The comparison then says the entry is missing
//     and that something is deactivated; the plan never types an 'activate'.

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/rett/tacctl/internal/devices"
)

// canonPolicyPrefix puts the prefix of a 'policy-options prefix-list <name>
// <prefix>' statement in the form the device prints it. Anything else, and a
// word that is not a prefix, is left as it is.
func canonPolicyPrefix(s []token) {
	if len(s) != 4 || s[0].s != "policy-options" || s[1].s != "prefix-list" || s[3].quoted {
		return
	}
	if pfx, err := netip.ParsePrefix(s[3].s); err == nil {
		s[3].s = pfx.String()
	}
}

// canonSNMPClient puts the prefix of a 'snmp community <string> clients
// <prefix> [restrict]' statement in the form the device prints it (an IPv6
// prefix in lower case and compressed), so that the client an add line states
// and the one the device holds compare as one. Anything else, and a word that
// is not a prefix, is left as it is.
func canonSNMPClient(s []token) {
	if len(s) < 5 || s[0].s != "snmp" || s[1].s != "community" || s[3].s != "clients" || s[4].quoted {
		return
	}
	if pfx, err := netip.ParsePrefix(s[4].s); err == nil {
		s[4].s = pfx.String()
	}
}

// activePolicyOptions is the statements of the policy-options section without
// the 'set' statements a deactivate line of the device covers, and with the
// deactivate lines that cover more than a list (the whole prefix-list
// statement, or the whole of policy-options), which the section's own
// classification cannot name.
func activePolicyOptions(got, section []stmt) []stmt {
	var covers [][]string
	var broad []stmt
	for _, x := range got {
		if len(x.path) == 0 || x.path[0] != "policy-options" || len(x.text) < 11 || x.text[:11] != "deactivate " {
			continue
		}
		if len(x.path) >= 2 && x.path[1] != "prefix-list" {
			continue // another statement of the hierarchy: not the lists'
		}
		covers = append(covers, x.path)
		if len(x.path) < 3 {
			broad = append(broad, x)
		}
	}
	if len(covers) == 0 {
		return section
	}
	var out []stmt
	for _, x := range section {
		if x.text[:4] == "set " && slices.ContainsFunc(covers, func(c []string) bool {
			return len(c) <= len(x.path) && slices.Equal(c, x.path[:len(c)])
		}) {
			continue
		}
		out = append(out, x)
	}
	for _, b := range broad {
		if !slices.ContainsFunc(out, func(x stmt) bool { return x.stem == b.stem }) {
			out = append(out, b)
		}
	}
	return out
}

// policyListsOf are the names of the prefix lists the rendering's statements
// state, in the order of their first statement, then the lists only a removal
// names.
func policyListsOf(sec devices.Section) []string {
	var out []string
	for _, l := range sec.Lines {
		f := strings.Fields(l)
		if len(f) >= 4 && f[0] == "set" && f[1] == "policy-options" && f[2] == "prefix-list" && !slices.Contains(out, f[3]) {
			out = append(out, f[3])
		}
	}
	for _, r := range sec.Removals {
		if len(r.Words) == 4 && r.Words[0] == "policy-options" && r.Words[1] == "prefix-list" && !slices.Contains(out, r.Words[2]) {
			out = append(out, r.Words[2])
		}
	}
	return out
}

// withoutPolicyLists is the rendering's section without the statements of the
// named lists (every per-line slice follows the lines).
func withoutPolicyLists(sec devices.Section, drop []string) devices.Section {
	if len(drop) == 0 {
		return sec
	}
	out := sec
	out.Removals = slices.DeleteFunc(slices.Clone(sec.Removals), func(r devices.Removal) bool {
		return len(r.Words) == 4 && slices.Contains(drop, r.Words[2])
	})
	out.Lines, out.Secret, out.Block, out.Added, out.Origin = nil, nil, nil, nil, nil
	for i, l := range sec.Lines {
		f := strings.Fields(l)
		if len(f) >= 4 && f[0] == "set" && f[1] == "policy-options" && f[2] == "prefix-list" && slices.Contains(drop, f[3]) {
			continue
		}
		out.Lines = append(out.Lines, l)
		if sec.Secret != nil {
			out.Secret = append(out.Secret, markAt(sec.Secret, i))
		}
		if sec.Block != nil {
			out.Block = append(out.Block, markAt(sec.Block, i))
		}
		if sec.Added != nil {
			out.Added = append(out.Added, markAt(sec.Added, i))
		}
		if sec.Origin != nil {
			o := ""
			if i < len(sec.Origin) {
				o = sec.Origin[i]
			}
			out.Origin = append(out.Origin, o)
		}
	}
	return out
}
