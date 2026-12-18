package plan

// The clients an add line of the Junos snmp block states (D336): one client
// of a community tacctl does not own. The plan types the line where the
// device lacks it and removes nothing of the community. A client is never
// typed where it could shut out the addresses that poll the device today
// (a community that has no client answers every address, and its first
// client would close it to the others), where the address belongs in a list
// the community names, or where the device cannot be read well enough to
// tell: the line is held back, named, and the way out is said.

import (
	"strings"

	"github.com/rett/tacctl/internal/devconf"
)

// The reasons the plan does not type a client an add line states, as the
// prefix of a Delta.Withheld entry (the statement follows it).
const (
	addedOpenPrefix   = "community with no client, not typed (its first client would shut out every other address): "
	addedListPrefix   = "community that uses a client list, not typed (the address belongs in that list): "
	addedFlagPrefix   = "client the device holds with another flag, not typed (tacctl removes nothing): "
	addedMaskedPrefix = "community of a device whose secrets this login is shown masked, not typed (whether it has the community and a client cannot be told): "
	addedGroupPrefix  = "community a configuration group supplies, not typed (its clients cannot be told from here): "
)

// addedActions is what the report says of an item held back for each of the
// reasons above.
var addedActions = map[string]string{
	addedOpenPrefix: "Not typed: the community has no client on the device, so it answers every address, and this first client would shut out every other poller. " +
		"State the community with set in the block (tacctl then owns it whole), or add the client by hand.",
	addedListPrefix: "Not typed: the community uses a client list on the device: add the address to that list by hand " +
		"(a policy-options block adds it when the list is a prefix list).",
	addedFlagPrefix: "Not typed: the device holds this client with another flag (restrict), and tacctl removes nothing: change it by hand.",
	addedGroupPrefix: "Not typed: a configuration group supplies the community (or a statement of it), so its clients cannot be told from the device's own: " +
		"change the group by hand, or state the community with set in the block.",
	addedMaskedPrefix: "Not typed: this login is shown the device's secrets masked, so whether the device has the community, and a client in it, cannot be told: " +
		"pull again with a login that sees them.",
}

// addedCommunityKept is the note of a statement of the device's community
// that an add line states clients of: it is the device's own.
const addedCommunityKept = "the community is only added to by the SNMP block: its other statements are the device's own"

// addedPrefixes are the Withheld prefixes of the held-back clients.
var addedPrefixes = []string{addedOpenPrefix, addedListPrefix, addedFlagPrefix, addedMaskedPrefix, addedGroupPrefix}

// addedClient decides what the plan does with a client of a community the
// block adds to, missing from the device (x, a statement of the comparison):
// the prefix of the Withheld entry when it is held back ("" when it is
// typed) and the warning that says why. The warning of a community the line
// creates comes with the empty prefix. The device's state is read from the
// comparison lines of the community (the label is the name in them).
func (p *planner) addedClient(live []jl, x jl) (prefix, why string) {
	label := x.path[2]
	var present, permit, list, flagged, group bool
	for _, y := range live {
		if len(y.path) < 3 || y.path[0] != "snmp" || y.path[1] != "community" || y.path[2] != label {
			continue
		}
		if y.op != devconf.OpSame && y.op != devconf.OpExtra && y.op != devconf.OpNotVisible {
			continue
		}
		// a statement of the community, deactivated or not, and a bare
		// 'set snmp community <string>' too, says the device has it
		present = true
		if !p.inPlain(devconf.SectionSNMP, y.stem) {
			group = true
		}
		// a client or a list the device holds deactivated is not in force; a
		// client whose restrict flag alone is deactivated is let in, and a set
		// of the plain client would change nothing of it
		off := len(y.path) == 6 && permitClient(live, y.path)
		if y.deact || len(y.path) < 4 || deactivatedOver(live, y.path) && !off {
			continue
		}
		switch y.path[3] {
		case "client-list-name":
			list = true
		case "clients":
			if len(y.path) == 5 || off {
				permit = true
			}
			if len(y.path) >= 5 && len(x.path) >= 5 && y.path[4] == x.path[4] && len(y.path) != len(x.path) {
				flagged = true
			}
		}
	}
	switch {
	case deactivatedOver(live, x.path):
		// the device holds the community or the client deactivated: a set
		// does not make it live (the comparison names the deactivate line)
		return deactivatedWithheldPrefix, ""
	case !p.cur.SecretsVisible:
		return addedMaskedPrefix, "this login is shown the device's secrets masked, so whether the device has community " + label +
			" and a client in it cannot be told: its client is not typed; pull again with a login that sees them, or add it by hand"
	case !present:
		return "", "community " + label + " is not on this device: the line that adds its client creates it, with that client only and read-only (the Junos default); " +
			"state the community with set in the block to give it more"
	case group:
		return addedGroupPrefix, "community " + label + " (or a statement of it) is supplied by a configuration group on this device: its clients cannot be told from the device's own, " +
			"so its client is not typed; change the group by hand, or state the community with set in the block"
	case list:
		return addedListPrefix, "community " + label + " uses a client list on this device: its client is not typed, the address belongs in that list " +
			"(add it by hand; a policy-options block adds it when the list is a prefix list)"
	case flagged:
		return addedFlagPrefix, "the device holds a client of community " + label + " with another flag (restrict) than the block states: tacctl removes nothing, " +
			"so it is not typed; change it by hand"
	case !permit:
		return addedOpenPrefix, "community " + label + " has no client on this device, so it answers every address, and its first client would shut out every other poller: " +
			"not typed. State the community with set in the block (tacctl then owns it whole), or add the client by hand"
	}
	return "", ""
}

// addedLabel reports whether the label names a community the rendering only
// adds clients to.
func (p *planner) addedLabel(label string) bool {
	sec := p.expected(devconf.SectionSNMP)
	if len(sec.Added) == 0 {
		return false
	}
	byLabel, _ := devconf.CommunityLabels(devconf.FamilyJunos, sec.Lines)
	name := byLabel[label]
	if name == "" {
		return false
	}
	for i, l := range sec.Lines {
		if i < len(sec.Added) && sec.Added[i] {
			t := splitTokens(strings.TrimPrefix(strings.TrimSpace(l), "set "))
			if len(t) >= 3 && t[0] == "snmp" && t[1] == "community" && t[2] == name {
				return true
			}
		}
	}
	return false
}

// addedBackoutNote is the line of the back-out region that goes with the
// deletion of a client the plan added to a community the device had.
const addedBackoutNote = "look at the community's remaining clients first: if this is the last one, deleting it leaves a community with no client, which answers every address"
