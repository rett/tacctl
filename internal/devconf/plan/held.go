package plan

// What the guards of the policy-options, firewall and snmp sections hold
// back, as a person reads it: per filter or list and per reason, the
// statements that were not typed. Delta.Withheld keeps the flat entries
// (the JSON of 'device config plan' and the report read them); Delta.Held
// is the same, grouped, for the lines of an apply.

import (
	"strings"

	"github.com/rett/tacctl/internal/devconf"
)

// Held is the statements one reason holds back on one filter or list.
type Held struct {
	// Subject is what the statements belong to: "the firewall filter edge-in
	// (inet)", "the prefix list mgmt-hosts", "the SNMP clients".
	Subject string `json:"subject"`
	// Why is the reason, said once.
	Why string `json:"why"`
	// Statements are the lines that were not typed (a delete for a removal),
	// a secret's value elided.
	Statements []string `json:"statements"`
}

// addHeld adds one statement to the group of its subject and reason (a new
// group when there is none yet), once.
func addHeld(hs []Held, subject, why, stmt string) []Held {
	for i := range hs {
		if hs[i].Subject == subject && hs[i].Why == why {
			hs[i].Statements = appendNew(hs[i].Statements, stmt)
			return hs
		}
	}
	return append(hs, Held{Subject: subject, Why: why, Statements: []string{stmt}})
}

// HeldBack is everything the guards of the block's sections did not type, per
// filter or list and reason, in the order they were found: the removals, the
// entries added to a list, the SNMP clients and the statements of a filter,
// deactivated ones and those the login's class cannot see included. A plan or an apply
// that types nothing says so with it, one that types the rest says what it
// left out.
func (d Delta) HeldBack() []Held { return d.Held }

// heldSections are the sections whose every Delta.Withheld entry has its
// Delta.Held: what one of them does not type is said by the line, the summary
// and the JSON of an apply, which read Held alone.
var heldSections = map[string]bool{
	devconf.SectionSNMP: true, devconf.SectionSystem: true,
	devconf.SectionPolicyOptions: true, devconf.SectionFirewall: true,
}

// heldWhy is the reason of a Delta.Withheld prefix ("<reason>, not typed
// (<detail>): ") as a group says it: the words before it say "not typed".
func heldWhy(prefix string) string {
	return strings.Replace(strings.TrimSuffix(prefix, ": "), ", not typed", "", 1)
}

// hiddenWhyPrefix starts the reason of a statement the login's class cannot
// see.
const hiddenWhyPrefix = "not visible to class "

// hiddenWhy is the reason a statement under the rule's hierarchy is not typed
// by a login of the class.
func (c *Class) hiddenWhy(r ClassRule) string {
	return hiddenWhyPrefix + c.Name + ": '" + r.Prefix + "' (" + strings.Join(r.Bits, ", ") + ")"
}

// heldStatement is a statement of the comparison as a group names it: the
// delete of one the rendering requires absent, else the statement.
func heldStatement(x jl) string {
	if x.required {
		return "delete " + joinTokens(x.path)
	}
	return displayStem(x)
}

// sectionSubject is the subject of what is held back of a section whatever it
// belongs to.
func sectionSubject(name string) string { return "the " + name + " section" }

// fwSubject is the subject of a filter's held statements.
func fwSubject(fam, name string) string {
	return "the firewall filter " + name + " (" + fam + ")"
}

// listSubject is the subject of a prefix list's held statements.
func listSubject(list string) string { return "the prefix list " + list }

// snmpHeldSubject is the subject of an SNMP client that is held back (one an
// add line states, or the removal of one): the
// community's label is the secret's own stem, so the statement carries it
// and the subject does not.
const snmpHeldSubject = "the SNMP clients"

// listSubjectOf is the subject of a policy-options statement ("set
// policy-options prefix-list L ..."), the section's own when it is not a
// list's.
func listSubjectOf(text string) string {
	t := splitTokens(text)
	if len(t) >= 4 && t[1] == "policy-options" && t[2] == "prefix-list" {
		return listSubject(t[3])
	}
	return "the policy-options block"
}
