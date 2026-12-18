package devconf

// Extract, Normalise and Compare (D62, D64).

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"

	"github.com/rett/tacctl/internal/devices"
)

// Extracted is what a device's configuration text holds of the managed
// sections.
type Extracted struct {
	// Vendor is the family the text was read as (junos or ios).
	Vendor string
	// Sections has the managed sections by name (the system section only
	// when the rendering has one, and on Junos); one with no statement on
	// the device has no Lines. Lines are in the compared form (see
	// Normalise): a secret's value is not in them, whatever the device
	// printed (encrypted, hashed or masked), and Secret marks the lines
	// that carried one.
	Sections map[string]devices.Section
	// SecretsVisible is whether the login that read the text could see the
	// device's secrets. Junos shows a class without the secret permission
	// its secrets masked ('/* SECRET-DATA */') and omits a server's secret
	// altogether, so it is false when a statement of the text holds the
	// masking comment, and true otherwise (always true for IOS). The caller
	// knows better when it knows the login's class: ExtractWith takes the
	// value and the field may be set after.
	SecretsVisible bool
	// ArchiveFS is, for IOS, the file system of the device's 'archive' /
	// 'path' statement ('flash:', 'bootflash:', 'disk0:'; only the part up to
	// and including the colon, so no host or credential of a remote path is
	// ever kept); empty when the text has none. The plan's restore point
	// (0.2.7) is the one reader. It is no section and never compared.
	ArchiveFS string
	// Hostname is the device's own name as its configuration states it: for
	// Junos 'system host-name', with 'system domain-name' appended when the
	// name has no dot; for IOS and IOS-XE the 'hostname' line (0.2.17);
	// "" for a text that has none and for a WTI unit. It is no section and
	// never compared; 'device sync' (0.2.9, Junos only) and 'device enroll'
	// (0.2.17) are the readers.
	Hostname string
	// Interfaces are the addresses of the device's interfaces as its
	// configuration states them (0.2.23, D314); nil for a record made before
	// 0.2.23 and for a WTI unit. They are no section and never compared as
	// statements; the check of the source of the AAA client reads them.
	Interfaces *InterfaceFacts
	// PolicyLists are the prefix lists of the policy-options section the text
	// was read for, sorted: the lists the rendering named at the time (a
	// section holds the entries of those lists only, so a list the rendering
	// names later is no list that is empty here: it was not read). Nil for a
	// text read with no policy-options block and for a record that does not
	// say (made before the field, or by a tacctl without the block): none read.
	PolicyLists []string
	// PolicyVisible is whether the login that read the text could see the
	// policy-options hierarchy: false when its class lacks the routing bit
	// (the device shows it nothing of the hierarchy, so an empty section says
	// nothing), nil when that is not known (a local account, a class that
	// cannot be told). Junos only.
	PolicyVisible *bool
	// Removals are the entries the rendering required to be absent when the
	// text was read, as the record has them (a statement without the verb, a
	// community's string as its label): a removal that is not here was stated
	// after the read, and a plan says to pull. Junos only.
	Removals []string
	// Refs is what the read recorded of the use of the prefix lists the
	// rendering requires an entry absent from; nil when it looked for none (a
	// record made before, or a rendering with no such removal).
	Refs *PolicyRefs
	// FWRefs is what the read recorded of where the filters of the firewall
	// section are applied and which prefix lists they read; nil for a text
	// read with no firewall block and for a record made before.
	FWRefs *FirewallRefs
}

// Options are the optional inputs of ExtractWith.
type Options struct {
	// Expected is devices.Managed's result for the device: it says which
	// named objects are tacctl's and claims the statements it renders.
	Expected []devices.Section
	// SecretsVisible overrides what the text suggests (nil: derive it).
	SecretsVisible *bool
	// PolicyVisible is Extracted.PolicyVisible, from the caller: the text
	// cannot say what the login could see.
	PolicyVisible *bool
	// Unseen are the hierarchies the login is known not to be shown
	// (Reading.Unseen), from the caller.
	Unseen []string
}

// Extract returns the managed sections of a device's configuration
// text: Junos 'show configuration | display inheritance no-comments |
// display set', IOS/IOS-XE 'show running-config', or a WTI unit's document
// of captured menu pages (one screen per '# page: /N > 28' header; see
// wti.go). A section is the
// statements under its hierarchy (plan D62): the system's AAA keys, the
// login classes and users, the management filter, 'snmp', 'system services
// netconf' on Junos, and the login message, domain, time zone, name servers
// and NTP where the rendering has a system section (a login message is kept
// as a mark of its size and a digest, never as text); 'aaa', the server
// blocks, 'username', 'privilege', the management ACL and the VTY
// 'access-class', 'snmp-server' and 'netconf-yang' on IOS.
//
// The optional expected sections (devices.Managed's result for the device)
// say which named objects are tacctl's, so a login class, a filter or an
// ACL of the operator's own is not reported as a stray, and claim the
// statements they render wherever they sit. Without them the classes and
// users are all kept, and the filters and ACLs the device applies on lo0,
// the VTY lines and SNMP, and tacctl's default names.
//
// What Extract returns holds no secret value (a departure from plan 6,
// which had the encrypted keys in the sections file and the diff): a secret
// is compared by presence, and a value kept is a value that can be read
// back from the store or a --json document.
//
// ErrParse (wrapped) is returned when the text is not a configuration of
// the vendor, ErrUnsupportedVendor for a vendor with no extractor.
func Extract(vendor, raw string, expected ...devices.Section) (Extracted, error) {
	return ExtractWith(vendor, raw, Options{Expected: expected})
}

// ExtractWith is Extract with its options.
func ExtractWith(vendor, raw string, opt Options) (Extracted, error) {
	fam, err := Family(vendor)
	if err != nil {
		return Extracted{}, err
	}
	switch fam {
	case FamilyJunos:
		ext, err := junosExtract(raw, opt.Expected, opt.SecretsVisible, opt.Unseen)
		if err == nil {
			ext.Hostname = JunosHostName(raw)
			ext.PolicyVisible = opt.PolicyVisible
		}
		return ext, err
	case FamilyWTI:
		return wtiExtract(raw, opt.Expected, opt.SecretsVisible)
	}
	ext, err := ciscoExtract(raw, opt.Expected, opt.SecretsVisible)
	if err == nil {
		ext.Hostname = IOSHostName(raw)
	}
	return ext, err
}

// Normalise puts a section, rendered or extracted, in the form Compare
// compares: one canonical statement per line, bracket lists and blocks
// expanded, Cisco submodes joined to their context, a secret's value
// elided (the line holds its stem) and Secret set, a repeated statement
// dropped (a secret statement is kept as it comes: they are compared as a
// multiset). Its output holds no secret value and is safe to print.
func Normalise(vendor string, s devices.Section) (devices.Section, error) {
	fam, err := Family(vendor)
	if err != nil {
		return devices.Section{}, err
	}
	return toSection(s.Name, uniq(canonFor(fam)(s.Lines, s.Secret, newLabels(fam, s.Lines)))), nil
}

// Elide returns the statements of lines as Normalise shows them: the
// secret's value left out. A line can expand to several statements.
func Elide(vendor string, lines []string, secret []bool) ([]string, error) {
	return ElideIn(vendor, lines, secret, lines)
}

// ElideIn is Elide for lines of a rendering: a community's name is labelled
// as in the whole rendered section (devices.Managed's lines), so one line
// elided alone has the label the comparison gives it.
func ElideIn(vendor string, lines []string, secret []bool, rendered []string) ([]string, error) {
	fam, err := Family(vendor)
	if err != nil {
		return nil, err
	}
	return toSection("", uniq(canonFor(fam)(lines, secret, newLabels(fam, rendered)))).Lines, nil
}

// Fingerprint is the SHA-256 of a section's statements in the compared form
// (order does not matter), hex: it changes with the section's statements,
// not with a secret's value, and it reveals none.
func Fingerprint(vendor string, s devices.Section) (string, error) {
	n, err := Normalise(vendor, s)
	if err != nil {
		return "", err
	}
	texts := slices.Clone(n.Lines)
	slices.Sort(texts)
	sum := sha256.Sum256([]byte(strings.Join(texts, "\n")))
	return hex.EncodeToString(sum[:]), nil
}

// State is the outcome of comparing one section (D64).
type State string

const (
	// StateOK: every expected statement is on the device and nothing else is
	// in the section's hierarchy but the device's own statements the planner
	// keeps by rule (SectionResult.Unmanaged counts them).
	StateOK State = "ok"
	// StateDiffers: a statement is missing, extra or out of order.
	StateDiffers State = "differs"
	// StateMissing: nothing of the section is on the device.
	StateMissing State = "missing"
	// StateNA: tacctl renders nothing for the section.
	StateNA State = "n/a"
	// StateNotVisible: everything expected is a secret the login could not
	// read, so nothing can be said.
	StateNotVisible State = "not visible"
)

// The Op of a DiffLine.
const (
	// OpMissing: expected, not on the device.
	OpMissing byte = '-'
	// OpExtra: on the device, not expected.
	OpExtra byte = '+'
	// OpSame: on both sides (a secret by presence).
	OpSame byte = '='
	// OpNotVisible: an expected secret the device omits from this login's
	// text (a Junos server's secret); not a difference.
	OpNotVisible byte = '?'
	// OpOrder: statements both sides have, in another order (a Junos
	// authentication order or the terms of a filter; the entries of an
	// ACL).
	OpOrder byte = '!'
	// OpInfo: a statement on the device in a section tacctl renders
	// nothing for; informational, not a difference.
	OpInfo byte = '~'
)

// DiffLine is one statement of a comparison. Text never holds a secret's
// value.
type DiffLine struct {
	Op     byte
	Text   string
	Secret bool
	// Unmanaged marks an extra ('+') statement that is the device's own,
	// kept by rule: not a difference.
	Unmanaged bool
	// Required marks an extra ('+') statement that the rendering requires to
	// be absent (an 'absent' line of a block, D337): a difference, never the
	// device's own, and the one statement a plan may delete under its rows.
	Required bool
	// Why, on an extra ('+') statement, says why the device's own source of
	// the AAA client is a difference all the same: it names an address or an
	// interface the device does not have (D314).
	Why string
}

// SectionResult is the comparison of one section.
type SectionResult struct {
	Name  string
	State State
	// Lines are the statements: expected ones in the rendered order ('='
	// or '-' or '?'), then the device's extra ones ('+'), then the order
	// findings ('!'); for a section tacctl renders nothing for, the
	// device's statements as '~'.
	Lines []DiffLine
	// NotVisible counts the '?' lines: statements that could not be
	// checked because the login cannot read secrets.
	NotVisible int
	// Notes are findings that are not drift: the management filter exists
	// but is not applied on lo0 (the operator's step), IOS lines that
	// 'show running-config' does not print.
	Notes []string
	// Unmanaged counts the '+' lines that are the device's own statements,
	// kept by rule (another community, a trap group, the SNMP name): with
	// nothing else different the section is ok all the same.
	Unmanaged int
	// UnreadLists are the lists of the policy-options block the record did not
	// read (the block names them, the pull that made the record did not): they
	// are left out of the comparison, and the plan says to pull. Empty for any
	// other section and when every list was read.
	UnreadLists []string
	// UnreadFilters are the filters of the firewall block ("<family> <name>")
	// the record did not look at (the block names them now, the pull did not
	// know them): a filter the pull did not read is not a filter the device
	// lacks, so nothing of it is compared, planned or backed out until the
	// next pull. Empty for any other section.
	UnreadFilters []string
	// Hidden is a policy-options section the login of the pull could not see
	// (its class lacks the routing bit) and that was read empty: nothing of it
	// is compared, the device may hold lists that login was not shown.
	Hidden bool
	// Doubt is a policy-options section that was read empty and compared as
	// empty although the pull could not say whether its login could see the
	// hierarchy (a local account): the lists the device holds, if any, were
	// perhaps not shown.
	Doubt bool
}

// StateText is the state as the text output shows it: 'ok (+N unmanaged)'
// for a section that is ok beside statements of the device's own.
func (r SectionResult) StateText() string {
	if r.State == StateOK && r.Unmanaged > 0 {
		return "ok (+" + strconv.Itoa(r.Unmanaged) + " unmanaged)"
	}
	return string(r.State)
}

// UnmanagedNote is the note of a section with statements of the device's
// own.
func (r SectionResult) UnmanagedNote() string {
	if r.Unmanaged == 1 {
		return "1 statement of the device's own, kept on purpose"
	}
	return strconv.Itoa(r.Unmanaged) + " statements of the device's own, kept on purpose"
}

// noteLegacyCommunities is the note of a record whose community names are
// not labelled.
const noteLegacyCommunities = "the SNMP communities of this record (made by an older tacctl) are not told apart: " +
	"compared by presence, and a statement under a community is left alone, until the next pull"

// Notes after a secret statement's stem; the value is never printed.
const (
	notePresent    = " (present, not compared)"
	noteAbsent     = " (not present)"
	noteNotVisible = " (not visible to this login)"
)

// isLo0Apply reports a Junos statement that applies a filter on lo0.
func isLo0Apply(x stmt) bool {
	_, ok := lo0Apply(x.path)
	return ok
}

// omitted reports a Junos statement that a login without the secret
// permission is not shown at all ('system tacplus-server <addr> secret'):
// everything else a secret is masked, so it still appears. [S] the lab
// switch's engineer view.
func omitted(x stmt) bool {
	p := x.path
	return len(p) >= 4 && p[0] == "system" && (p[1] == "tacplus-server" || p[1] == "radius-server") && p[3] == "secret"
}

// orderGroup returns the ordered list a statement is an element of: the
// group and the element. Position matters for a Junos authentication order
// and for the terms of a firewall filter, and for the entries of an ACL.
func orderGroup(fam string, x stmt) (group, element string, ok bool) {
	p := x.path
	if fam == FamilyWTI {
		// The entries of the unit's IP tables list, in order.
		if len(p) == 2 && p[0] == "iptables" {
			return "iptables", p[1], true
		}
		return "", "", false
	}
	if fam == FamilyJunos {
		switch {
		case len(p) >= 3 && p[0] == "system" && p[1] == "authentication-order":
			return "system authentication-order", p[2], true
		case len(p) >= 7 && p[0] == "firewall" && p[1] == "family" && p[3] == "filter" && p[5] == "term":
			return strings.Join(p[:5], " "), p[6], true
		}
		return "", "", false
	}
	switch {
	case len(p) == 2 && (strings.HasPrefix(p[0], "ip access-list ") || strings.HasPrefix(p[0], "ipv6 access-list ")):
		return p[0], p[1], true
	case len(p) == 1 && strings.HasPrefix(p[0], "access-list "):
		if f := strings.Fields(p[0]); len(f) >= 4 && f[2] != "remark" {
			return strings.Join(f[:2], " "), strings.Join(f[2:], " "), true
		}
	}
	return "", "", false
}

// sequences are the elements of each ordered group, in order of first
// appearance.
func sequences(fam string, in []stmt) map[string][]string {
	out := map[string][]string{}
	for _, x := range in {
		if g, e, ok := orderGroup(fam, x); ok && !slices.Contains(out[g], e) {
			out[g] = append(out[g], e)
		}
	}
	return out
}

// runs reduces an ACL's entries to sequences of sets: consecutive entries
// with one action are one set.
func runs(entries []string) [][]string {
	var out [][]string
	var last string
	for _, e := range entries {
		act, _, _ := strings.Cut(e, " ")
		if len(out) == 0 || act != last {
			out = append(out, nil)
			last = act
		}
		out[len(out)-1] = append(out[len(out)-1], e)
	}
	for _, r := range out {
		slices.Sort(r)
	}
	return out
}

// orderFindings compares the order of the elements both sides have, per
// group.
func orderFindings(fam string, exp, dev []stmt) []DiffLine {
	es, ds := sequences(fam, exp), sequences(fam, dev)
	groups := make([]string, 0, len(es))
	for g := range es {
		groups = append(groups, g)
	}
	slices.Sort(groups)
	var out []DiffLine
	for _, g := range groups {
		d, ok := ds[g]
		if !ok {
			continue
		}
		var ce, cd []string
		for _, e := range es[g] {
			if slices.Contains(d, e) {
				ce = append(ce, e)
			}
		}
		for _, e := range d {
			if slices.Contains(es[g], e) {
				cd = append(cd, e)
			}
		}
		same := slices.Equal(ce, cd)
		if fam == FamilyIOS {
			re, rd := runs(ce), runs(cd)
			same = len(re) == len(rd)
			for i := 0; same && i < len(re); i++ {
				same = slices.Equal(re[i], rd[i])
			}
		}
		if !same {
			out = append(out, DiffLine{Op: OpOrder, Text: g + ": order differs, expected " +
				strings.Join(ce, ", ") + "; device " + strings.Join(cd, ", ")})
		}
	}
	return out
}

// Compare compares what tacctl renders for one section with what the device
// has, line by line (D64). Both sides are normalised, so either may be the
// raw text of Section.Lines. Secrets are compared by presence: a statement
// the device prints with its value hashed, encrypted or masked equals the
// rendered one that has the clear value, whatever the value, and equal
// elided forms are counted (a second community with the managed one's
// options is an extra).
//
// secretsVisible says whether the login that read the device could see its
// secrets (Extracted.SecretsVisible). When it could not, an expected
// statement of the kind the device omits for that login (a Junos server's
// secret) that the device did not print is '?', never '-', and never makes
// the section differ; everything else the device masks still appears, so
// its absence is a difference.
//
// An expected section with no statement is n/a, the device's statements of
// the hierarchy listed as '~'; a device section with none is missing.
// Order is compared for a Junos authentication order and filter terms and
// for ACL entries (runs of one action as sets): '!'.
func Compare(vendor string, expected, got devices.Section, secretsVisible bool) (SectionResult, error) {
	return CompareWith(vendor, expected, got, secretsVisible, nil)
}

// CompareWith is Compare with the interface addresses of the device's pull
// (Extracted.Interfaces, nil when the record has none): the source of the AAA
// client that the aaa section holds, and that is the device's own, is a
// difference when it names an address or an interface the device does not
// have (D314). Where the facts cannot tell, the section's notes say so.
func CompareWith(vendor string, expected, got devices.Section, secretsVisible bool, facts *InterfaceFacts) (SectionResult, error) {
	fam, err := Family(vendor)
	if err != nil {
		return SectionResult{}, err
	}
	canon := canonFor(fam)
	lb := newLabels(fam, LabelLines(expected))
	dev := uniq(canon(got.Lines, got.Secret, lb))
	res := SectionResult{Name: expected.Name}
	if res.Name == "" {
		res.Name = got.Name
	}
	// the check of the AAA source (D314): only the aaa section of a Junos or
	// IOS device has one
	src := &sourceCheck{fam: fam, facts: facts}
	var srcBad map[string]string
	checks := res.Name == SectionAAA && (fam == FamilyJunos || fam == FamilyIOS)
	if slices.ContainsFunc(dev, func(x stmt) bool { return legacyCommunity(fam, x) }) {
		// A record of an older tacctl: its community names are all one mark,
		// so the rendering's are compared that way too (by presence).
		lb = nil
		res.Notes = append(res.Notes, noteLegacyCommunities)
	}
	exp := uniq(canon(expected.Lines, expected.Secret, lb))
	targets := removalTargets(expected, lb)
	if expected.Absent {
		// An absence (D146): the hierarchy is expected to hold nothing, so
		// every statement the device has under it is a difference.
		for _, x := range dev {
			res.Lines = append(res.Lines, DiffLine{Op: OpExtra, Text: x.stem, Secret: x.secret})
		}
		res.State = StateOK
		if len(dev) > 0 {
			res.State = StateDiffers
		}
		return res, nil
	}
	if fam == FamilyJunos && res.Name == SectionNetconf {
		dev = withImpliedNetconfSSH(exp, dev)
	}
	if res.Name == SectionBreakGlass {
		var notes []string
		dev, notes = foldLoginNames(exp, dev)
		res.Notes = append(res.Notes, notes...)
		if fam == FamilyJunos {
			dev, notes = rootBreakGlass(exp, dev)
			res.Notes = append(res.Notes, notes...)
		}
	}
	if fam == FamilyWTI {
		var notes []string
		dev, notes = wtiAlign(exp, dev)
		res.Notes = append(res.Notes, notes...)
		if res.Name == SectionSNMP && slices.ContainsFunc(exp, wtiIsV3) {
			// A v3 scope's users are not read from the unit: nothing of the
			// section is compared, the device's statements are listed.
			res.Notes = append(res.Notes, NoteWTIv3)
			exp = nil
		}
	}
	expStems := map[string]bool{}
	for _, x := range exp {
		expStems[x.stem] = true
	}

	// Statements that are findings of their own, not differences: the lo0
	// application (the operator's step: a note when the filter exists and
	// is not applied) and, on IOS, the lines running-config does not print.
	var lo0 []stmt
	if fam == FamilyJunos {
		var keep []stmt
		for _, x := range dev {
			if isLo0Apply(x) && !expStems[x.stem] {
				lo0 = append(lo0, x)
				continue
			}
			keep = append(keep, x)
		}
		dev = keep
	}
	// What the device says about 'enable' is a finding, not a statement the
	// rendering can have: by presence, a note when none is set and the
	// rendering turns AAA on (a local user of level 15 is then the only
	// way up), and a section that holds nothing else is still missing.
	var enable string
	if fam == FamilyIOS {
		var notes []string
		dev, notes = withoutImplicitIOS(exp, dev)
		res.Notes = append(res.Notes, notes...)
		dev = coverTraps(exp, dev)
		// The source interface is the operator's where the scope sets none
		// (D119): a device's value is no extra then, whatever record it comes
		// from.
		if !slices.ContainsFunc(exp, isSourceInterface) {
			dev = slices.DeleteFunc(dev, isSourceInterface)
		}
		// The device's own source interface is nobody's business to compare
		// then, but it must exist (D314): one the pull recorded that names no
		// interface with an address is a finding all the same.
		if checks {
			var more []stmt
			more, srcBad = src.iosGlobalSources(exp, dev)
			dev = append(dev, more...)
		}
		// IOS prints 'aaa session-id common' by itself; tacctl renders it, and
		// where a rendering has none (an operator's own expectation) it is
		// no extra.
		if !slices.ContainsFunc(exp, func(x stmt) bool { return x.stem == sessionIDCommon }) {
			dev = slices.DeleteFunc(dev, func(x stmt) bool { return x.stem == sessionIDCommon })
		}
		// The standard has no enable list: one that asks a server lets any
		// user the server knows reach privilege 15 with their own password.
		// A device's list is therefore extra, but for the one that says what
		// IOS does with no list at all ('enable' alone, the local secret).
		if !slices.ContainsFunc(exp, isEnableList) {
			dev = slices.DeleteFunc(dev, func(x stmt) bool {
				return isEnableList(x) && x.path[0] == enableLocalOnly
			})
		}
		var keep []stmt
		for _, x := range dev {
			if x.stem == enableHeld || x.stem == enableNone {
				enable = x.stem
				continue
			}
			keep = append(keep, x)
		}
		dev = keep
		// The login leaves are read from the lines the device printed, by
		// range: a rendered 'line vty 0 15' is there when the device's
		// ranges with that leaf cover it. A section with neither a leaf
		// nor the marker is a record of an older tacctl, which did not read
		// them: not compared, and said so.
		known := enable != "" || slices.ContainsFunc(dev, func(x stmt) bool { return isLoginLeaf(x.path) })
		if known || len(dev) == 0 {
			dev = alignLogin(exp, dev)
		} else {
			var keepExp []stmt
			skipped := false
			for _, x := range exp {
				if isLoginLeaf(x.path) {
					skipped = true
					continue
				}
				keepExp = append(keepExp, x)
			}
			if skipped {
				exp = keepExp
				res.Notes = append(res.Notes, "the login method of the console and VTY lines is not in this record "+
					"(made by an older tacctl): not compared until the next pull")
			}
		}
	}
	if enable == enableNone && slices.ContainsFunc(exp, func(x stmt) bool { return x.stem == "aaa new-model" }) {
		res.Notes = append(res.Notes, "no enable secret on the device: with AAA on and the server unreachable, "+
			"a local user with privilege 15 is the only way to level 15")
	}
	onDev := map[string]int{}
	for _, x := range dev {
		onDev[x.stem]++
	}
	if fam == FamilyIOS {
		var keep []stmt
		noted := false
		for _, x := range exp {
			// [A] 'show running-config' does not print an SNMPv3 user.
			if onDev[x.stem] == 0 && len(x.path) == 1 && strings.HasPrefix(x.path[0], "snmp-server user ") {
				if !noted {
					res.Notes = append(res.Notes, "snmp-server user lines are not shown by running-config: not compared")
					noted = true
				}
				continue
			}
			keep = append(keep, x)
		}
		exp = keep
	}

	if len(exp) == 0 && len(targets) > 0 {
		// a block of 'absent' lines only: what the device holds of them is a
		// difference, and nothing else is compared
		res.State = StateOK
		for _, x := range dev {
			if isRemoval(targets, stmtWords(fam, x)) {
				res.Lines = append(res.Lines, DiffLine{Op: OpExtra, Text: x.stem + noteRequiredAbsent, Secret: x.secret, Required: true})
				res.State = StateDiffers
			}
		}
		return res, nil
	}
	if len(exp) == 0 && len(expected.Forbid) > 0 {
		// a system block of 'absent' lines only: what the device holds of
		// them is a difference, and nothing else is compared
		res.State = StateOK
		for _, x := range dev {
			res.Lines = append(res.Lines, DiffLine{Op: OpExtra, Text: x.stem, Secret: x.secret})
			res.State = StateDiffers
		}
		return res, nil
	}
	if len(exp) == 0 {
		res.State = StateNA
		for _, x := range dev {
			l := DiffLine{Op: OpInfo, Text: x.stem, Secret: x.secret}
			if x.secret {
				l.Text += notePresent
			}
			res.Lines = append(res.Lines, l)
		}
		return res, nil
	}

	// The match: each expected statement takes one equal device statement;
	// what the device has beyond is extra.
	budget := map[string]int{}
	allUnseen := true
	for _, x := range exp {
		var l DiffLine
		switch {
		case onDev[x.stem]-budget[x.stem] > 0:
			budget[x.stem]++
			l = DiffLine{Op: OpSame, Text: x.stem, Secret: x.secret}
			if x.secret {
				l.Text += notePresent
			}
			allUnseen = false
		case x.secret && !secretsVisible && fam == FamilyJunos && omitted(x):
			l = DiffLine{Op: OpNotVisible, Text: x.stem + noteNotVisible, Secret: true}
			res.NotVisible++
		default:
			l = DiffLine{Op: OpMissing, Text: x.stem, Secret: x.secret}
			if x.secret {
				l.Text += noteAbsent
			}
			allUnseen = false
		}
		res.Lines = append(res.Lines, l)
	}
	extra := 0
	rs := newRenderedSet(fam, expected, exp, lb)
	if fam == FamilyWTI {
		rs.wtiProto, rs.wtiInactive = wtiProtocols(exp, dev)
	}
	left := map[string]int{}
	for s, n := range budget {
		left[s] = n
	}
	for _, x := range dev {
		if left[x.stem] > 0 {
			left[x.stem]--
			// a source the rendering states that the device holds is the
			// section's, and still has to exist
			if checks {
				if why := src.why(x); why != "" {
					res.Lines = append(res.Lines, DiffLine{Op: OpExtra, Text: x.stem, Why: why})
					extra++
				}
			}
			continue
		}
		l := DiffLine{Op: OpExtra, Text: x.stem, Secret: x.secret, Unmanaged: unmanaged(fam, res.Name, x, rs)}
		if x.secret {
			l.Text += notePresent
		}
		if fam == FamilyJunos && isRemoval(targets, x.path) {
			// a statement the rendering requires to be absent is a difference
			// and not the device's own
			l.Unmanaged, l.Required = false, true
			l.Text = x.stem + noteRequiredAbsent
		}
		// the device's own source of the AAA client must be on the device
		if checks && (l.Unmanaged || srcBad[x.stem] != "") {
			if why := src.why(x); why != "" {
				l.Unmanaged, l.Why = false, why
			}
		}
		res.Lines = append(res.Lines, l)
		if l.Unmanaged {
			res.Unmanaged++
			continue
		}
		extra++
	}
	if src.unchecked {
		res.Notes = append(res.Notes, facts.sourceNote())
	}
	order := orderFindings(fam, exp, dev)
	res.Lines = append(res.Lines, order...)
	missing := 0
	for _, l := range res.Lines {
		if l.Op == OpMissing {
			missing++
		}
	}

	if fam == FamilyJunos && res.Name == SectionMgmtACL {
		res.Notes = append(res.Notes, unappliedFilters(exp, dev, lo0)...)
	}
	if fam == FamilyWTI && res.Name == SectionMgmtACL {
		res.Notes = append(res.Notes, wtiTailNotes(dev)...)
	}

	// present counts the statements that are the section's own: a router
	// that has only the login method of its lines ('login local') has no
	// AAA of tacctl's on it, the lines being listed all the same.
	present := len(dev)
	if fam == FamilyIOS {
		for _, x := range dev {
			if isLoginLeaf(x.path) || x.stem == sessionIDCommon {
				present--
			}
		}
	}

	switch {
	case present == 0 && allUnseen:
		res.State = StateNotVisible
	case present == 0:
		res.State = StateMissing
	case missing > 0 || extra > 0 || len(order) > 0:
		res.State = StateDiffers
	default:
		res.State = StateOK
	}
	return res, nil
}

// unappliedFilters names the filters tacctl renders that are on the device
// but applied on no lo0 unit.
func unappliedFilters(exp, dev, lo0 []stmt) []string {
	filterOf := func(x stmt) string {
		if p := x.path; len(p) >= 5 && p[0] == "firewall" && p[1] == "family" && p[3] == "filter" {
			return p[4]
		}
		return ""
	}
	applied := map[string]bool{}
	for _, x := range lo0 {
		names, _ := lo0Apply(x.path)
		for _, n := range names {
			applied[n] = true
		}
	}
	for _, x := range dev {
		if names, ok := lo0Apply(x.path); ok {
			for _, n := range names {
				applied[n] = true
			}
		}
	}
	onDevice := map[string]bool{}
	for _, x := range dev {
		if n := filterOf(x); n != "" {
			onDevice[n] = true
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, x := range exp {
		if n := filterOf(x); n != "" && !seen[n] {
			seen[n] = true
			if onDevice[n] && !applied[n] {
				out = append(out, "filter "+n+" is not applied on lo0")
			}
		}
	}
	return out
}

// CompareAll compares every managed section of a device: expected is
// devices.Managed's result (a section it leaves out is n/a), got is the
// extraction. The results are in SectionNames order (a WTI unit's, in
// SectionsOf order: aaa, mgmt-acl, snmp, breakglass).
func CompareAll(expected []devices.Section, got Extracted) ([]SectionResult, error) {
	out := make([]SectionResult, 0, len(SectionNames))
	for _, n := range SectionNames {
		if got.Vendor == FamilyWTI && !slices.Contains(unitSections, n) {
			// a unit has no such section: not listed, not n/a
			continue
		}
		e := sectionOf(expected, n)
		if optionalSection(n) {
			if !renders(expected, n) {
				// the scope has no such block: no section at all
				continue
			}
			if _, ok := got.Sections[n]; !ok {
				// A record made before the block was set (or by an older
				// tacctl) did not read the section: nothing is compared
				// until the next pull.
				out = append(out, SectionResult{Name: n, State: StateNA, Notes: []string{NoteUnread(n)}})
				continue
			}
		}
		var unreadLists []string
		doubt := false
		if n == SectionPolicyOptions && got.Vendor == FamilyJunos {
			// The section holds the entries of the lists the rendering named
			// at the pull, and no others: a list the rendering names now and
			// the record did not read is not an empty list. Nothing of it is
			// compared; a record that says nothing read no list.
			rendered := policyListsOf(e)
			unreadLists = slices.DeleteFunc(slices.Clone(rendered), func(l string) bool { return slices.Contains(got.PolicyLists, l) })
			if len(unreadLists) == len(rendered) {
				out = append(out, SectionResult{Name: n, State: StateNA, Notes: []string{NoteUnread(n)}})
				continue
			}
			e = withoutPolicyLists(e, unreadLists)
			// An empty section is what a login that cannot see the
			// hierarchy reads of a device that holds lists: the device shows
			// it nothing. Where the pull says its login could not see it,
			// nothing is compared; where it cannot say, the section is
			// compared and the doubt goes with it.
			if len(got.Sections[n].Lines) == 0 && len(e.Lines)+len(e.Removals) > 0 {
				switch {
				case got.PolicyVisible == nil:
					doubt = true
				case !*got.PolicyVisible:
					out = append(out, SectionResult{Name: n, State: StateNA, Hidden: true, Notes: []string{NoteHidden}})
					continue
				}
			}
		}
		if got.Vendor == FamilyWTI && n == SectionBreakGlass && renders(expected, n) {
			if _, ok := got.Sections[n]; !ok {
				// the user directory was not read in this pull
				out = append(out, SectionResult{Name: n, State: StateNA, Notes: []string{NoteWTIUsersNotRead}})
				continue
			}
		}
		var unreadFilters []string
		if n == SectionFirewall && got.Vendor == FamilyJunos && got.FWRefs != nil {
			// The record has the statements of the filters the rendering named
			// at the pull: a filter the block names now and the pull did not
			// look at is unread, not missing.
			rendered := firewallFiltersOf(expected)
			unreadFilters = slices.DeleteFunc(slices.Clone(rendered), func(k string) bool {
				fam, name, _ := strings.Cut(k, " ")
				return got.FWRefs.Reads(fam, name)
			})
			if len(rendered) > 0 && len(unreadFilters) == len(rendered) {
				out = append(out, SectionResult{Name: n, State: StateNA, Notes: []string{NoteUnread(n)}})
				continue
			}
			e = withoutFirewallFilters(e, unreadFilters)
		}
		g := got.Sections[n]
		g.Name = n
		r, err := CompareWith(got.Vendor, e, g, got.SecretsVisible, got.Interfaces)
		if err != nil {
			return nil, err
		}
		r.Name = n
		if n == SectionFirewall && got.Vendor == FamilyJunos {
			r.Notes = append(r.Notes, firewallNotes(expected, got)...)
		}
		if doubt {
			r.Doubt = true
			r.Notes = append(r.Notes, NoteHiddenDoubt)
		}
		if len(unreadLists) > 0 {
			r.UnreadLists = unreadLists
			r.Notes = append(r.Notes, NoteUnreadLists(unreadLists))
		}
		if len(unreadFilters) > 0 {
			r.UnreadFilters = unreadFilters
			r.Notes = append(r.Notes, NoteUnreadFilters(unreadFilters))
		}
		out = append(out, r)
	}
	return out, nil
}

// noteNoSystem is the note of a record that has no system section although
// the rendering has one.
const noteNoSystem = "the system block of this scope is newer than the pull of this record: " +
	"the system settings are not compared until the next pull"

// notePolicyOptionsUnread is the same for the policy-options section: a
// record made before the block was set, or by a tacctl that had no such
// block, did not read the prefix lists.
const notePolicyOptionsUnread = "the policy-options block of this scope is newer than the pull of this record: " +
	"the prefix lists are not compared until the next pull"

// NoteHidden is the note of a policy-options section the pull's login could
// not see: it was read empty, which says nothing of the device.
const NoteHidden = "the login of the pull could not see the policy-options hierarchy (its class lacks routing-control), so the section was read empty: " +
	"it is not compared until a pull by a login that can see it"

// NoteHiddenDoubt is the note of a policy-options section read empty by a pull
// that cannot say whether its login could see the hierarchy.
const NoteHiddenDoubt = "the policy-options section was read empty, and the pull cannot say whether its login could see the hierarchy " +
	"(a local account, or a class tacctl does not know): the device may hold lists it was not shown"

// NoteUnreadLists is the note of a policy-options section whose record did
// not read some of the lists the block names now: the others are compared.
func NoteUnreadLists(lists []string) string {
	return "the prefix " + listWord(lists) + " " + strings.Join(lists, ", ") + " of the policy-options block " +
		isAre(lists) + " newer than the pull of this record: " + itThey(lists) + " not compared until the next pull"
}

func listWord(l []string) string {
	if len(l) == 1 {
		return "list"
	}
	return "lists"
}

func isAre(l []string) string {
	if len(l) == 1 {
		return "is"
	}
	return "are"
}

func itThey(l []string) string {
	if len(l) == 1 {
		return "it is"
	}
	return "they are"
}

// NoteUnreadFilters is the note of a firewall section whose record did not
// look at some of the filters the block names now: the others are compared.
func NoteUnreadFilters(filters []string) string {
	var names []string
	for _, k := range filters {
		fam, name, _ := strings.Cut(k, " ")
		names = append(names, name+" ("+fam+")")
	}
	return "the firewall " + filterWord(names) + " " + strings.Join(names, ", ") + " of the firewall block " +
		isAre(names) + " newer than the pull of this record: " + itThey(names) + " not compared until the next pull"
}

func filterWord(l []string) string {
	if len(l) == 1 {
		return "filter"
	}
	return "filters"
}

// noteFirewallUnread is the same for the firewall section.
const noteFirewallUnread = "the firewall block of this scope is newer than the pull of this record: " +
	"the filters it names are not compared until the next pull"

// NoteUnread is the note of an optional section (system, policy-options) that
// the rendering has and the record, which was made before it, does not: it
// says to pull again.
func NoteUnread(section string) string {
	switch section {
	case SectionPolicyOptions:
		return notePolicyOptionsUnread
	case SectionFirewall:
		return noteFirewallUnread
	}
	return noteNoSystem
}
