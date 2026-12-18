package devconf

// Staleness (D66): never, failed, differs or ok, and (D113) pull.

import (
	"slices"

	"github.com/rett/tacctl/internal/devices"
)

// Staleness is what the configuration column and 'device config list
// --stale' say about a device.
type Staleness string

const (
	// StaleNever: no record, or a record with no pull to compare.
	StaleNever Staleness = "never"
	// StaleFailed: the last pull's result was not ok.
	StaleFailed Staleness = "failed"
	// StaleDiffers: a managed section differs from, or is missing against,
	// what tacctl renders.
	StaleDiffers Staleness = "differs"
	// StaleOK: the last pull was ok and every section agrees (or is n/a).
	StaleOK Staleness = "ok"
	// StalePull (D113): a Cisco device whose configuration syntax is
	// 'auto' and whose record has none (a record of 0.2.4, or a pull that
	// read no version line) cannot be compared: it is neither guessed
	// modern nor IOS 12.x, and one pull makes it known. The CONFIG column
	// says 'pull'; the detail is NeedsPullText. A device whose vendor
	// changed since its last pull (0.2.17 D260) is StalePull too: its
	// stored sections are of the old vendor's shape (NeedsPullVendorText).
	StalePull Staleness = "pull"
)

// NeedsPullText is the words of the StalePull state.
const NeedsPullText = "needs pull (syntax unknown)"

// NeedsPullVendorText is the words of the StalePull state of a device whose
// vendor changed since its last pull.
const NeedsPullVendorText = "needs pull (vendor changed)"

// VendorChanged reports whether the record was pulled for another vendor
// than vendor, the device's registered one: every pull and apply keeps the
// vendor it read for, and the stored sections are of that vendor's shape, so
// they are not compared in another's.
func VendorChanged(rec *Record, vendor string) bool {
	return rec != nil && !rec.Pulled.IsZero() && rec.Vendor != "" && rec.Vendor != vendor
}

// SetVendorUnlessPulled is the vendor a write that is not a good pull (a
// failed attempt, an apply's or a settle's record) leaves on the record: the
// stored sections' vendor stays, and vendor is taken only by a record with
// no good pull or no vendor yet, so VendorChanged still sees a change.
func (r *Record) SetVendorUnlessPulled(vendor string) {
	if r.Pulled.IsZero() || r.Vendor == "" {
		r.Vendor = vendor
	}
}

// NeedsSyntax reports whether the record is a good pull of a Cisco device
// that cannot be compared because its syntax is unknown (D113): the
// registry's setting is auto (or empty) and the record keeps no syntax. A
// record that is not ok, or has no sections, is never/failed already.
func NeedsSyntax(rec *Record, setting string) bool {
	if rec == nil || rec.Result != ResultOK || len(rec.Sections) == 0 {
		return false
	}
	if fam, err := Family(rec.Vendor); err != nil || fam != FamilyIOS {
		return false
	}
	return Syntax(setting, rec) == ""
}

// WithSyntax is st with D113's state laid over it: a device that is ok or
// differs but whose syntax is unknown is StalePull. matters is false where
// the syntax is of no consequence (a Cisco device in a RADIUS scope has the
// one 'radius server' syntax).
func WithSyntax(st Staleness, rec *Record, setting string, matters bool) Staleness {
	if matters && (st == StaleOK || st == StaleDiffers) && NeedsSyntax(rec, setting) {
		return StalePull
	}
	return st
}

// IsStale reports whether the device wants attention: anything but ok.
func (s Staleness) IsStale() bool { return s != StaleOK }

// Extracted rebuilds the extraction a pull recorded from its stored
// sections, for CompareAll.
func (r *Record) Extracted(secs map[string]devices.Section) Extracted {
	fam, err := Family(r.Vendor)
	if err != nil {
		fam = r.Vendor
	}
	return Extracted{Vendor: fam, Sections: secs, SecretsVisible: r.SecretsVisible, Interfaces: r.Interfaces,
		PolicyLists: slices.Clone(r.Sections[SectionPolicyOptions].Lists), PolicyVisible: r.Sections[SectionPolicyOptions].Visible,
		Removals: slices.Clone(r.Sections[SectionSNMP].Removals), Refs: r.Sections[SectionPolicyOptions].Refs.Clone(),
		FWRefs: r.Sections[SectionFirewall].FWRefs.Clone()}
}

// SetSections keeps the fingerprint and the comparison state of every
// section in the record, from an extraction and its comparison.
func (r *Record) SetSections(got Extracted, results []SectionResult) error {
	m := make(map[string]SectionRecord, len(results))
	for _, res := range results {
		sum, err := Fingerprint(got.Vendor, got.Sections[res.Name])
		if err != nil {
			return err
		}
		rec := SectionRecord{SHA256: sum, State: string(res.State), Unmanaged: res.Unmanaged}
		switch res.Name {
		case SectionPolicyOptions:
			rec.Lists = slices.Clone(got.PolicyLists)
			rec.Visible = got.PolicyVisible
			rec.Refs = got.Refs.Clone()
		case SectionFirewall:
			rec.FWRefs = got.FWRefs.Clone()
		case SectionSNMP:
			rec.Removals = slices.Clone(got.Removals)
		}
		m[res.Name] = rec
	}
	r.Sections = m
	return nil
}

// Recorded is the staleness the record alone says, from the states of the
// last comparison (what 'device list' shows: no rendering needed). A nil
// record is never.
func Recorded(rec *Record) Staleness {
	switch {
	case rec == nil || rec.Result == "":
		return StaleNever
	case rec.Result != ResultOK:
		return StaleFailed
	case len(rec.Sections) == 0:
		return StaleNever
	}
	for _, s := range rec.Sections {
		if State(s.State) == StateDiffers || State(s.State) == StateMissing {
			return StaleDiffers
		}
	}
	return StaleOK
}

// Unread reports whether the section holds what the pull of its record did
// not read: the section itself (the block was set after the pull), a list or a
// filter the block names now and the pull did not know, or a policy-options
// hierarchy the login of the pull could not see (the section was read empty).
// Nothing of it is compared, so it is not known to agree with what tacctl
// renders.
func (r SectionResult) Unread() bool {
	return len(r.UnreadLists) > 0 || len(r.UnreadFilters) > 0 || r.Hidden ||
		r.State == StateNA && slices.Contains(r.Notes, NoteUnread(r.Name))
}

// Differs is the one rule of "this section keeps the device from being ok"
// (0.2.31 D344): it differs from what tacctl renders or lacks it, or it is
// Unread. A block the pull has not read is a block the device has not been
// shown to hold: the device is not ok, and a pull makes it known. afterPull
// is the question asked of a record a pull has just written: a policy-options
// hierarchy its login cannot see is the same after any pull by that login,
// so it is not counted then (the plan names it; a pull as a login that sees
// it settles it), or 'apply --pull --differs' would select the device for
// ever.
func (r SectionResult) Differs(afterPull bool) bool {
	if r.State == StateDiffers || r.State == StateMissing {
		return true
	}
	if afterPull && r.Hidden {
		return false
	}
	return r.Unread()
}

// UnreadWhy is what the section's staleness says when it is Unread: "not read"
// for a block the pull predates, "not visible" for a hierarchy the pull's
// login could not see, "" for any other section.
func (r SectionResult) UnreadWhy() string {
	switch {
	case r.Hidden:
		return "not visible"
	case r.Unread():
		return "not read"
	}
	return ""
}

// StaleSections are the names of the sections of results that Differs, in
// order.
func StaleSections(results []SectionResult, afterPull bool) []string {
	var out []string
	for _, r := range results {
		if r.Differs(afterPull) {
			out = append(out, r.Name)
		}
	}
	return out
}

// Stale is the staleness of a device against today's rendering: the stored
// sections of its last successful pull compared with expected
// (devices.Managed's result now), so a change on the tacctl side makes a
// device stale without a new pull. A record whose result is not ok is
// failed (a WTI unit's 'denied' and 'unsupported' included); a record that is
// ok but has no stored sections is never. A section the pull did not read
// makes the device differ (SectionResult.Differs).
func Stale(rec *Record, stored map[string]devices.Section, expected []devices.Section) (Staleness, error) {
	return StaleWith(rec, stored, expected, false)
}

// StaleWith is Stale with afterPull (SectionResult.Differs): the staleness of
// a record a pull has just written.
func StaleWith(rec *Record, stored map[string]devices.Section, expected []devices.Section, afterPull bool) (Staleness, error) {
	switch {
	case rec == nil || rec.Result == "":
		return StaleNever, nil
	case rec.Result != ResultOK:
		return StaleFailed, nil
	case len(stored) == 0:
		return StaleNever, nil
	}
	results, err := CompareAll(expected, rec.Extracted(stored))
	if err != nil {
		return "", err
	}
	for _, r := range results {
		if r.Differs(afterPull) {
			return StaleDiffers, nil
		}
	}
	return StaleOK, nil
}
