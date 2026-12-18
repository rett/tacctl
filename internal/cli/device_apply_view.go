package cli

// The output of 'device config apply': one line per device and phase, the
// review (grouped by shape, secrets elided, each device's name typed back:
// 0.2.17 D265), the summary and the exit status
// (docs/plans/0.2.9-rollout-plan.md section 3.3, D134).
// The batch runner calls the view from one goroutine only.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rett/tacctl/internal/devapply"
	"github.com/rett/tacctl/internal/devconf/batch"
	"github.com/rett/tacctl/internal/devconf/plan"
	"github.com/rett/tacctl/internal/devreg"
	"github.com/rett/tacctl/internal/ui"
)

// applyView is the batch.View of one phase.
type applyView struct {
	batch.Board
	inv    *invocation
	out    io.Writer
	enc    *json.Encoder
	phase  string
	json   bool
	user   string
	names  []string
	scopes []string
	vendor []string
	width  int
	// mode is how the review of the apply phase was answered (attended or
	// scripted, 0.2.17 D266), on each device's apply line.
	mode string
	// timing: each device's JSON object carries its timings (--timing).
	timing bool
}

// newApplyView is the view of a phase over entries.
func (inv *invocation) newApplyView(entries []devreg.Entry, phase string, asJSON bool, user string) *applyView {
	v := &applyView{inv: inv, out: inv.app.Out.Stdout, phase: phase, json: asJSON, user: user}
	for _, e := range entries {
		v.names = append(v.names, e.Name)
		v.scopes = append(v.scopes, e.Scope)
		v.vendor = append(v.vendor, e.Vendor)
		v.width = max(v.width, len(e.Name))
	}
	v.enc = json.NewEncoder(v.out)
	return v
}

// Begin queues every device (nothing is printed: the lines come as devices
// end).
func (v *applyView) Begin(names []string) { v.Board.Begin(names) }

// Update shows one device's change: a progress step of a running apply, or
// the line of a device that ended.
func (v *applyView) Update(e batch.Event) {
	v.Board.Update(e)
	switch e.Phase {
	case batch.PhaseRunning:
		return
	case batch.PhaseProgress:
		if !v.json && e.Step != "" {
			_, _ = fmt.Fprintf(v.out, "  %-*s  %s ...\n", v.width, v.names[e.Index], e.Step)
		}
		return
	}
	o, _ := e.Result.Value.(*applyOutcome)
	if o != nil && e.Phase == batch.PhaseDone {
		v.auditSettled(o)
		v.audit(o)
	}
	if v.json {
		j := v.deviceJSON(e.Index, o, e.Result)
		if tm, ok := v.Row(e.Index).Timing(); ok && v.timing {
			j.Timings = timingsOf(tm)
		}
		_ = v.enc.Encode(j)
		return
	}
	if o != nil && o.Settled != nil && o.Settled.Line != "" {
		// what became of the earlier apply, before what this run did
		_, _ = fmt.Fprintf(v.out, "  %-*s  %s\n", v.width, v.names[e.Index], cleanLine(o.Settled.Line))
	}
	text := e.Result.Text()
	if o != nil {
		text = o.line()
	}
	_, _ = fmt.Fprintf(v.out, "  %-*s  %s\n", v.width, v.names[e.Index], cleanLine(text))
}

// End leaves the lines as they are; the verb prints the summary.
func (v *applyView) End(s batch.Summary) { v.Board.End(s) }

// auditSettled logs the settle of an earlier apply's pending record (D132):
// its id and the result it settled at, never a reason's text.
func (v *applyView) auditSettled(o *applyOutcome) {
	if o.Settled == nil {
		return
	}
	v.inv.app.Audit().Raw("auth.notice", fmt.Sprintf("device config apply settle user=%s device=%s id=%s result=%s",
		v.user, o.Name, o.Settled.ID, o.Settled.Result))
}

// audit logs a finished device (D141): never a value, never a reason's text.
func (v *applyView) audit(o *applyOutcome) {
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	id, shape := "-", "-"
	var dur = o.Duration
	if o.Out != nil {
		id, shape = dash(o.Out.ID), dash(o.Out.Shape)
	}
	if v.phase == "check" {
		v.inv.app.Audit().Raw("auth.info", fmt.Sprintf("device config apply user=%s device=%s id=%s shape=%s result=%s duration=%s",
			v.user, o.Name, id, shape, o.word(), seconds(dur)))
		return
	}
	sections, commit, until := "-", "-", "-"
	if o.Out != nil {
		if len(o.Out.Sections) > 0 {
			sections = strings.Join(o.Out.Sections, ",")
		}
		if o.Out.Commit != nil {
			commit = strconv.Itoa(o.Out.Commit.Seq)
		}
		if !o.Out.Until.IsZero() {
			until = o.Out.Until.UTC().Format(time.RFC3339)
		}
	}
	v.inv.app.Audit().Raw("auth.notice", fmt.Sprintf("device config apply user=%s device=%s id=%s shape=%s sections=%s result=%s commit=%s until=%s mode=%s",
		v.user, o.Name, id, shape, sections, o.word(), commit, until, dash(v.mode)))
}

// line is the device's line of its phase.
func (o *applyOutcome) line() string {
	var s string
	switch {
	case o.Status == "not-started":
		s = "not started"
	case o.Refused != "":
		s = "failed: " + o.Refused
	case o.Skipped != "":
		s = "skipped: " + o.Skipped
	case o.Out == nil:
		s = "failed: " + o.reason()
		if o.Status == "unsupported" {
			s = "unsupported: " + o.reason()
		}
		if o.Hint != "" && o.Status == "" {
			s += " (" + o.Hint + ")"
		}
	case o.Out.Exit == devapply.ExitChecked:
		s = o.checkedLine()
	default:
		s = o.Out.Line()
		if o.Out.Exit == devapply.ExitPending || o.Out.Exit == devapply.ExitWindowShort || o.Out.Exit == devapply.ExitUnknown {
			s = ui.Red + s + ui.NC
		}
	}
	if o.HasDelta {
		// what a guard held back is no "nothing to do", and the rest of a
		// change is not all of it: say so, whatever the line says before
		if h := heldWords(o.Delta.HeldBack()); h != "" {
			s += "; " + h
		}
		// a device that differs elsewhere stays different: the line says so
		// beside a "no change" (D342)
		if w := blocksOnlyWords(o.Delta.BlocksOnly, o.Delta.OtherDifferences); w != "" {
			s += "; " + w
		}
	}
	if w := o.viaWords(); w != "" {
		s += " [" + w + "]"
	}
	if o.Out != nil && o.Out.ServiceProof != "" {
		s += " [" + o.Out.ServiceProof + "]"
	}
	if o.PendingErr != "" {
		s += " (the pending record at the commit was not kept: " + o.PendingErr + ")"
	}
	if o.RecordErr != "" {
		s += " (the record was not kept: " + o.RecordErr + ")"
	}
	return s
}

// heldWords says what the guards of the policy-options, firewall and snmp
// sections did not type: per filter or list and reason, the reason once and
// the statements named, a secret's value elided as in the statements of the
// change ("" when nothing was held back).
func heldWords(held []plan.Held) string {
	if len(held) == 0 {
		return ""
	}
	parts := make([]string, len(held))
	for i, h := range held {
		st := make([]string, len(h.Statements))
		for j, x := range h.Statements {
			st[j] = "'" + cleanLine(x) + "'"
		}
		parts[i] = cleanLine(h.Subject) + ": " + cleanLine(h.Why) + ": " + strings.Join(st, ", ")
	}
	return "held back, not typed: " + strings.Join(parts, "; ")
}

// heldBackJSON is a device's held-back statements for --json: the strings as
// the line says them.
func heldBackJSON(held []plan.Held) []plan.Held {
	var out []plan.Held
	for _, h := range held {
		c := plan.Held{Subject: cleanLine(h.Subject), Why: cleanLine(h.Why)}
		for _, x := range h.Statements {
			c.Statements = append(c.Statements, cleanLine(x))
		}
		out = append(out, c)
	}
	return out
}

// viaWords is the transport as a line says it (D150): "via netconf", or "via
// cli: <why>" for a device that 'auto' did not take over NETCONF. The command
// line that was asked for, and a device never probed, say nothing: a line of
// 0.2.9 stays as it was (the JSON has both words always).
func (o *applyOutcome) viaWords() string {
	switch {
	case o.Via == devapply.ViaNetconf:
		return "via netconf"
	case o.Via == devapply.ViaCLI && o.ViaReason != "" && o.ViaReason != devapply.ReasonNotProbed:
		return "via cli: " + o.ViaReason
	}
	return ""
}

// counts is "n set, m delete[, k insert]".
func (o *applyOutcome) counts() string {
	c := fmt.Sprintf("%d set, %d delete", o.Out.Counts.Set, o.Out.Counts.Delete)
	if o.Out.Counts.Insert > 0 {
		c += fmt.Sprintf(", %d insert", o.Out.Counts.Insert)
	}
	return c
}

// checkedLine is the line of a device whose check ended (plan 3.3).
func (o *applyOutcome) checkedLine() string {
	shape := "no shape"
	if o.Out.Shape != "" {
		shape = "shape " + o.Out.Shape
		if o.ConfirmedOn != "" {
			shape += " (confirmed on " + o.ConfirmedOn + ")"
		} else {
			shape += " (new)"
		}
	}
	s := fmt.Sprintf("checked: %s (%s: %s)", shape, strings.Join(o.Out.Sections, ", "), o.counts())
	if n := len(o.Delta.Kept); n > 0 {
		s += fmt.Sprintf("; kept %d", n)
	}
	return s + "; check ok"
}

// --- JSON ----------------------------------------------------------------------

// applyJSON is one device of one phase in --json.
type applyJSON struct {
	Name   string `json:"name"`
	Scope  string `json:"scope"`
	Vendor string `json:"vendor"`
	Phase  string `json:"phase"`
	Status string `json:"status"`
	Result string `json:"result,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Via is the transport the transaction ran through, ViaReason why it
	// was not the first choice ("not probed" included), D150.
	Via       string `json:"via,omitempty"`
	ViaReason string `json:"via_reason,omitempty"`
	// ServiceProof is what the verification proved of a change to the
	// NETCONF service (D148).
	ServiceProof string   `json:"service_proof,omitempty"`
	ID           string   `json:"id,omitempty"`
	Shape        string   `json:"shape,omitempty"`
	Confirmed    string   `json:"confirmed_on,omitempty"`
	Sections     []string `json:"sections,omitempty"`
	Set          int      `json:"set,omitempty"`
	Delete       int      `json:"delete,omitempty"`
	Insert       int      `json:"insert,omitempty"`
	NotFound     int      `json:"not_found,omitempty"`
	Until        string   `json:"until,omitempty"`
	Commit       *struct {
		Seq  int    `json:"seq,omitempty"`
		Time string `json:"time,omitempty"`
	} `json:"commit,omitempty"`
	// Lines are the statements of the change, a secret's value elided.
	Lines []string `json:"lines,omitempty"`
	// HeldBack are the statements a guard did not type, per filter or list and
	// reason (the line of the device says them too).
	HeldBack []plan.Held `json:"held_back,omitempty"`
	// BlocksOnly is set for a run of --blocks; OtherDifferences are the
	// differences it left (not planned, not proved), D342.
	BlocksOnly       bool  `json:"blocks_only,omitempty"`
	OtherDifferences int   `json:"other_differences,omitempty"`
	DurationMS       int64 `json:"duration_ms"`
	// Timings is the time of each phase of the device in this phase of the
	// run, with --timing.
	Timings *timingsJSON `json:"timings,omitempty"`
	// Mode is how a review object's answer was given: attended or
	// scripted (0.2.17 D266).
	Mode string `json:"mode,omitempty"`
	// Settled is the settle of an earlier apply's pending record.
	Settled *applySettledJSON `json:"settled,omitempty"`
}

// applySettledJSON is what the settle of an earlier apply found.
type applySettledJSON struct {
	ID     string `json:"id"`
	Result string `json:"result"`
	Text   string `json:"text,omitempty"`
}

// deviceJSON is the object of one device's event.
func (v *applyView) deviceJSON(i int, o *applyOutcome, res batch.Result) applyJSON {
	j := applyJSON{Name: v.names[i], Scope: v.scopes[i], Vendor: v.vendor[i], Phase: v.phase, Status: res.Status.String()}
	if o == nil {
		j.Reason = cleanLine(res.Reason)
		return j
	}
	return o.json(j)
}

// json fills the object from the outcome.
func (o *applyOutcome) json(j applyJSON) applyJSON {
	j.Name, j.Scope, j.Vendor, j.Phase = o.Name, o.Scope, o.Vendor, o.Phase
	j.Status = o.word()
	j.Confirmed, j.DurationMS = o.ConfirmedOn, o.Duration.Milliseconds()
	if o.HasDelta {
		j.HeldBack = heldBackJSON(o.Delta.HeldBack())
		j.BlocksOnly, j.OtherDifferences = o.Delta.BlocksOnly, o.Delta.OtherDifferences
	}
	j.Via, j.ViaReason = string(o.Via), o.ViaReason
	if o.Out != nil {
		j.ServiceProof = o.Out.ServiceProof
	}
	if s := o.Settled; s != nil {
		j.Settled = &applySettledJSON{ID: s.ID, Result: s.Result, Text: cleanLine(s.Line)}
	}
	switch {
	case o.Refused != "":
		j.Reason = cleanLine(o.Refused)
	case o.Skipped != "":
		j.Reason = cleanLine(o.Skipped)
	case o.Out == nil:
		j.Reason = cleanLine(o.reason())
	}
	if o.Out != nil {
		out := o.Out
		j.Result, j.ID, j.Shape, j.Sections = string(out.Result), out.ID, out.Shape, out.Sections
		j.Set, j.Delete, j.Insert, j.NotFound = out.Counts.Set, out.Counts.Delete, out.Counts.Insert, out.Counts.NotFound
		if out.Reason != "" && j.Reason == "" {
			j.Reason = cleanLine(out.Reason)
		}
		if !out.Until.IsZero() {
			j.Until = out.Until.UTC().Format(time.RFC3339)
		}
		if out.Commit != nil {
			j.Commit = &struct {
				Seq  int    `json:"seq,omitempty"`
				Time string `json:"time,omitempty"`
			}{out.Commit.Seq, out.Commit.TimeText}
		}
		if out.Exit == devapply.ExitChecked {
			for _, l := range o.Delta.Lines {
				j.Lines = append(j.Lines, l.Shown())
			}
		}
	}
	return j
}

// --- the review ------------------------------------------------------------------

// shapeGroup is the devices that need the same change and whose review
// shows the same things.
type shapeGroup struct {
	hash    string
	devices []*applyOutcome
	// confirmedOn is the device that confirmed the shape ("" a new shape).
	confirmedOn string
}

// groupByShape groups the checked devices by shape and by what the review
// shows of each beside the statements (reviewNotes: the sections' notes, the
// warnings, what is not planned, the kept statements, the deletes that found
// nothing), in the order of their first device (D134). Two devices of one
// shape whose notes differ are two headings: a device is never applied on
// the strength of another device's review.
func (c *applyCtl) groupByShape(junos []devreg.Entry, byName map[string]*applyOutcome) []*shapeGroup {
	var groups []*shapeGroup
	idx := map[string]*shapeGroup{}
	for _, e := range junos {
		o := byName[strings.ToLower(e.Name)]
		if o == nil || o.Out == nil || o.Out.Exit != devapply.ExitChecked || !o.HasDelta {
			continue
		}
		key := o.Out.Shape + "\x00" + strings.Join(reviewNotes(o), "\n")
		g := idx[key]
		if g == nil || o.Out.Shape == "" {
			g = &shapeGroup{hash: o.Out.Shape}
			groups = append(groups, g)
			if o.Out.Shape != "" {
				idx[key] = g
			}
		}
		g.devices = append(g.devices, o)
	}
	return groups
}

// reviewNotes are the lines the review prints of a device beside its
// statements, in the order printed; the section notes are keyed by section
// ("@<section> <note>") and printed with the section's statements.
func reviewNotes(o *applyOutcome) []string {
	d := o.Delta
	var out []string
	seen := map[string]bool{}
	for _, l := range d.Lines {
		if !seen[l.Section] {
			seen[l.Section] = true
			out = append(out, "@"+l.Section+" "+cleanLine(d.Of(l.Section).Why))
		}
	}
	for _, w := range d.Warnings {
		out = append(out, "  warning: "+cleanLine(w))
	}
	if h := heldWords(d.HeldBack()); h != "" {
		out = append(out, "  "+h)
	}
	if d.BlocksOnly {
		out = append(out, "  blocks only (--blocks): the statements of the blocks; what else tacctl renders is neither planned nor proved")
	}
	for _, sk := range d.Skipped {
		out = append(out, "  not planned: "+sk.Section+": "+cleanLine(sk.Why))
	}
	if n := len(d.Kept); n > 0 {
		out = append(out, "  kept: "+howMany(n, "statement")+" of the managed sections that the plan leaves alone")
		for _, k := range d.Kept {
			out = append(out, "    "+cleanLine(k.Text))
		}
	}
	if o.Out != nil && o.Out.Counts.NotFound > 0 {
		out = append(out, "  "+howMany(o.Out.Counts.NotFound, "delete")+" answered 'statement not found' (nothing to delete: not a failure)")
	}
	return out
}

// refusal is why the plan of a device refuses it: a section the planner
// refuses (plan.KindRefused, which makes 'device config plan' exit 1).
func refusal(o *applyOutcome) string {
	var parts []string
	for _, sk := range o.Delta.Skipped {
		if sk.Kind == plan.KindRefused {
			parts = append(parts, sk.Section+" ("+cleanLine(sk.Why)+")")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "the plan refuses " + strings.Join(parts, "; ") + ": nothing is applied to this device, as 'device config plan' would not paste it"
}

// selectApply decides which of the checked devices go on to Phase B: with
// --confirmed only the shapes a verified apply confirmed (the rest skipped,
// D135), then at most --max in registry order (D139). It sets each device's
// Skipped reason and returns the devices to apply.
func (c *applyCtl) selectApply(groups []*shapeGroup, byName map[string]*applyOutcome) []*applyOutcome {
	known, _ := c.run.shapes.Load()
	var eligible []*applyOutcome
	for _, g := range groups {
		if ent, ok := known[g.hash]; ok && g.hash != "" && len(ent.Confirmed) > 0 {
			g.confirmedOn = ent.Confirmed[0].Device
		}
		for _, o := range g.devices {
			o.ConfirmedOn = g.confirmedOn
			if why := refusal(o); why != "" {
				o.Refused = why
				continue
			}
			if c.aa.confirmed && g.confirmedOn == "" {
				if g.hash == "" {
					o.Skipped = "no shape: the change cannot be matched to a confirmed one; review and apply it by hand first"
				} else {
					o.Skipped = "unknown shape " + g.hash + ": review and apply it by hand first"
				}
				continue
			}
			eligible = append(eligible, o)
		}
	}
	// the registry's order, the order the devices were selected in
	order := map[*applyOutcome]int{}
	n := 0
	for _, o := range c.rows {
		order[o] = n
		n++
	}
	for i := 1; i < len(eligible); i++ {
		for j := i; j > 0 && order[eligible[j]] < order[eligible[j-1]]; j-- {
			eligible[j], eligible[j-1] = eligible[j-1], eligible[j]
		}
	}
	if len(eligible) > c.aa.max {
		for _, o := range eligible[c.aa.max:] {
			o.Skipped = "beyond --max " + strconv.Itoa(c.aa.max) + ": run it again for the rest"
		}
		eligible = eligible[:c.aa.max]
	}
	return eligible
}

// reviewResult is what the review decided: the devices approved, in the
// order asked (Phase B's), whether any device was declined, and whether a
// Ctrl-C ended the questions (then nothing is applied).
type reviewResult struct {
	approved    []*applyOutcome
	declined    bool
	interrupted bool
}

// Why a device of the review was not approved (its skipped row).
const (
	notApprovedWrong      = "not approved (the answer typed is not its name)"
	notApprovedEOF        = "not approved (no answer: the input ended)"
	notAppliedInterrupted = "not applied (the review was interrupted)"
)

// review prints the groups and asks one question per device to apply, in the
// order of Phase B (0.2.17 D265): the device's line, then its name typed
// back (spaces and tabs around it are ignored). The name approves the
// device; anything else declines it, with no second try, and the end of
// input declines it and every device not yet asked. There is no answer for
// several devices and no default. Every question is answered before Phase B
// starts. A run given --yes (it needs --confirmed: every shape is one that
// was confirmed) is asked nothing and approves every device in the scripted
// form (D266). The approval line is the caller's (run2), written once
// Phase B's interrupts are taken.
func (c *applyCtl) review(groups []*shapeGroup, apply []*applyOutcome, asJSON bool) reviewResult {
	inv := c.inv
	w := inv.app.Out.Stdout
	if asJSON {
		w = inv.app.Out.Stderr
	}
	pf := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
	inApply := map[*applyOutcome]bool{}
	for _, o := range apply {
		inApply[o] = true
	}
	pf("\n")
	seenHash := map[string]int{}
	for _, g := range groups {
		seenHash[g.hash]++
	}
	for _, g := range groups {
		first := g.devices[0]
		names := make([]string, len(g.devices))
		for i, o := range g.devices {
			names[i] = o.Name
		}
		state := "not confirmed yet"
		if g.confirmedOn != "" {
			state = "confirmed on " + g.confirmedOn
		}
		head := "Shape " + g.hash
		if g.hash == "" {
			head = "No shape"
		}
		if g.hash != "" && seenHash[g.hash] > 1 {
			state += "; the same change as another heading, with other notes"
		}
		pf("%s, %s (%s), %s:\n", head, howMany(len(g.devices), "device"), strings.Join(names, ", "), state)
		c.reviewStatements(pf, g)
		for _, l := range reviewNotes(first) {
			if !strings.HasPrefix(l, "@") {
				pf("%s\n", l)
			}
		}
		pf("\n")
	}
	// the devices left out of the apply, as the rows of the others
	width := 0
	for _, g := range groups {
		for _, o := range g.devices {
			width = max(width, len(o.Name))
		}
	}
	for _, g := range groups {
		for _, o := range g.devices {
			if inApply[o] {
				continue
			}
			if asJSON {
				j := o.json(applyJSON{})
				j.Phase = "apply"
				_ = json.NewEncoder(inv.app.Out.Stdout).Encode(j)
			} else {
				pf("  %-*s  %s\n", width, o.Name, cleanLine(o.line()))
			}
		}
	}
	var rv reviewResult
	if len(apply) == 0 {
		return rv
	}
	// A shape has one first device that runs alone (the canary) unless
	// --no-canary asks for the rest at once.
	how := ", one shape's first device at a time, each"
	if c.aa.noCanary {
		how = ", all at once, each"
	}
	if len(apply) == 1 {
		how = ""
	}
	hold := ""
	if c.aa.hold {
		hold = ", and held for your word after the fresh login"
	}
	names := make([]string, len(apply))
	for i, o := range apply {
		names[i] = o.Name
	}
	target := fmt.Sprintf("%s (%s)", howMany(len(apply), "device"), strings.Join(names, ", "))
	if len(apply) == 1 {
		target = names[0]
	}
	q := fmt.Sprintf("Apply to %s%s under commit confirmed %d and kept only after a fresh login as %s works and what landed is what the check showed%s?",
		target, how, c.run.minutes, c.user, hold)
	if c.aa.yes {
		pf("%s\n  --yes: every shape is one another device confirmed; going on.\n", q)
		for _, o := range apply {
			c.answered(o, true, "")
		}
		rv.approved = apply
		return rv
	}
	pf("%s\n", q)
	if len(apply) > 1 {
		pf("  Each device is applied only when its name is typed back.\n")
	}
	aw := 0
	for _, o := range apply {
		aw = max(aw, len(o.Name))
	}
	decline := func(o *applyOutcome, why string) {
		o.Skipped = why
		rv.declined = true
		c.answered(o, false, why)
		if !asJSON {
			pf("  %-*s  %s\n", aw, o.Name, cleanLine(o.line()))
		}
	}
	ended := false
	for i, o := range apply {
		if ended {
			decline(o, notApprovedEOF)
			continue
		}
		pf("  %-*s  %s\n", aw, o.Name, o.reviewLine())
		got, ok, interrupted := c.askName("  Type the device name to apply to " + o.Name + ": ")
		switch {
		case interrupted:
			// no line for a device not answered; one line says the review
			// ended and nothing was applied
			rv.interrupted = true
			for _, x := range apply[i:] {
				x.Skipped = notAppliedInterrupted
			}
			c.reviewInterrupted(rv.approved)
			rv.approved = nil
			return rv
		case !ok:
			ended = true
			decline(o, notApprovedEOF)
		case got != o.Name:
			decline(o, notApprovedWrong)
		default:
			rv.approved = append(rv.approved, o)
			c.answered(o, true, "")
		}
	}
	return rv
}

// reviewInterrupted ends a review that a Ctrl-C cut short: no device is
// applied, those already approved included (each a skipped row), and one
// line, with --json one object, says so beside the answers already logged.
func (c *applyCtl) reviewInterrupted(approved []*applyOutcome) {
	for _, o := range approved {
		o.Skipped = notAppliedInterrupted
	}
	c.inv.app.Audit().Raw("auth.notice", fmt.Sprintf("device config apply review user=%s result=interrupted applied=0 mode=%s",
		c.user, c.aa.reviewMode()))
	if c.aa.pull.json {
		_ = json.NewEncoder(c.inv.app.Out.Stdout).Encode(map[string]any{"phase": "review", "status": "interrupted",
			"reason": "the review was interrupted: nothing was applied", "mode": c.aa.reviewMode()})
	}
}

// reviewLine is a device's line before its question: its shape and the size
// of its change.
func (o *applyOutcome) reviewLine() string {
	shape := "no shape"
	if o.Out.Shape != "" {
		shape = "shape " + o.Out.Shape
		if o.ConfirmedOn != "" {
			shape += " (confirmed on " + o.ConfirmedOn + ")"
		} else {
			shape += " (new)"
		}
	}
	return shape + ", " + o.counts()
}

// askName asks one device's question. ok is false at the end of input;
// interrupted is true when a Ctrl-C (the invocation's context) came while it
// waited: the read is left behind, and the run ends without reading again.
func (c *applyCtl) askName(prompt string) (line string, ok, interrupted bool) {
	return c.inv.askLine(prompt)
}

// askLine asks one question at the terminal: the line typed (spaces and tabs
// around it dropped), ok false at the end of input, interrupted true when a
// Ctrl-C (the invocation's context) came while it waited, or before.
func (inv *invocation) askLine(prompt string) (line string, ok, interrupted bool) {
	ctx := inv.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return "", false, true
	}
	type answer struct {
		line string
		ok   bool
	}
	ch := make(chan answer, 1)
	pr := inv.app.Prompter()
	go func() {
		l, ok := pr.AskLine(prompt)
		ch <- answer{l, ok}
	}()
	select {
	case a := <-ch:
		if ctx.Err() != nil {
			return "", false, true
		}
		return a.line, a.ok, false
	case <-ctx.Done():
		return "", false, true
	}
}

// answered logs one device's answer to the review (0.2.17 D265, D266) and,
// with --json, prints its review object: never a value, never what was
// typed.
func (c *applyCtl) answered(o *applyOutcome, approved bool, why string) {
	word := "declined"
	if approved {
		word = "approved"
	}
	shape := "-"
	if o.Out != nil && o.Out.Shape != "" {
		shape = o.Out.Shape
	}
	c.inv.app.Audit().Raw("auth.notice", fmt.Sprintf("device config apply review user=%s device=%s shape=%s answer=%s mode=%s",
		c.user, o.Name, shape, word, c.aa.reviewMode()))
	if !c.aa.pull.json {
		return
	}
	j := applyJSON{Name: o.Name, Scope: o.Scope, Vendor: o.Vendor, Phase: "review", Status: word, Mode: c.aa.reviewMode(),
		Confirmed: o.ConfirmedOn, Reason: why}
	if shape != "-" {
		j.Shape = shape
	}
	_ = json.NewEncoder(c.inv.app.Out.Stdout).Encode(j)
}

// reviewStatements prints a group's statements under their sections, each
// section with its note. A statement every device of the group has is
// printed once; one that differs between them (a per-device value the shape
// masks: a location, a name) is printed for each device, after its name.
func (c *applyCtl) reviewStatements(pf func(string, ...any), g *shapeGroup) {
	first := g.devices[0]
	d := first.Delta
	count := map[string]int{}
	for _, o := range g.devices {
		mine := map[string]bool{}
		for _, l := range o.Delta.Lines {
			if s := l.Section + "\x00" + l.Shown(); !mine[s] {
				mine[s] = true
				count[s]++
			}
		}
	}
	common := func(l plan.Line) bool { return count[l.Section+"\x00"+l.Shown()] == len(g.devices) }
	var sections []string
	for _, o := range g.devices {
		for _, l := range o.Delta.Lines {
			if !slices.Contains(sections, l.Section) {
				sections = append(sections, l.Section)
			}
		}
	}
	for _, sec := range sections {
		if why := d.Of(sec).Why; why != "" {
			pf("  %-8s %s\n", sec, cleanLine(why))
		} else {
			pf("  %s\n", sec)
		}
		// the entries a block requires to be absent are listed apart, after the
		// statements, under a heading that counts them (D337)
		for _, removals := range []bool{false, true} {
			var shown []string
			indent := "    "
			if removals {
				indent = "      "
			}
			for _, l := range d.Lines {
				if l.Section == sec && l.Removal == removals && common(l) {
					shown = append(shown, indent+cleanLine(l.Shown()))
				}
			}
			for _, o := range g.devices {
				for _, l := range o.Delta.Lines {
					if l.Section == sec && l.Removal == removals && !common(l) {
						shown = append(shown, indent+o.Name+": "+cleanLine(l.Shown()))
					}
				}
			}
			if removals && len(shown) > 0 {
				pf("    Removals (%d), each one entry a block requires absent:\n", len(shown))
			}
			for _, s := range shown {
				pf("%s\n", s)
			}
		}
	}
}

// audit logs the approval: how many, which shapes, and the canary of each
// shape (the first approved device of the shape in the order of the apply,
// which the runner starts alone), or none with --no-canary, and how the
// review was answered (mode=attended|scripted, 0.2.17 D266).
func (c *applyCtl) audit(apply []*applyOutcome) {
	var shapes, canaries []string
	for _, o := range apply {
		if o.Out != nil && o.Out.Shape != "" && !slices.Contains(shapes, o.Out.Shape) {
			shapes = append(shapes, o.Out.Shape)
			canaries = append(canaries, o.Name)
		}
	}
	list, canary := "-", "none"
	if len(shapes) > 0 {
		list = strings.Join(shapes, ",")
	}
	if len(canaries) > 0 && !c.aa.noCanary {
		canary = strings.Join(canaries, ",")
	}
	c.inv.app.Audit().Raw("auth.notice", fmt.Sprintf("device config apply user=%s approved=%d shapes=%s canary=%s mode=%s",
		c.user, len(apply), list, canary, c.aa.reviewMode()))
}

// --- the summary -----------------------------------------------------------------

// tally counts the devices by the word of their final outcome.
func (c *applyCtl) tally() map[string]int {
	m := map[string]int{}
	for _, o := range c.rows {
		m[o.word()]++
		if o.HasDelta && len(o.Delta.HeldBack()) > 0 {
			m[heldKey]++
		}
		if o.HasDelta && o.Delta.BlocksOnly && o.Delta.OtherDifferences > 0 {
			m[otherKey]++
		}
	}
	return m
}

// heldKey counts the devices with something held back, beside their words: a
// device that had no change typed and one that had some typed both count.
const heldKey = "held-back"

// otherKey counts the devices of a --blocks run that differ elsewhere.
const otherKey = "other-left"

// summaryLine is the one-line count of the final words.
func summaryLine(m map[string]int) string {
	var parts []string
	for _, w := range []struct{ key, text string }{
		{"applied", "applied"}, {"applied-by-other", "applied by someone else's commit"}, {"checked", "checked"},
		{"no-change", "no change"}, {"rolled-back", "rolled back"}, {"pending", "PENDING"}, {"unknown", "unknown"},
		{"failed", "failed"}, {"unsupported", "unsupported"}, {"interrupted", "interrupted"}, {"skipped", "skipped"},
		{"not-started", "not started"}, {heldKey, "with changes held back"}, {otherKey, "with other differences left (blocks only)"},
	} {
		if n := m[w.key]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, w.text))
		}
	}
	if len(parts) == 0 {
		return "0 devices"
	}
	return strings.Join(parts, ", ")
}

// finish prints the summary and the notes and returns the exit status
// (D130): 0 every device applied, checked or had no change, 1 a device
// failed, rolled back or is pending (or a device of the review was declined,
// 0.2.17 D265, or an apply that had devices applied none and found none
// already applied: every one skipped), 2 with --exit-code a check that found
// a change, 130 interrupted (also at a question of the review).
func (c *applyCtl) finish(sum batch.Summary, declined bool) error {
	inv, aa := c.inv, c.aa
	m := c.tally()
	bad := m["failed"] + m["unsupported"] + m["rolled-back"] + m["pending"] + m["unknown"] + m["applied-by-other"] + m["interrupted"]
	code := batch.ExitOK
	// an apply that had devices and applied none of them did not do what it
	// was asked, even when each was only skipped
	nothing := !aa.check && len(c.rows) > 0 && m["applied"]+m["no-change"] == 0
	switch {
	case sum.Interrupted:
		code = batch.ExitInterrupted
	case bad > 0, declined, nothing:
		code = batch.ExitFailed
	case aa.exitCode && m["checked"] > 0:
		code = batch.ExitDiffers
	}
	if aa.pull.json {
		s := map[string]any{"checked": m["checked"], "no_change": m["no-change"], "applied": m["applied"] + m["applied-by-other"],
			"rolled_back": m["rolled-back"], "pending": m["pending"] + m["unknown"], "failed": m["failed"] + m["unsupported"],
			"skipped": m["skipped"], "not_started": m["not-started"], "held_back": m[heldKey], "exit": code}
		switch {
		case sum.Interrupted:
			s["stop"] = "interrupted"
		case sum.Stop == batch.StopMaxFailures:
			s["stop"] = "max-failures"
		case sum.Stop == batch.StopAuthFailure:
			s["stop"] = "auth-failed"
		}
		switch {
		case declined && !sum.Interrupted:
			s["stop"] = "not-approved"
		case nothing && s["stop"] == nil:
			s["stop"] = "nothing-applied"
		}
		if c.chosen != nil && c.chosen.skipped.any() {
			s["left_out"] = c.chosen.skipped.jsonMap()
		}
		if m := timingSummaryJSON(c.timings); m != nil {
			s["timings"] = m
		}
		b, _ := json.Marshal(map[string]any{"summary": s})
		inv.write(string(b) + "\n")
	} else {
		inv.echo("")
		inv.echo("  " + summaryLine(m))
		if l := sum.StopLine(); l != "" {
			inv.echo("  " + l)
		}
		inv.printTiming(c.timings, false, false)
		// a rolled-back or failed device says what to do next when it has a hint
		for _, o := range c.rows {
			if o.Hint != "" && o.Status == "" && o.Out == nil {
				inv.echo("  " + o.Name + ": " + o.Hint)
			}
		}
		c.chosen.printSkipped(inv)
		if aa.check && m["checked"] > 0 {
			inv.echo("  Nothing was committed: --check ends after the device's own commit check.")
		}
		if nothing && !declined && !sum.Interrupted && bad == 0 {
			inv.echo("  Nothing was applied: every device was skipped.")
		}
		if declined && !sum.Interrupted {
			inv.echo("  Nothing was sent to a device whose name was not typed back.")
		}
	}
	// a device that may be running the change under its timer is said on
	// standard error, in red, whatever the output's format (D138)
	for _, o := range c.rows {
		if o.Out != nil && (o.Out.Exit == devapply.ExitPending || o.Out.Exit == devapply.ExitWindowShort || o.Out.Exit == devapply.ExitUnknown) {
			inv.stderrLine(ui.Red + "PENDING " + o.Name + ui.NC + ": do not type commit or commit check on the device before " +
				o.Out.Until.Format("15:04:05") + "; it rolls the change back by itself then unless someone commits.")
		}
	}
	if !aa.pull.json {
		inv.echo("")
	}
	if code != 0 {
		return exit(code)
	}
	return nil
}
