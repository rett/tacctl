package lifecycle

// The rollback to 0.2.30, the release before this one. This release so far
// changes no stored file 0.2.30 reads strictly: what it changes first is the
// list of rollback targets, the note that says a plan's back-out is not kept
// and the command a scope's nudge suggests, which are code and text, not a
// form of a file. The stored state files, the
// per-tier sudoers text, the keys of tacctl.yaml, the fields of the store, the
// format of the pull records and of the reports in the users' homes, the
// blocks and the saved back-outs of the plans are all as 0.2.30 reads them.
// So 0.2.30 reads every file this release writes and the plan of the target
// converts nothing: it leaves every file alone, the per-tier sudoers drop-in
// included (0.2.30 and this release write the same text), removes no key and
// no field (the limits of the stored reports and the file transfer settings
// stay: 0.2.30 has them) and takes no snapshot. The reports in the users'
// homes stay too, the PDF ones included, and so does the marker
// /var/lib/tacctl/pdf-tools-offered. No step of rollbackAdditions fires for it
// either: they undo what 0.2.29 and older releases changed, for the targets
// older than the release that made the change.
//
// A later change of this release that writes a new form of a stored file
// (a block statement 0.2.30 refuses) adds the conversion here; until it does,
// the target converts nothing.

// planRollback0230 completes p (a plan whose tacctl.yaml was read and whose
// records hold no unsettled apply) for the release before this one.
func planRollback0230(p *RollbackPlan) (*RollbackPlan, error) {
	pt := p.in.Paths
	p.Steps = append(p.Steps, p.lockdownKeysStep(RollbackTarget0230))
	p.Steps = append(p.Steps, RollbackStep{Title: "leave every other file untouched",
		Lines: []string{pt.StoreFile + ", " + pt.DevicesFile + ", " + pt.ConsoleFile + ", the per-tier and the group sudoers drop-ins, the SNMP credentials, the pull records, the reports in the users' homes, the blocks, the apply state directory, the host registry and the rendered backend files are in formats " + RollbackTarget0230 + " reads;",
			"nothing is re-rendered or restarted, and no device is contacted"}})
	if p.in.WithHosts {
		p.Steps = append(p.Steps, RollbackStep{Title: "the enrolled Linux hosts (--hosts)",
			Lines: []string{"nothing to do for " + RollbackTarget0230 + ": this release changed nothing on the enrolled hosts; no host is synced"}})
	}
	return p, nil
}
