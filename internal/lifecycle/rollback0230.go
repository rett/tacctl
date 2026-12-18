package lifecycle

// The rollback to 0.2.30, the release before 0.2.31 (rollback0231.go). 0.2.31
// changed no stored file 0.2.30 reads strictly but the Junos blocks: the policy-options
// and firewall blocks, and an 'add snmp community' or 'absent snmp community'
// line of an snmp block, are forms 0.2.30 refuses (a name it does not know in
// a list of tacctl.yaml, a statement the snmp grammar does not take). They are converted by the entry of
// rollbackAdditions for 0.2.31 (rollback_blocks.go, D338): the plan of the
// target itself converts nothing. The rest of what 0.2.31 and this release
// write is as 0.2.30 reads it: the stored state files, the per-tier sudoers
// text, the keys of tacctl.yaml, the fields of the store, the format of the
// pull records and of the reports in the users' homes and the saved back-outs
// of the plans. So the plan of the target leaves every other file alone, the
// per-tier sudoers drop-in included (0.2.30 to 0.2.31 and this release write
// the same text), removes no key and no field (the limits of the stored
// reports and the file transfer settings stay: 0.2.30 has them) and, but for
// those blocks, takes no snapshot. The reports in the users' homes stay too,
// the PDF ones included, and so does the marker
// /var/lib/tacctl/pdf-tools-offered. No other step of rollbackAdditions fires
// for it: they undo what 0.2.29 and older releases changed, for the targets
// older than the release that made the change.
//
// A later change that writes a new form of a stored file 0.2.30 refuses adds
// its conversion to rollbackAdditions; until it does, the target converts
// nothing else.

// planRollback0230 completes p (a plan whose tacctl.yaml was read and whose
// records hold no unsettled apply) for 0.2.30.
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
