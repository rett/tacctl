package cli

import (
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/rett/tacctl/internal/audit"
	"github.com/rett/tacctl/internal/blocks"
	"github.com/rett/tacctl/internal/devreg"
	"github.com/rett/tacctl/internal/hosts"
	"github.com/rett/tacctl/internal/model"
	"github.com/rett/tacctl/internal/tier"
)

// '_completion-names <kind>' is bash completion's bridge to live names
// ('sudo -n tacctl _completion-names <kind>', bin/tacctl.sh at 0.1.16): it
// runs the tier gate and preflight, then prints the names one per line.
// A kind is answered when completionKinds or completionArgKinds has it; any
// other kind prints nothing (exit 0). A new kind is one entry.
var completionKinds = map[string]func(m *model.Model) []string{
	// model_users: every user, the accounting sink included, sorted.
	KindUsers: (*model.Model).UserNames,
	// model_groups and model_scopes: every name, sorted.
	KindGroups: (*model.Model).GroupNames,
	KindScopes: (*model.Model).ScopeNames,
}

// completionArgKinds are the native kinds that are not model names: they
// are answered from the invocation's services, with the words after the
// kind ('_completion-names listeners [<backend>]').
var completionArgKinds = map[string]func(inv *invocation, args []string) []string{
	// _completion_listeners: listener names, every backend's or one's.
	KindListeners: (*invocation).listenerNames,
	// The break-glass users recorded for a scope ('scope breakglass <scope> remove').
	KindBreakGlass: (*invocation).breakGlassNames,
	// The blocks of the vendor of a device ('device block <name> show <block>').
	KindDeviceBlocks: (*invocation).deviceBlockNames,
	// backup_names | head -50: snapshots newest first, then old-style ids.
	KindBackups: (*invocation).backupNames,
	// BACKEND_IDS, and backends_enabled 2>/dev/null || true.
	KindBackends:        (*invocation).backendNames,
	KindEnabledBackends: (*invocation).enabledBackendNames,
	// The enrolled hosts' names (the registry at Paths.LinuxHosts), and every
	// name 'ssh' and 'device' accept; both filtered to the caller's scopes.
	KindHosts:   (*invocation).hostNames,
	KindDevices: (*invocation).deviceNames,
	// The registry devices of one vendor, filtered to the caller's scopes.
	KindCiscoDevices:   vendorNames("cisco"),
	KindJuniperDevices: vendorNames("juniper"),
	// The devices and hosts with a break-glass hold ('breakglass release').
	KindHeld: (*invocation).heldNames,
	// The shapes of 'device config apply' ('device config shapes --show').
	KindShapes: (*invocation).shapeNames,
	// The caller's own device reports ('device reports show|export|...').
	KindReports: (*invocation).reportNames,
}

// completionDescKinds answer '_completion-names <kind> --desc' (the shell's
// Tab listing): one 'name<TAB>description' line per name, the same names,
// in the same order, behind the same scope filter, as without --desc. A
// kind that is not here answers --desc with its plain names. With
// --desc-short (the generated scripts, which print one line per name) the
// description is the vendor and the scope alone, without the address.
var completionDescKinds = map[string]func(inv *invocation, short bool) []string{
	KindHosts:          (*invocation).hostDescs,
	KindDevices:        (*invocation).deviceDescs,
	KindCiscoDevices:   vendorDescs("cisco"),
	KindJuniperDevices: vendorDescs("juniper"),
}

// descLine is 'name<TAB>description' with the words of the description
// that are not empty.
func descLine(name string, words ...string) string {
	var d []string
	for _, w := range words {
		if w != "" {
			d = append(d, w)
		}
	}
	if len(d) == 0 {
		return name
	}
	return name + "\t" + strings.Join(d, " ")
}

// hostOf is the host of a [user@]host target.
func hostOf(target string) string {
	_, after, ok := strings.Cut(target, "@")
	if ok {
		return after
	}
	return target
}

// hostDescs are the enrolled hosts as 'name<TAB>linux <host> <scope>' ('linux
// <scope>' when short).
func (inv *invocation) hostDescs(short bool) []string {
	reg, err := hosts.LoadRegistry(inv.app.Paths.LinuxHosts)
	if err != nil {
		return nil
	}
	f := inv.callerScopes()
	var out []string
	for _, e := range reg.Entries() {
		if f.allows(e.Scope) {
			out = append(out, descLine(e.Name, "linux", unless(short, hostOf(e.Target)), e.Scope))
		}
	}
	return out
}

// deviceDescs are the names of the 'devices' kind, each with '<vendor>
// <address> <scope>' (an enrolled host: 'linux <host> <scope>'); only
// entries the caller's scopes allow are named, as for the names. When the
// registry cannot be joined with the store the names come without a
// description.
func (inv *invocation) deviceDescs(short bool) []string {
	names := inv.deviceNames(nil)
	_, res, err := inv.deviceLoad()
	if err != nil {
		return names
	}
	f := inv.callerScopes()
	by := map[string]string{}
	for _, e := range res.Visible(devreg.ScopeFilter{Restricted: f.restricted, Scopes: f.scopes}) {
		by[e.Name] = entryDesc(e, short)
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		if l, ok := by[n]; ok {
			out = append(out, l)
		} else {
			out = append(out, n)
		}
	}
	return out
}

// entryDesc is the 'devices' line of an entry: 'name<TAB><vendor> <address>
// <scope>', or '<vendor> <scope>' when short.
func entryDesc(e devreg.Entry, short bool) string {
	where := e.Address
	if where == "" {
		where = hostOf(e.Target)
	}
	if where == "" {
		where = e.Hostname
	}
	return descLine(e.Name, e.Vendor, unless(short, where), e.Scope)
}

// unless is s, or "" when skip.
func unless(skip bool, s string) string {
	if skip {
		return ""
	}
	return s
}

// vendorEntries are the registry devices of vendor (never an enrolled
// host) that the caller's scopes allow, sorted by name. A registry that
// cannot be read is no entries.
func (inv *invocation) vendorEntries(vendor string) []devreg.Entry {
	_, res, err := inv.deviceLoad()
	if err != nil {
		return nil
	}
	f := inv.callerScopes()
	var out []devreg.Entry
	for _, e := range res.Visible(devreg.ScopeFilter{Restricted: f.restricted, Scopes: f.scopes}) {
		if e.Source == devreg.SourceDevice && e.Vendor == vendor {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b devreg.Entry) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// deviceBlockNames are the block names of the vendor of the device the first
// argument names: policy-options is for Junos only. A device the caller may
// not see, or that is not in the registry, has every block named (the verb
// refuses what does not fit).
func (inv *invocation) deviceBlockNames(args []string) []string {
	if _, res, err := inv.deviceLoad(); err == nil && len(args) > 0 {
		if e, ok := res.Lookup(args[0], inv.deviceFilter()); ok && e.Source == devreg.SourceDevice {
			if e.Vendor == blocks.VendorCisco || e.Vendor == blocks.VendorJuniper {
				return blocks.KnownBlocksFor(e.Vendor)
			}
		}
	}
	return slices.Clone(blocks.KnownBlocks)
}

// vendorNames answers a vendor's devices kind: the names of vendorEntries.
func vendorNames(vendor string) func(inv *invocation, args []string) []string {
	return func(inv *invocation, _ []string) []string {
		var out []string
		for _, e := range inv.vendorEntries(vendor) {
			out = append(out, e.Name)
		}
		return out
	}
}

// vendorDescs answers a vendor's devices kind with --desc: the lines of
// the 'devices' kind, for vendorEntries.
func vendorDescs(vendor string) func(inv *invocation, short bool) []string {
	return func(inv *invocation, short bool) []string {
		var out []string
		for _, e := range inv.vendorEntries(vendor) {
			out = append(out, entryDesc(e, short))
		}
		return out
	}
}

// scopeFilter is what a caller may see of the registries: everything for
// an administrator (superuser, unrestricted), the user's own scopes for
// the lower tiers (docs/plans/operator-console.md 8). It is also what an
// engineer may change: the devices of their own scopes (D18).
type scopeFilter struct {
	restricted bool
	scopes     []string
}

// allows reports whether an entry of scope may be named.
func (f scopeFilter) allows(scope string) bool {
	return !f.restricted || slices.Contains(f.scopes, scope)
}

// ownScope is nil when the caller may change what scope holds (its devices,
// tags, staging addresses and hosts): always, but for a caller f restricts
// (an engineer: the tier gate keeps the lower tiers from every change),
// whose own scopes it must be one of (D18). The refusal is printed, exit 1.
func (inv *invocation) ownScope(f scopeFilter, scope string) error {
	if f.allows(scope) {
		return nil
	}
	yours := "none"
	if len(f.scopes) > 0 {
		yours = strings.Join(f.scopes, ", ")
	}
	return inv.scopeRefusal(scope, "Scope '"+scope+"' is not one of yours: the engineer tier changes the devices of its own scopes only (yours: "+yours+"). Nothing was changed.")
}

// scopeAddrProblem is why a restricted caller (an engineer) may not work with
// an address that scope answers ("" for a caller the filter does not
// restrict, and for a scope of their own). The logins that are the caller's
// own TACACS+ account are held to their scopes already (loginProblem); a
// local account's are not, and every address-based verb asks this.
func (inv *invocation) scopeAddrProblem(scope string) string {
	f := inv.callerScopes()
	if f.allows(scope) {
		return ""
	}
	yours := "none"
	if len(f.scopes) > 0 {
		yours = strings.Join(f.scopes, ", ")
	}
	return "that address is in a scope that is not one of yours: the engineer tier works with the addresses of its own scopes only (yours: " + yours + ")"
}

// scopeNotFound is nil when the caller may read scope (an administrator any
// scope, an engineer one of their own). Another scope is answered as one
// that does not exist, as another scope's device is "not found". That does
// not hide the name ('scope list' names every scope to every tier); it
// keeps what an engineer may read of a scope (its secret and settings)
// from a scope that is not theirs, and a refusal that told the two cases
// apart would only say what 'scope list' already says.
func (inv *invocation) scopeNotFound(f scopeFilter, scope string) error {
	if f.allows(scope) {
		return nil
	}
	return inv.scopeRefusal(scope, "Scope '"+scope+"' does not exist.")
}

// scopeRefusal prints msg and returns the refusal: the typed scope denial
// when the scope exists (it is outside the caller's own), a plain refusal
// for a name that is no scope (a typo is not a denial).
func (inv *invocation) scopeRefusal(scope, msg string) error {
	err := inv.usageErr(msg)
	if s, serr := inv.scopeOf(scope); serr == nil && s != nil {
		return inv.denied(reasonScope, err)
	}
	return err
}

// secretRead logs a reveal of a secret, whoever makes it (kind scope): who
// read which scope's, never the value (docs/plans/0.2.3-plan.md D45, 0.2.17
// D253). It is the one way a verb logs a reveal, and it is called before the
// secret is printed: under audit.strict a line that cannot be written
// refuses the reveal here (audit.Writer.Reveal panics with the refusal, which
// the dispatcher makes the command's exit 1), so nothing is shown. It runs on
// the command's own goroutine, never on a worker.
func (inv *invocation) secretRead(kind, name string) {
	inv.app.Audit().Reveal(audit.Info, "secret-read", kvp("kind", kind), kvp("name", name), audit.Pair("by", inv.sudoUser()))
}

// secretUse logs a secret read to build something that is not printed as it
// is (the managed renders that 'device config' compares, plans and applies):
// the same secret-read line as secretRead, but audit.strict does not refuse
// it; a line that cannot be written is the D248 warning.
func (inv *invocation) secretUse(kind, name string) {
	inv.detailAt(audit.Info, "secret-read", kvp("kind", kind), kvp("name", name))
}

// callerScopes is the filter of the caller (SUDO_USER); a lower-tier caller
// whose model cannot be read sees nothing.
func (inv *invocation) callerScopes() scopeFilter {
	switch inv.tierGate().Caller(inv.ctx) {
	case tier.Readonly, tier.Operator, tier.Engineer:
	default:
		return scopeFilter{}
	}
	m, err := inv.model()
	if err != nil {
		return scopeFilter{restricted: true}
	}
	f := scopeFilter{restricted: true}
	if u := m.User(inv.app.Env.Get("SUDO_USER")); u != nil {
		f.scopes = u.Scopes
	}
	return f
}

// hostNames are the enrolled hosts' names, in file order.
func (inv *invocation) hostNames([]string) []string {
	reg, err := hosts.LoadRegistry(inv.app.Paths.LinuxHosts)
	if err != nil {
		return nil
	}
	f := inv.callerScopes()
	var out []string
	for _, e := range reg.Entries() {
		if f.allows(e.Scope) {
			out = append(out, e.Name)
		}
	}
	return out
}

// nameProvider lists names of one more source for the 'devices' kind: the
// scope filter of the caller says which entries it may see. The device
// registry (WP6.1a) registers one from its file's init.
type nameProvider func(inv *invocation, f scopeFilter) []string

var deviceNameProviders []nameProvider

// registerDeviceNames adds a source of names to the 'devices' kind.
func registerDeviceNames(p nameProvider) { deviceNameProviders = append(deviceNameProviders, p) }

// deviceNames are the hosts' names and every provider's, sorted, once each.
func (inv *invocation) deviceNames([]string) []string {
	f := inv.callerScopes()
	seen := map[string]bool{}
	var out []string
	add := func(l []string) {
		for _, n := range l {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	add(inv.hostNames(nil))
	for _, p := range deviceNameProviders {
		add(p(inv, f))
	}
	slices.Sort(out)
	return out
}

func completionNamesCmd(inv *invocation) *cobra.Command {
	c := hidden("_completion-names")
	c.RunE = func(cmd *cobra.Command, args []string) error {
		kind := arg(args, 0)
		return inv.native(withPreflight, func(args []string) error {
			if n := len(args); n == 2 && (args[1] == "--desc" || args[1] == "--desc-short") {
				if descs, ok := completionDescKinds[kind]; ok {
					if l := descs(inv, args[1] == "--desc-short"); len(l) > 0 {
						inv.write(strings.Join(l, "\n") + "\n")
					}
					return nil
				}
				args = args[:1]
			}
			if names, ok := completionArgKinds[kind]; ok {
				if l := names(inv, args[1:]); len(l) > 0 {
					inv.write(strings.Join(l, "\n") + "\n")
				}
				return nil
			}
			names, ok := completionKinds[kind]
			if !ok {
				return nil
			}
			// 'model_users 2>/dev/null': a model that cannot be read is
			// exit 1 with nothing printed (set -e).
			// the listings' model: the managed scope is never offered
			m, err := inv.shownModel()
			if err != nil {
				return exit(1)
			}
			if l := names(m); len(l) > 0 {
				inv.write(strings.Join(l, "\n") + "\n")
			}
			return nil
		})(cmd, args)
	}
	return c
}
