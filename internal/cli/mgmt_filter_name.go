package cli

// The name of tacctl's own Junos filter (the management filter, MGMT-ACL
// unless 'config mgmt-acl juniper-name' or 'scope mgmt-acl <scope>
// juniper-name' says otherwise) is reserved: a firewall block that states
// terms of a filter of that name would make one object of tacctl's section and
// the block's. The block verbs refuse such a block (blockCtx.mgmtFilterClash);
// these are the refusals of the two verbs that rename the filter, which would
// make a block that is fine today name it.

import (
	"slices"
	"strings"

	"github.com/rett/tacctl/internal/blocks"
	"github.com/rett/tacctl/internal/policy"
)

// firewallBlocksNaming are the places whose Junos firewall block names a filter
// of the given name, among the scopes that scopeIn says (and the devices that
// answer to them): "scope 'lab'", "device 'sw1'". A block that cannot be read
// or does not lint is not one.
func (inv *invocation) firewallBlocksNaming(name string, scopeIn func(scope string) bool) []string {
	st := inv.deviceBlockStore()
	cfg := inv.app.Conf()
	names := func(l blocks.Level, layer blocks.Layer) bool {
		text, err := st.Read(l, blocks.VendorJuniper, blocks.BlockFirewall)
		if err != nil {
			return false
		}
		doc, fs, err := blocks.LintFor(blocks.VendorJuniper, blocks.BlockFirewall, string(text), layer)
		if err != nil || blocks.HasErrors(fs) {
			return false
		}
		fb, ok := doc.(*blocks.FirewallBlock)
		return ok && slices.Contains(fb.FilterNames(), name)
	}
	var out []string
	scopes, _ := st.Scopes()
	for _, s := range scopes {
		if scopeIn(s) && policy.BlockInForce(cfg, s, blocks.VendorJuniper, blocks.BlockFirewall) && names(blocks.ScopeLevel(s), blocks.LayerScope) {
			out = append(out, "scope '"+s+"'")
		}
	}
	if _, res, err := inv.deviceLoad(); err == nil {
		for _, e := range res.Visible(inv.deviceFilter()) {
			if e.Vendor != blocks.VendorJuniper || !scopeIn(e.Scope) ||
				!slices.Contains(policy.DeviceBlockNames(cfg, e.Name, blocks.VendorJuniper), blocks.BlockFirewall) {
				continue
			}
			if names(blocks.DeviceLevel(e.Name), blocks.LayerDevice) {
				out = append(out, "device '"+e.Name+"'")
			}
		}
	}
	return out
}

// refuseMgmtFilterName is the refusal of a Junos filter name for tacctl's
// management filter that a firewall block of the places it would reach already
// uses (nil when none does). scope is the scope the name is for, "" for the
// global name, which reaches every scope with no name of its own.
func (inv *invocation) refuseMgmtFilterName(value, scope string) error {
	scopeIn := func(s string) bool { return s == scope }
	where := "scope '" + scope + "'"
	if scope == "" {
		scopeIn = func(s string) bool { return inv.confGet("scope_mgmt_acl.names.juniper."+s, "") == "" }
		where = "the scopes with no name of their own"
	}
	hit := inv.firewallBlocksNaming(value, scopeIn)
	if len(hit) == 0 {
		return nil
	}
	return inv.usageErr("the Junos filter name " + value + " is a filter that the firewall block of " + strings.Join(hit, ", ") + " states terms of, and tacctl's management filter of " + where +
		" would then be the same filter: name the block's filter differently ('tacctl scope block <scope> juniper edit firewall', 'tacctl device block <name> edit firewall'), or choose another name. Nothing was changed.")
}
