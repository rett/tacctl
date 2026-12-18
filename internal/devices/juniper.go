package devices

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/rett/tacctl/internal/conf"
	"github.com/rett/tacctl/internal/policy"
	"github.com/rett/tacctl/internal/ui"
)

// The variables each Juniper template may use (cmd_config_juniper's
// envsubst whitelists).
var (
	juniperTacacsVars = []string{"SERVER_IP", "SECRET", "TEMPLATE_USERS", "TACPLUS_CONFIG", "MGMT_ACL_BLOCK",
		"CLASS_COMMAND_RULES", "VERIFY_COMMANDS", "GROUP_SUMMARY", "SNMP_BLOCK", "NETCONF_BLOCK"}
	juniperRadiusVars = []string{"SERVER_IP", "SECRET", "TEMPLATE_USERS", "RADIUS_CONFIG", "MGMT_ACL_BLOCK",
		"CLASS_COMMAND_RULES", "VERIFY_COMMANDS", "GROUP_SUMMARY", "SNMP_BLOCK", "NETCONF_BLOCK"}
)

// JuniperTemplate is the template a Juniper config renders.
func JuniperTemplate(protocol string) string {
	if protocol == RADIUS {
		return "juniper-radius"
	}
	return "juniper"
}

var (
	reSuperAdmin = regexp.MustCompile(`super|admin`)
	reRead       = regexp.MustCompile(`read`)
)

// juniperGroup is one group with a Juniper class, and the Junos login class
// suggested from its name.
type juniperGroup struct{ name, class, junos string }

// EngineerClass is the least-privilege class of the engineer role (D20),
// the one the role preset gives it: a group using it gets engineerBits as
// its template user's permissions.
const EngineerClass = policy.EngineerClass

// engineerBits are EN-CLASS's permission bits (D20).
var engineerBits = []string{"view", "view-configuration", "network", "clear", "trace", "reset", "configure", "rollback",
	"interface", "interface-control", "routing", "routing-control", "firewall", "firewall-control",
	"system", "system-control", "snmp"}

// juniperGroups is the awk over model_group_info: the groups with a
// Juniper class, the login class 'super-user' for a name with super or
// admin in it, 'read-only' for one with read, else 'operator'; a group
// whose class is EN-CLASS gets the engineer bits whatever its name.
func juniperGroups(d Data) []juniperGroup {
	var out []juniperGroup
	for _, g := range groupInfo(d.Model) {
		if g.class == "" || g.name == "" {
			continue
		}
		cls := "operator"
		if g.class == EngineerClass {
			cls = "engineer"
		} else if reSuperAdmin.MatchString(g.name) {
			cls = "super-user"
		} else if reRead.MatchString(g.name) {
			cls = "read-only"
		}
		out = append(out, juniperGroup{g.name, g.class, cls})
	}
	return out
}

// juniperServerRules is Step 3 (D6): for each class, the deny-commands and
// deny-configuration values the server sends at login with the class name
// (TACACS+ service junos-exec; RADIUS Juniper-Deny-Commands and
// Juniper-Deny-Configuration), with their sizes. All comments: the
// classes keep their permission bits and nothing here is pasted.
func juniperServerRules(c *conf.Config, groups []juniperGroup, protocol string) string {
	var b strings.Builder
	b.WriteString("# The classes in Step 1 carry permission bits only. At each login the server\n")
	if protocol == RADIUS {
		b.WriteString("# sends the group's deny values with its class (Juniper-Deny-Commands and\n" +
			"# Juniper-Deny-Configuration, next to Juniper-Local-User-Name), and Junos\n")
	} else {
		b.WriteString("# sends the group's deny values with its class (TACACS+ service junos-exec:\n" +
			"# deny-commands and deny-configuration, next to local-user-name), and Junos\n")
	}
	b.WriteString("# applies them on top of the class's permissions. Nothing to paste here: they\n" +
		"# are set on the tacctl server ('tacctl group junos <group> ...') and apply at\n" +
		"# the next login.\n")
	for _, g := range groups {
		b.WriteString("# class '" + g.class + "' (group '" + g.name + "')\n")
		sent := false
		for _, attr := range conf.JunosAttrs {
			items := policy.JunosSet(c, g.name, attr)
			if len(items) == 0 {
				continue
			}
			sent = true
			v := conf.JunosValue(items)
			fmt.Fprintf(&b, "#   %-19s %d/%d bytes: %s\n", conf.JunosArg(attr), len(v), conf.JunosLimit(attr), v)
		}
		if !sent {
			b.WriteString("#   none: tacctl group junos " + g.name + " deny-commands add '<regex>'\n")
		}
	}
	b.WriteString("# A class set up from the walkthrough of tacctl 0.2.1 or earlier may still hold\n" +
		"# 'tacctl group commands' rules translated into allow-commands/deny-commands.\n" +
		"# Those rules are Cisco's; delete them so only the permission bits and the\n" +
		"# server's values apply, e.g.:\n")
	for _, g := range groups {
		b.WriteString("#   delete system login class " + g.class + " allow-commands\n" +
			"#   delete system login class " + g.class + " deny-commands\n")
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// juniperAuthnOrder is the authentication-order of the scope's aaa-order
// for the method (tacplus or radius).
func juniperAuthnOrder(d Data, scope, method string) string {
	if localFirst(d.Conf, scope) {
		return "[ password " + method + " ]"
	}
	return method
}

// JuniperVars are the template variables of a Juniper config (the values
// cmd_config_juniper exports to envsubst).
func JuniperVars(req Request, d Data) map[string]string {
	c, scope := d.Conf, req.Scope
	groups := juniperGroups(d)
	serverIP, secret := d.authIP(""), scopeSecret(d, scope)
	if r := d.Radius; req.Protocol == RADIUS && r != nil {
		secret = r.Secret
		serverIP = d.authIP(r.ServerAddr)
	}

	// Each template user is bound to a LOCAL class of its own name (Junos
	// refuses permissions on its predefined classes).
	var users strings.Builder
	var idleClasses []string // the classes tacctl defines, for a release without the global idle-timeout
	for _, g := range groups {
		j := g.class
		switch g.junos {
		case "read-only":
			for _, p := range []string{"network", "view", "view-configuration"} {
				users.WriteString("set system login class " + j + " permissions " + p + "\n")
			}
		case "operator":
			for _, p := range []string{"network", "trace", "view", "view-configuration"} {
				users.WriteString("set system login class " + j + " permissions " + p + "\n")
			}
		case "engineer":
			users.WriteString("set system login class " + j + " permissions [ " + strings.Join(engineerBits, " ") + " ]\n")
		case "super-user":
			users.WriteString("set system login class " + j + " permissions all\n")
		default:
			users.WriteString("set system login user " + j + " class " + g.junos + "\n")
			continue
		}
		idleClasses = append(idleClasses, j)
		users.WriteString("set system login user " + j + " class " + j + "\n")
	}
	templateUsers := strings.TrimSuffix(users.String(), "\n")

	method := "tacplus"
	if req.Protocol == RADIUS {
		method = "radius"
	}
	order := juniperAuthnOrder(d, scope, method)
	idle := execTimeout(c, scope)
	// 'set system login idle-timeout' is global from Junos 16.1; before it the
	// timeout is set on each login class (the version gate, gates.go).
	idleLines := "set system login idle-timeout " + idle + "\n"
	if d.lacks("juniper", "system login idle-timeout") && len(idleClasses) > 0 {
		idleLines = "# This release has no 'system login idle-timeout': the timeout is set on each class.\n"
		for _, j := range idleClasses {
			idleLines += "set system login class " + j + " idle-timeout " + idle + "\n"
		}
	}

	tacplus := "delete system authentication-order\n" +
		"set system authentication-order " + order + "\n" +
		idleLines +
		"set system tacplus-server " + serverIP + " secret " + secret + "\n" +
		tacplusPort(serverIP, d.tacacsPortSet()) +
		"# Optional: pin client source IP for prefix-ACL matching on tacquito.\n" +
		"# Replace 10.0.0.1 with the device's management interface address, e.g.:\n" +
		"#   set system tacplus-server " + serverIP + " source-address 10.0.0.1\n" +
		"# Accounting events: login + change-log only. 'interactive-commands' is\n" +
		"# intentionally excluded because Junos internal daemons (mgd, jsd,\n" +
		"# health-probe op scripts, etc.) run non-tty CLI commands as root and\n" +
		"# generate a continuous stream of per-command accounting that is pure\n" +
		"# noise on the tacquito side. The login + change-log events still\n" +
		"# capture who logged in and who changed config.\n" +
		"set system accounting events [ login change-log ]\n" +
		"set system accounting destination tacplus"
	radius := ""
	if req.Protocol == RADIUS && d.Radius != nil {
		radius = "delete system authentication-order\n" +
			"set system authentication-order " + order + "\n" +
			idleLines +
			"set system radius-server " + serverIP + " port " + d.Radius.AuthPort + "\n" +
			"set system radius-server " + serverIP + " accounting-port " + d.Radius.AcctPort + "\n" +
			"set system radius-server " + serverIP + " secret " + secret + "\n" +
			"# Optional: pin client source IP for prefix-ACL matching on the server (it\n" +
			"# answers only devices whose source address is inside a prefix of the scope).\n" +
			"# Replace 10.0.0.1 with the device's management interface address, e.g.:\n" +
			"#   set system radius-server " + serverIP + " source-address 10.0.0.1\n" +
			"# Accounting events: login + change-log only.\n" +
			"set system accounting events [ login change-log ]\n" +
			"set system accounting destination radius"
	}

	// The lo0 filter from the management ACL: defined live, applied only
	// in a comment (a misapplied lo0 filter can cut the routing protocols
	// off the RE). IPv6 entries are skipped (family inet only).
	acl := d.ACL.Name
	snmpIn := d.snmpInput(scope)
	strict := d.ACL.Strict()
	var terms strings.Builder
	var strictPlain []string
	var strictTerms []strictTerm
	var reply *authReply
	if strict {
		strictPlain, strictTerms, reply = d.mgmtStrict(serverIP, req.Protocol)
		terms.WriteString(strictStatements("set firewall family inet filter "+acl+" term ", strictPlain, strictTerms))
	} else {
		for _, e := range d.mgmtPermits() {
			terms.WriteString("set firewall family inet filter " + acl + " term permit-mgmt from source-address " + e + "\n")
		}
	}
	// A firewall block that names the management filter, once it is rendered,
	// is not typed beside it: two sections cannot own one filter. The filter's
	// statements are left out of the block, in the walkthrough, the managed
	// sections and every plan (the names are in the "firewall_clash" entry).
	var clash []string
	if terms.Len() > 0 && d.Blocks.namesFirewallFilter(acl) {
		clash = []string{acl}
		d.Blocks = d.Blocks.withoutFirewallFilters(clash)
	}
	// An entry with services that do not include ssh is not listed (the
	// permit-mgmt term matches the source only), with a comment that says so.
	// The strict filter lists every entry, with its services.
	var skipped strings.Builder
	if !strict {
		for _, n := range d.mgmtSkipped("the Junos filter " + acl + " (its permit-mgmt term matches the source only)") {
			skipped.WriteString("# " + n + "\n")
		}
	}
	mgmt := skipped.String() + "# mgmt-acl empty — configure with 'tacctl config mgmt-acl add <cidr>' on the tacctl server\n" +
		"# to emit a source-restricted lo0 firewall filter here."
	if strict {
		mgmt = strictEmpty()
		if len(d.mgmtEntries()) > 0 {
			mgmt = d.strictNoSSH(scope)
		}
	}
	if skipped.Len() > 0 {
		mgmt = skipped.String() + "# no entry of the mgmt-acl list permits ssh (tcp/22) — configure with 'tacctl config mgmt-acl add <cidr>' on the tacctl server\n" +
			"# to emit a source-restricted lo0 firewall filter here."
	}
	if terms.Len() > 0 {
		f := "set firewall family inet filter " + acl + " term "
		// udp port 161 from the SNMP clients of Step 5 only, ahead of the
		// default-accept: the client list of Step 5 binds to communities,
		// so under SNMPv3 this term is the source restriction. Only udp
		// 161 is matched; routing protocols and everything else fall
		// through to default-accept (in the strict mode, to the discard).
		snmpTerms, snmpNote := "", ""
		var snmpSources []string // the sources of the permit-snmp term
		if clients := snmpIn.clientList(); snmpIn.Version != "" && len(clients) > 0 {
			// the clients of the scope's SNMP block are polling this
			// device too: their udp 161 must pass the same term, or the
			// deny-snmp term below would refuse a community the block
			// grants
			clients, listNote := d.Blocks.snmpClientPermits(clients)
			snmpSources = clients
			var sb strings.Builder
			for _, e := range clients {
				sb.WriteString(f + "permit-snmp from source-address " + e + "\n")
			}
			sb.WriteString(f + "permit-snmp from protocol udp\n" +
				f + "permit-snmp from destination-port snmp\n" +
				f + "permit-snmp then accept\n" +
				f + "deny-snmp from protocol udp\n" +
				f + "deny-snmp from destination-port snmp\n" +
				f + "deny-snmp then log\n" +
				f + "deny-snmp then discard\n")
			snmpTerms = sb.String()
			snmpNote = "# udp port 161 (SNMP, Step 5) is accepted from the SNMP clients only; this is the source restriction\n" +
				"# under SNMPv3, which the client list of Step 5 does not give.\n"
			if strict {
				snmpNote = "# udp port 161 (SNMP, Step 5) is accepted from the SNMP clients and from the sources the terms above accept\n" +
					"# for it, and refused from every other source (deny-snmp logs it).\n"
			}
			if listNote {
				snmpNote += "# A community of the SNMP block uses a client list that the device holds: its addresses are not\n" +
					"# visible to tacctl, so add them to the permit-snmp term by hand (or it refuses them).\n"
			}
			snmpIn.MgmtFilter = true
			snmpIn.MgmtStrict = strict
		}
		if strict {
			servicesNote := ""
			if len(strictTerms) > 0 {
				servicesNote = "#\n" +
					"# A source that has services is accepted for those only: ssh needs tcp/22 among them and\n" +
					"# NETCONF (Step 6) tcp/830; a source without services has every port.\n"
			}
			if reply != nil {
				reply.snmp = prefixesHold(snmpSources, reply.source)
			}
			mgmt = strictHeader(scope) +
				terms.String() +
				snmpTerms +
				authReplyStatements("set firewall family inet filter "+acl+" term ", reply) +
				authReplyNote(reply, snmpTerms != "") +
				servicesNote +
				snmpNote +
				"#\n" +
				"# Apply (review first):\n" +
				"# set interfaces lo0 unit 0 family inet filter input " + acl
		} else {
			mgmt = "# Restrict SSH / NETCONF to the configured mgmt subnets.\n" +
				"# These 'set firewall' lines define the filter in the candidate config.\n" +
				"# Activate it by uncommenting the 'set interfaces lo0 …' line below\n" +
				"# after reviewing — a misapplied lo0 filter can blackhole BGP / OSPF /\n" +
				"# IS-IS to the RE.\n" +
				skipped.String() +
				terms.String() +
				f + "permit-mgmt from protocol tcp\n" +
				f + "permit-mgmt from destination-port [ ssh 830 ]\n" +
				f + "permit-mgmt then accept\n" +
				f + "deny-mgmt from protocol tcp\n" +
				f + "deny-mgmt from destination-port [ ssh 830 ]\n" +
				f + "deny-mgmt then log\n" +
				f + "deny-mgmt then discard\n" +
				snmpTerms +
				f + "default-accept then accept\n" +
				"#\n" +
				"# tcp port 830 (NETCONF over ssh, Step 6) is permitted by the same terms as ssh.\n" +
				snmpNote +
				"#\n" +
				"# Apply (review first):\n" +
				"# set interfaces lo0 unit 0 family inet filter input " + acl
		}
	}

	verify := "  show configuration system tacplus-server\n  show configuration system authentication-order"
	if req.Protocol == RADIUS {
		verify = "  show configuration system radius-server\n  show configuration system authentication-order\n" +
			"  show configuration system accounting"
	}
	if snmpIn.Version != "" || len(snmpIn.Block) > 0 {
		verify += "\n  show configuration snmp"
	}
	// The system block's hierarchies, each one the block states.
	system := d.Blocks.systemLines(scope)
	for _, h := range systemHierarchies(d.Blocks.System) {
		verify += "\n  show configuration " + h
	}
	// the policy-options block's lists
	policyOptions := d.Blocks.policyOptionsLines(scope)
	if d.Blocks.PolicyOptions != nil {
		for _, h := range policyOptionsHierarchies(d.Blocks.PolicyOptions) {
			verify += "\n  show configuration " + h
		}
	}
	// the firewall block's filters
	firewall := d.Blocks.firewallLines(scope)
	if len(clash) > 0 {
		firewall = append([]string{"# " + FirewallClashWhy(clash)}, firewall...)
	}
	for _, h := range firewallHierarchies(d.Blocks.Firewall) {
		verify += "\n  show configuration " + h
	}
	for _, g := range groups {
		verify += "\n  show configuration system login user " + g.class
	}
	if req.Protocol == RADIUS {
		verify += "\n  show cli authorization    (after a RADIUS login: lists the server's deny values)"
	} else {
		verify += "\n  show cli authorization    (after a TACACS+ login: lists the server's deny values)"
	}

	var summary strings.Builder
	for _, g := range groups {
		desc := g.junos
		switch g.junos {
		case "read-only":
			desc = "local: network/view + view-configuration"
		case "operator":
			desc = "local: network/trace/view + view-configuration"
		case "engineer":
			desc = "local: operator bits + clear, reset, configure/rollback and interface, routing, firewall, system, snmp"
		case "super-user":
			desc = "local: all"
		}
		var sets []string
		for _, attr := range conf.JunosAttrs {
			if items := policy.JunosSet(c, g.name, attr); len(items) > 0 {
				sets = append(sets, conf.JunosArg(attr)+" "+strconv.Itoa(len(conf.JunosValue(items)))+"/"+strconv.Itoa(conf.JunosLimit(attr)))
			}
		}
		line := "  " + g.name + ": " + g.class + " (" + desc + ")"
		if len(sets) > 0 {
			line += ", junos: " + strings.Join(sets, ", ")
		}
		summary.WriteString(line + "\n")
	}

	// Step 3: what the server sends per class at login (D6). The classes
	// keep their permission bits; nothing here is pasted.
	classRules := juniperServerRules(c, groups, req.Protocol)

	// The scope's system block follows the SNMP step as the trailing lines of
	// its block (the template's own steps keep their numbers): the same
	// statements are the managed system section, so the walkthrough and a
	// pull's compare cannot drift. SNMP_STEP is the step alone, SYSTEM_BLOCK
	// the system lines, and neither is a template variable.
	snmpStep := JuniperSNMP(snmpIn).Text
	snmpBlock := snmpStep
	if len(system) > 0 {
		snmpBlock += "\n" + strings.Join(system, "\n")
	}
	if absent := d.Blocks.absentLines(scope); len(absent) > 0 {
		snmpBlock += "\n" + strings.Join(absent, "\n")
	}
	if len(policyOptions) > 0 {
		snmpBlock += "\n" + strings.Join(policyOptions, "\n")
	}
	if len(firewall) > 0 {
		snmpBlock += "\n" + strings.Join(firewall, "\n")
	}

	return map[string]string{
		"SERVER_IP":            serverIP,
		"SECRET":               secret,
		"TEMPLATE_USERS":       templateUsers,
		"TACPLUS_CONFIG":       tacplus,
		"RADIUS_CONFIG":        radius,
		"MGMT_ACL_BLOCK":       mgmt,
		"CLASS_COMMAND_RULES":  classRules,
		"VERIFY_COMMANDS":      verify,
		"GROUP_SUMMARY":        summary.String(),
		"SNMP_BLOCK":           snmpBlock,
		"SNMP_STEP":            snmpStep,
		"SYSTEM_BLOCK":         strings.Join(system, "\n"),
		"POLICY_OPTIONS_BLOCK": strings.Join(policyOptions, "\n"),
		"FIREWALL_BLOCK":       strings.Join(firewall, "\n"),
		"NETCONF_BLOCK": JuniperNetconf(NetconfInput{Restricted: d.Restricted, MgmtFilter: terms.Len() > 0,
			State: d.Netconf.State, ConnectionLimit: d.Netconf.ConnectionLimit, RateLimit: d.Netconf.RateLimit}),
		// Not a template variable: the authentication-order the notes name.
		"authn_order": order,
		// Not a template variable either: the filters of the firewall block
		// left out because they are the management filter.
		firewallClashVar: strings.Join(clash, " "),
	}
}

// renderJuniper is cmd_config_juniper after its checks.
func renderJuniper(o *out, req Request, d Data) error {
	t, err := ResolveTemplate(d.TemplateDir, JuniperTemplate(req.Protocol))
	if err != nil {
		return err
	}
	if err := d.blockProblem(req); err != nil {
		return err
	}
	vars := JuniperVars(req, d)
	allowed := juniperTacacsVars
	if req.Protocol == RADIUS {
		allowed = juniperRadiusVars
	}
	bg := BreakGlassFor(req, d)
	vars[breakGlassVar] = juniperBreakGlass(bg)
	allowed = withBreakGlassVar(allowed)
	snmp := JuniperSNMP(d.snmpInput(req.Scope))
	o.header("Juniper Junos Configuration", req.Scope, protocolNote(req.Protocol, req.Source),
		otherScopes(d.Model, req.Scope), "Copy and paste into the device (configure mode):")
	o.addressRoles(d, req.Protocol)
	o.write(Expand(t.Text, allowed, vars))
	o.rule()
	o.heading(ui.Yellow, "Group → Juniper Class Mapping:")
	o.write(vars["GROUP_SUMMARY"])
	o.echo("")
	if req.Protocol == RADIUS {
		o.summaryLimits("juniper", req.Scope, d.Radius, d.tacacsPort())
		o.echo("")
		o.heading(ui.Yellow, "Notes:")
		o.echo("  - Template users MUST exist before RADIUS logins will work: the server names")
		o.echo("    one in Juniper-Local-User-Name and Junos logs the user in as that local user")
		o.echo("  - With authentication-order '" + vars["authn_order"] + "', Junos falls back to the local")
		o.echo("    password when no RADIUS server answers; test with the server unreachable")
		o.echo("    before relying on it. A reject from the server does not fall through to local")
		o.echo("  - If a login fails silently, the template user is likely missing")
		o.echo("  - Each template-user is bound to a LOCAL class of the same name;")
		o.echo("    edit its 'permissions' to fit your policy (Junos refuses to set")
		o.echo("    permissions on the predefined read-only/operator/super-user names)")
		o.echo("  - Uncomment and edit the source-address line to pin the client")
		o.echo("    source IP; the server matches it against the scope's prefixes")
		o.echo("  - Junos replaces the plaintext 'secret' with '$9$...' on commit,")
		o.echo("    but it sits in the candidate config until then — commit promptly")
		o.echo("    and protect the commit archive (/config/rescue.conf, juniper.conf.*).")
		o.echo("  - Using template: " + t.Origin())
		o.echo("")
		o.echoE(ui.Bold + "Verify after commit:" + ui.NC)
		o.echo(vars["VERIFY_COMMANDS"])
		o.echo("")
		o.unfilledBreakGlass(bg)
		o.unfilled(t.snmpGaps(snmp))
		return nil
	}
	o.heading(ui.Yellow, "Notes:")
	o.echo("  - Template users MUST exist before TACACS+ logins will work")
	o.echo("  - With authentication-order 'tacplus', Junos auto-falls-back to")
	o.echo("    local password ONLY when the tacplus server is unreachable —")
	o.echo("    a tacplus reject does not fall through to local")
	o.echo("  - If a login fails silently, the template user is likely missing")
	o.echo("  - Each template-user is bound to a LOCAL class of the same name;")
	o.echo("    edit its 'permissions' to fit your policy (Junos refuses to set")
	o.echo("    permissions on the predefined read-only/operator/super-user names)")
	o.echo("  - Uncomment and edit the source-address line to pin the client")
	o.echo("    source IP for prefix-ACL matching on tacquito")
	o.echo("  - Junos replaces the plaintext 'secret' with '$9$...' on commit,")
	o.echo("    but it sits in the candidate config until then — commit promptly")
	o.echo("    and protect the commit archive (/config/rescue.conf, juniper.conf.*).")
	o.echo("  - Using template: " + t.Origin())
	o.echo("")
	o.echoE(ui.Bold + "Verify after commit:" + ui.NC)
	o.echo(vars["VERIFY_COMMANDS"])
	o.echo("")
	o.unfilledBreakGlass(bg)
	o.unfilled(t.snmpGaps(snmp))
	return nil
}

// tacplusPort is the statement that sets the TACACS+ server's port, written
// only for a listener that is not on the default (Junos uses 49 when none is
// given); "" for the default.
func tacplusPort(server, port string) string {
	if port == "" {
		return ""
	}
	return "set system tacplus-server " + server + " port " + port + "\n"
}
