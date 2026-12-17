package plan

// The ownership tables (plan §4 for Junos, §4b for IOS; apply-deferred.md
// D79) and the class table, as data. A row names an object tacctl renders;
// what the planner may delete is decided by the row's Mode and by nothing
// else. Each row has a test (owned_test.go) and a row without one fails it.

import (
	"slices"
	"sort"
	"strings"

	"github.com/rett/tacctl/internal/devconf"
)

// Mode says how the planner treats the extras inside an object.
type Mode string

const (
	// ModeWhole: the object is rendered whole; every statement under it
	// that the rendering does not hold is deleted.
	ModeWhole Mode = "whole"
	// ModeLeaves: a list or group of leaves under the prefix; every extra
	// statement with the prefix is deleted when the rendering sets any.
	ModeLeaves Mode = "leaves"
	// ModeRenderedLeaves: under the named object only the leaf keywords the
	// rendering sets are owned; every other leaf is kept.
	ModeRenderedLeaves Mode = "rendered-leaves"
	// ModeList: an ordered list rendered whole: when it differs it is
	// rewritten as a delete directly followed by its set.
	ModeList Mode = "list"
	// ModeSingle: a single-valued leaf: the rendered set replaces the value
	// in place, the other value is never deleted; with no rendered value the
	// leaf is kept.
	ModeSingle Mode = "single"
	// ModeAbsent: a service the rendering requires to be absent (0.2.19, an
	// 'absent' line of the system block): when the device holds anything at or
	// under the pattern, the whole statement is deleted ('delete system
	// services telnet', 'no ip http server'). Nothing else under the
	// hierarchy is ever written.
	ModeAbsent Mode = "absent"
	// ModeAdditive: an object of a list the rendering adds to: each rendered
	// entry is set when the device lacks it, and nothing under the pattern is
	// ever deleted: the device's other entries are kept and listed (0.2.7, the
	// system block).
	ModeAdditive Mode = "additive"
)

// OwnedRow is one row of an ownership table.
type OwnedRow struct {
	// ID names the row in tests ('junos.roles.class').
	ID      string
	Section string
	// Pattern is the statement path prefix, space separated; '$' is the
	// object's name, which must be one the rendering sets at that position.
	Pattern string
	Mode    Mode
	// Why is what the block says above the section's lines about this
	// object (the section's why-line is built from the rows that fired).
	Why string
	// Kept says what is left alone inside the hierarchy (the table's
	// last column).
	Kept string
	// Ordered is set for an object whose element order matters.
	Ordered bool
	// Depth, when not 0, is the number of tokens of an owned statement: a
	// ModeLeaves row owns 'system accounting destination tacplus' (4) and
	// not 'system accounting destination tacplus server 192.0.2.8 ...'.
	Depth int
	// Block marks a row for what a scope's configuration block states
	// (0.2.7, devices.Section.Block): it owns the objects the rendering took
	// from a block, whole; a row without it owns what the structured
	// settings render. The two may share a pattern: the origin of the
	// object decides which applies. In Why, '<scope>' is the scope whose
	// block it is. Every row of the system section is a block's.
	Block bool
	// Exact marks a row whose statements are written only as the rendering
	// states them: the allow-list holds a set under it against the
	// rendering's own lines, so an entry of a list the rendering names, and
	// that it does not state, is never typed (the policy-options block's
	// prefix lists: the device's other entries are its own).
	Exact bool
	// Added marks a row for the statements of a block that only add to an
	// object the device owns (devices.Section.Added: a client an 'add snmp
	// community' line states): they are for this row and for no other, and
	// the row owns nothing but the statements the rendering states.
	Added bool
}

// retiredLeaves are, by ModeRenderedLeaves row, the leaves of tacctl's TACACS+
// server that earlier versions rendered and the standard no longer does, and
// that are still tacctl's: 'single-connection' (a device keeps one connection
// open for many sessions, and the server closes an idle one; 0.2.24). A
// device that has one gets it removed, so it converges. Nothing is deleted
// under a server the rendering does not set.
var retiredLeaves = map[string][]string{
	"junos.aaa.tacplus":    {"single-connection"},
	"ios.aaa.server-block": {"single-connection"},
}

// junosOwned is the plan §4 table for Junos.
var junosOwned = []OwnedRow{
	{ID: "junos.roles.class", Section: "roles", Pattern: "system login class $", Mode: ModeWhole,
		Why:  "the login classes tacctl renders (every leaf of a rendered class, allow-*/deny-* included)",
		Kept: "every other class; a template user's uid and authentication leaves"},
	{ID: "junos.roles.user-class", Section: "roles", Pattern: "system login user $ class", Mode: ModeSingle, Depth: 6,
		Why:  "the class of the template users",
		Kept: "every other user"},

	{ID: "junos.aaa.order", Section: "aaa", Pattern: "system authentication-order", Mode: ModeList, Ordered: true,
		Why:  "the authentication order tacctl renders",
		Kept: ""},
	{ID: "junos.aaa.events", Section: "aaa", Pattern: "system accounting events", Mode: ModeLeaves, Depth: 4,
		Why:  "the accounting events tacctl renders",
		Kept: ""},
	{ID: "junos.aaa.destination", Section: "aaa", Pattern: "system accounting destination", Mode: ModeLeaves, Depth: 4,
		Why:  "the accounting destination tacctl renders",
		Kept: ""},
	{ID: "junos.aaa.tacplus", Section: "aaa", Pattern: "system tacplus-server $", Mode: ModeRenderedLeaves,
		Why:  "tacctl's TACACS+ server",
		Kept: "another server; source-address, timeout, retry and every other leaf under tacctl's server; tacplus-options"},
	{ID: "junos.aaa.radius", Section: "aaa", Pattern: "system radius-server $", Mode: ModeRenderedLeaves,
		Why:  "tacctl's RADIUS server",
		Kept: "another server; every other leaf under tacctl's server; radius-options"},

	{ID: "junos.snmp.client-list", Section: "snmp", Pattern: "snmp client-list $", Mode: ModeWhole,
		Why:  "the client list tacctl renders",
		Kept: "other client lists"},
	{ID: "junos.snmp.community", Section: "snmp", Pattern: "snmp community $", Mode: ModeWhole,
		Why:  "the community tacctl renders for the scope",
		Kept: "other communities"},
	{ID: "junos.snmp.block-community", Section: "snmp", Pattern: "snmp community $", Mode: ModeWhole, Block: true,
		Why:  "the communities of the SNMP block of scope <scope> (their statements set when missing, a leaf the block does not state removed)",
		Kept: ""},
	// The clients of the add lines of the snmp block (D336): added where the
	// device lacks them, and nothing of the community is ever deleted. The
	// community is the device's own: its other clients, its authorization, its
	// client list and the rest are kept.
	{ID: "junos.snmp.added-client", Section: "snmp", Pattern: "snmp community $", Mode: ModeAdditive, Block: true, Added: true, Exact: true,
		Why:  "the clients the add lines of the SNMP block of scope <scope> state (set where the device lacks them; nothing else of the community is touched)",
		Kept: "every other client and statement of those communities"},
	{ID: "junos.snmp.trap-group", Section: "snmp", Pattern: "snmp trap-group $", Mode: ModeWhole, Block: true,
		Why:  "the trap groups of the SNMP block of scope <scope> (their statements set when missing, a leaf the block does not state removed)",
		Kept: "trap groups the SNMP block does not name"},
	{ID: "junos.snmp.trap-options", Section: "snmp", Pattern: "snmp trap-options $", Mode: ModeSingle, Block: true,
		Why:  "the trap options of the SNMP block of scope <scope>",
		Kept: "trap options the SNMP block does not set"},
	{ID: "junos.snmp.v3-user", Section: "snmp", Pattern: "snmp v3 usm local-engine user $", Mode: ModeWhole,
		Why:  "the SNMPv3 user tacctl renders",
		Kept: "other v3 users"},
	{ID: "junos.snmp.v3-group", Section: "snmp", Pattern: "snmp v3 vacm security-to-group security-model usm security-name $", Mode: ModeWhole,
		Why:  "the SNMPv3 group mapping tacctl renders",
		Kept: ""},
	{ID: "junos.snmp.v3-access", Section: "snmp", Pattern: "snmp v3 vacm access group $", Mode: ModeWhole,
		Why:  "the SNMPv3 access tacctl renders",
		Kept: ""},
	{ID: "junos.snmp.view", Section: "snmp", Pattern: "snmp view $", Mode: ModeWhole,
		Why:  "the SNMP view tacctl renders",
		Kept: "other views"},
	{ID: "junos.snmp.location", Section: "snmp", Pattern: "snmp location", Mode: ModeSingle,
		Why: "the location tacctl renders", Kept: "the location when tacctl renders none"},
	{ID: "junos.snmp.contact", Section: "snmp", Pattern: "snmp contact", Mode: ModeSingle,
		Why: "the contact tacctl renders", Kept: "the contact when tacctl renders none"},
	{ID: "junos.snmp.description", Section: "snmp", Pattern: "snmp description", Mode: ModeSingle,
		Why: "the description tacctl renders", Kept: "the description when tacctl renders none"},

	// The system block (0.2.7): every statement is an object, set when
	// missing; a value of a single-valued statement is replaced in place, and
	// what the device holds beside the block's statements is kept and listed.
	// The rows of a server's options come first: the first row a statement
	// matches decides. A key is typed only where the device has none of the
	// number, and the block's list entries are only ever added. One Why serves
	// the whole section (the comment above its statements names the block).
	{ID: "junos.system.login-message", Section: "system", Pattern: "system login message", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the login message when the block states none"},
	{ID: "junos.system.announcement", Section: "system", Pattern: "system login announcement", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the login announcement when the block states none"},
	{ID: "junos.system.syslog-facility-override", Section: "system", Pattern: "system syslog host $ facility-override", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the facility override of a host the block does not name"},
	{ID: "junos.system.syslog-log-prefix", Section: "system", Pattern: "system syslog host $ log-prefix", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the log prefix of a host the block does not name"},
	{ID: "junos.system.syslog-explicit-priority", Section: "system", Pattern: "system syslog host $ explicit-priority", Mode: ModeAdditive, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the explicit priority of a host the block does not name"},
	{ID: "junos.system.syslog-host", Section: "system", Pattern: "system syslog host $ $", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the syslog hosts and facilities the block does not state, and every other syslog destination (files, console, users)"},
	{ID: "junos.system.syslog-time-format", Section: "system", Pattern: "system syslog time-format $", Mode: ModeAdditive, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the device's other syslog time formats"},
	{ID: "junos.system.syslog-source-address", Section: "system", Pattern: "system syslog source-address", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the syslog source address when the block states none"},
	{ID: "junos.system.retry-option", Section: "system", Pattern: "system login retry-options $", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the login retry options the block does not state"},
	{ID: "junos.system.password-policy", Section: "system", Pattern: "system login password $", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the password policy leaves the block does not state"},
	{ID: "junos.system.domain-name", Section: "system", Pattern: "system domain-name", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the domain name when the block states none"},
	{ID: "junos.system.time-zone", Section: "system", Pattern: "system time-zone", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the time zone when the block states none"},
	{ID: "junos.system.ntp-boot-server", Section: "system", Pattern: "system ntp boot-server", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the NTP boot server when the block states none"},
	{ID: "junos.system.ntp-source-address", Section: "system", Pattern: "system ntp source-address", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the NTP source address when the block states none"},
	{ID: "junos.system.ntp-server-version", Section: "system", Pattern: "system ntp server $ version", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the options of a server the block does not name"},
	{ID: "junos.system.ntp-server-key", Section: "system", Pattern: "system ntp server $ key", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the options of a server the block does not name"},
	{ID: "junos.system.ntp-server-routing-instance", Section: "system", Pattern: "system ntp server $ routing-instance", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the options of a server the block does not name"},
	{ID: "junos.system.absent-telnet", Section: "system", Pattern: "system services telnet", Mode: ModeAbsent, Block: true,
		Why: "the services the system block of scope <scope> requires to be absent"},
	{ID: "junos.system.absent-ftp", Section: "system", Pattern: "system services ftp", Mode: ModeAbsent, Block: true,
		Why: "the services the system block of scope <scope> requires to be absent"},
	{ID: "junos.system.absent-finger", Section: "system", Pattern: "system services finger", Mode: ModeAbsent, Block: true,
		Why: "the services the system block of scope <scope> requires to be absent"},
	{ID: "junos.system.absent-xnm-clear-text", Section: "system", Pattern: "system services xnm-clear-text", Mode: ModeAbsent, Block: true,
		Why: "the services the system block of scope <scope> requires to be absent"},
	{ID: "junos.system.absent-web-management", Section: "system", Pattern: "system services web-management", Mode: ModeAbsent, Block: true,
		Why: "the services the system block of scope <scope> requires to be absent"},
	{ID: "junos.system.domain-search", Section: "system", Pattern: "system domain-search $", Mode: ModeAdditive, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the device's other search domains"},
	{ID: "junos.system.name-server", Section: "system", Pattern: "system name-server $", Mode: ModeAdditive, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the device's other name servers"},
	{ID: "junos.system.ntp-server", Section: "system", Pattern: "system ntp server $", Mode: ModeAdditive, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the device's other NTP servers and the options of a server the block does not state (a preference, say)"},
	{ID: "junos.system.ntp-key", Section: "system", Pattern: "system ntp authentication-key $", Mode: ModeAdditive, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the device's other NTP keys (and the type of a key the device has)"},
	{ID: "junos.system.ntp-trusted-key", Section: "system", Pattern: "system ntp trusted-key $", Mode: ModeAdditive, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the device's other trusted NTP keys"},

	// The policy-options block (Junos): prefix list entries, added where the
	// device lacks them and nothing else. No statement under the pattern is
	// ever deleted: the device's other entries of a list the block names, and
	// its other lists, are its own (and the section does not hold the latter
	// at all).
	{ID: "junos.policy-options.prefix-list", Section: "policy-options", Pattern: "policy-options prefix-list $", Mode: ModeAdditive, Block: true, Exact: true,
		Why:  "the prefix list entries of the policy-options block of scope <scope>",
		Kept: "the device's other entries of those lists, and every other list and statement of policy-options"},

	// The firewall block (Junos, D339): the terms of the owner's own filters, a
	// term the device lacks (with its place), the statements of a term it lacks
	// and a terminating action the block changes (the device's action is
	// deleted, the block's set). No other statement is ever deleted: the
	// device's other terms, matches, actions and filters are its own, and the
	// section holds only the filters the block names.
	{ID: "junos.firewall.filter", Section: "firewall", Pattern: "firewall family $ filter $ term $", Mode: ModeAdditive, Block: true, Exact: true,
		Why:  "the terms of the firewall block of scope <scope>",
		Kept: "the device's other terms, matches and actions of those filters, their options, and every other filter"},

	// The NETCONF service (0.2.10, D145): the setting's statements only. The
	// rows of a limit come first: the first row a statement matches decides.
	// What the device holds beside them is kept and listed; a disabled
	// service has its hierarchy deleted in one statement (junos.go).
	{ID: "junos.netconf.connection-limit", Section: "netconf", Pattern: "system services netconf ssh connection-limit", Mode: ModeSingle,
		Why:  "the connection limit of the NETCONF service the scope's setting states",
		Kept: "the limit when the setting states none"},
	{ID: "junos.netconf.rate-limit", Section: "netconf", Pattern: "system services netconf ssh rate-limit", Mode: ModeSingle,
		Why:  "the rate limit of the NETCONF service the scope's setting states",
		Kept: "the limit when the setting states none"},
	{ID: "junos.netconf.ssh", Section: "netconf", Pattern: "system services netconf ssh", Mode: ModeSingle,
		Why:  "NETCONF over ssh, enabled by the scope's setting",
		Kept: "every other statement under the service (a trace option, the port)"},

	{ID: "junos.mgmt-acl.filter", Section: "mgmt-acl", Pattern: "firewall family inet filter $", Mode: ModeWhole, Ordered: true,
		Why:  "the management filter tacctl renders (its terms, their leaves and their order)",
		Kept: "other filters; the lo0 application"},
}

// iosOwned is the plan §4b table for IOS.
var iosOwned = []OwnedRow{
	{ID: "ios.aaa.method-list", Section: "aaa", Pattern: "aaa <type> default", Mode: ModeSingle,
		Why:  "the method lists tacctl renders, each replaced by the rendered line",
		Kept: "a method list of another name"},
	{ID: "ios.aaa.commands-level", Section: "aaa", Pattern: "aaa (authorization|accounting) commands <level> default", Mode: ModeLeaves,
		Why:  "a commands list of a level tacctl does not render is removed",
		Kept: ""},
	{ID: "ios.aaa.config-commands", Section: "aaa", Pattern: "aaa authorization config-commands", Mode: ModeSingle,
		Why: "the configuration-command authorization tacctl renders", Kept: ""},
	{ID: "ios.aaa.console-list", Section: "aaa", Pattern: "aaa authentication login CONSOLE", Mode: ModeSingle,
		Why:  "the method lists tacctl renders, each replaced by the rendered line (the console's own list is local only)",
		Kept: "a login list of another name"},
	{ID: "ios.aaa.enable-list", Section: "aaa", Pattern: "aaa authentication enable default", Mode: ModeWhole,
		Why:  "the enable list: the standard has none ('enable' is the local enable secret), so a list that asks the server is removed",
		Kept: "an enable list of another name; 'aaa authentication enable default enable', which is what IOS does with no list"},
	{ID: "ios.aaa.session-id", Section: "aaa", Pattern: "aaa session-id", Mode: ModeSingle,
		Why: "the accounting session id mode tacctl renders", Kept: ""},
	{ID: "ios.aaa.source-interface", Section: "aaa", Pattern: "ip (tacacs|radius) source-interface", Mode: ModeSingle,
		Why:  "the interface the scope's devices source the server requests from",
		Kept: "the device's own source interface when the scope sets none"},
	{ID: "ios.aaa.console-leaf", Section: "aaa", Pattern: "line con <N> > login authentication", Mode: ModeSingle,
		Why:  "the console's login method (the CONSOLE list), typed under the header the device has",
		Kept: "every other leaf of the line; the line header"},
	{ID: "ios.aaa.vty-leaf", Section: "aaa", Pattern: "line vty <range> > login authentication", Mode: ModeSingle,
		Why:  "the vty lines' login method (the default list), typed under the ranges the device shows with another method",
		Kept: "every other leaf of the line; the line header; a range that sticks out of the rendered one"},
	{ID: "ios.aaa.server-block", Section: "aaa", Pattern: "tacacs server $", Mode: ModeRenderedLeaves,
		Why:  "tacctl's server block",
		Kept: "another server block; other leaves under tacctl's server"},
	{ID: "ios.aaa.radius-block", Section: "aaa", Pattern: "radius server $", Mode: ModeRenderedLeaves,
		Why:  "tacctl's RADIUS server block",
		Kept: "another server block; other leaves under tacctl's server"},
	{ID: "ios.aaa.legacy-host", Section: "aaa", Pattern: "tacacs-server host $", Mode: ModeSingle,
		Why:  "tacctl's server line, retyped as rendered",
		Kept: "another server"},
	{ID: "ios.aaa.legacy-radius-host", Section: "aaa", Pattern: "radius-server host $", Mode: ModeSingle,
		Why:  "the old RADIUS server line at the standard server's address, removed before the named block is added",
		Kept: "another server"},
	{ID: "ios.aaa.group", Section: "aaa", Pattern: "aaa group server tacacs+ $", Mode: ModeRenderedLeaves,
		Why:  "tacctl's server group",
		Kept: "another group; the vrf, the source interface and the dead time of tacctl's group; every other leaf of tacctl's group (a server line included)"},
	{ID: "ios.aaa.radius-group", Section: "aaa", Pattern: "aaa group server radius $", Mode: ModeRenderedLeaves,
		Why:  "tacctl's RADIUS server group",
		Kept: "another group; the vrf, the source interface and the dead time of tacctl's group; every other leaf of tacctl's group (a server line included)"},

	{ID: "ios.roles.privilege", Section: "roles", Pattern: "privilege exec level <level>", Mode: ModeWhole,
		Why:  "the privilege lines of the levels tacctl renders",
		Kept: "the parent lines IOS adds by itself; the lines of a level tacctl does not render"},

	{ID: "ios.snmp.community", Section: "snmp", Pattern: "snmp-server community $", Mode: ModeSingle,
		Why:  "the community tacctl renders, retyped as rendered",
		Kept: "other communities (their names are not compared)"},
	{ID: "ios.snmp.location", Section: "snmp", Pattern: "snmp-server location", Mode: ModeSingle,
		Why: "the location tacctl renders", Kept: "the location when tacctl renders none"},
	{ID: "ios.snmp.contact", Section: "snmp", Pattern: "snmp-server contact", Mode: ModeSingle,
		Why: "the contact tacctl renders", Kept: "the contact when tacctl renders none"},
	{ID: "ios.snmp.acl", Section: "snmp", Pattern: "ip access-list standard $", Mode: ModeWhole, Ordered: true,
		Why:  "the SNMP access list tacctl renders (its entries and their order)",
		Kept: "other access lists"},

	// The SNMP block (0.2.7): what a scope's (or a device's) block states
	// beside the structured settings. A community is retyped as the block
	// states it, a list it defines is owned whole (an entry it does not state
	// is removed), and a trap host or an 'enable traps' line is only ever
	// added (a host the block states with other options is retyped in
	// place; what the device holds beside is its own).
	{ID: "ios.snmp.block-community", Section: "snmp", Pattern: "snmp-server community $", Mode: ModeSingle, Block: true,
		Why:  "the communities of the SNMP block of scope <scope>, retyped as the block states them (the access and the access list)",
		Kept: ""},
	{ID: "ios.snmp.block-acl", Section: "snmp", Pattern: "ip access-list standard $", Mode: ModeWhole, Block: true,
		Why:  "the access lists the SNMP block of scope <scope> defines (its entries are set when missing, an entry the block does not state is removed)",
		Kept: ""},
	{ID: "ios.snmp.block-host", Section: "snmp", Pattern: "snmp-server host $", Mode: ModeAdditive, Block: true,
		Why:  "the trap hosts of the SNMP block of scope <scope> (set when missing, retyped where the device holds the same host and community with other options)",
		Kept: "the device's other trap hosts"},
	{ID: "ios.snmp.block-traps", Section: "snmp", Pattern: "snmp-server enable traps", Mode: ModeAdditive, Block: true,
		Why:  "the 'enable traps' lines of the SNMP block of scope <scope> (set when missing, never removed)",
		Kept: "the 'enable traps' lines the block does not state"},

	// The trap source (0.2.7): one per device, retyped in place as the block
	// states it; the device's own is kept while the block states none.
	{ID: "ios.snmp.block-trap-source", Section: "snmp", Pattern: "snmp-server trap-source", Mode: ModeSingle, Block: true,
		Why:  "the trap source of the SNMP block of scope <scope> (the interface the device's traps are sourced from, retyped when it differs)",
		Kept: "the device's own trap source when the block states none"},

	// The system block (0.2.7): every statement is an object, set when
	// missing; a value of a single-valued statement is replaced in place, and
	// what the device holds beside the block's statements is kept and listed.
	// A key is typed only where the device has none of the number, and the
	// block's list entries are only ever added. One Why serves the whole
	// section (the comment above its statements names the block).
	{ID: "ios.system.banner", Section: "system", Pattern: "banner login", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the login banner when the block states none"},
	{ID: "ios.system.banner-motd", Section: "system", Pattern: "banner motd", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the message of the day when the block states none"},
	{ID: "ios.system.banner-exec", Section: "system", Pattern: "banner exec", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the exec banner when the block states none"},
	{ID: "ios.system.domain-name", Section: "system", Pattern: "ip domain name", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the domain name when the block states none"},
	{ID: "ios.system.timezone", Section: "system", Pattern: "clock timezone", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the time zone when the block states none"},
	{ID: "ios.system.ntp-authenticate", Section: "system", Pattern: "ntp authenticate", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "'ntp authenticate' when the block states none"},
	{ID: "ios.system.logging-host", Section: "system", Pattern: "logging host $", Mode: ModeAdditive, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the device's other logging hosts"},
	{ID: "ios.system.logging-trap", Section: "system", Pattern: "logging trap", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the logging trap level when the block states none"},
	{ID: "ios.system.logging-buffered", Section: "system", Pattern: "logging buffered", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the buffered logging size when the block states none"},
	{ID: "ios.system.logging-origin-id", Section: "system", Pattern: "logging origin-id", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the logging origin id when the block states none"},
	{ID: "ios.system.timestamps", Section: "system", Pattern: "service timestamps $", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the timestamps of the log or debug output the block does not state"},
	{ID: "ios.system.login-on-failure", Section: "system", Pattern: "login on-failure", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the failed-login logging when the block states none"},
	{ID: "ios.system.login-on-success", Section: "system", Pattern: "login on-success", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the successful-login logging when the block states none"},
	{ID: "ios.system.login-delay", Section: "system", Pattern: "login delay", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the login delay when the block states none"},
	{ID: "ios.system.passwords-min-length", Section: "system", Pattern: "security passwords min-length", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the minimum password length when the block states none"},
	{ID: "ios.system.auth-failure-rate", Section: "system", Pattern: "security authentication failure rate", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the authentication failure rate when the block states none"},
	{ID: "ios.system.ssh-version", Section: "system", Pattern: "ip ssh version", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the ssh version when the block states none"},
	{ID: "ios.system.ssh-timeout", Section: "system", Pattern: "ip ssh time-out", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the ssh time-out when the block states none"},
	{ID: "ios.system.ssh-retries", Section: "system", Pattern: "ip ssh authentication-retries", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the ssh authentication retries when the block states none"},
	{ID: "ios.system.summer-time", Section: "system", Pattern: "clock summer-time", Mode: ModeSingle, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the summer time when the block states none"},
	{ID: "ios.system.absent-http-server", Section: "system", Pattern: "ip http server", Mode: ModeAbsent, Block: true,
		Why: "the services the system block of scope <scope> requires to be absent"},
	{ID: "ios.system.absent-http-secure-server", Section: "system", Pattern: "ip http secure-server", Mode: ModeAbsent, Block: true,
		Why: "the services the system block of scope <scope> requires to be absent"},
	{ID: "ios.system.absent-tcp-small-servers", Section: "system", Pattern: "service tcp-small-servers", Mode: ModeAbsent, Block: true,
		Why: "the services the system block of scope <scope> requires to be absent"},
	{ID: "ios.system.absent-udp-small-servers", Section: "system", Pattern: "service udp-small-servers", Mode: ModeAbsent, Block: true,
		Why: "the services the system block of scope <scope> requires to be absent"},
	{ID: "ios.system.absent-finger", Section: "system", Pattern: "ip finger", Mode: ModeAbsent, Block: true,
		Why: "the services the system block of scope <scope> requires to be absent"},
	{ID: "ios.system.absent-service-finger", Section: "system", Pattern: "service finger", Mode: ModeAbsent, Block: true,
		Why: "the services the system block of scope <scope> requires to be absent"},
	{ID: "ios.system.domain-list", Section: "system", Pattern: "ip domain list $", Mode: ModeAdditive, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the device's other search domains"},
	{ID: "ios.system.name-server", Section: "system", Pattern: "ip name-server $", Mode: ModeAdditive, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the device's other name servers"},
	{ID: "ios.system.ntp-server", Section: "system", Pattern: "ntp server $", Mode: ModeAdditive, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the device's other NTP servers (a server the block states with other options is retyped in place)"},
	{ID: "ios.system.ntp-key", Section: "system", Pattern: "ntp authentication-key $", Mode: ModeAdditive, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the device's other NTP keys (and the algorithm and string of a key the device has)"},
	{ID: "ios.system.ntp-trusted-key", Section: "system", Pattern: "ntp trusted-key $", Mode: ModeAdditive, Block: true,
		Why:  "the statements of the system block of scope <scope>",
		Kept: "the device's other trusted NTP keys"},

	{ID: "ios.mgmt-acl.acl", Section: "mgmt-acl", Pattern: "ip access-list standard $", Mode: ModeWhole, Ordered: true,
		Why:  "the management access list tacctl renders (its entries and their order)",
		Kept: "other access lists; the access-class binding"},
}

// OwnedTable returns the ownership table of a vendor family.
func OwnedTable(family string) []OwnedRow {
	switch family {
	case "ios":
		return iosOwned
	case devconf.FamilyWTI:
		return wtiOwned
	}
	return junosOwned
}

// neverRow is a statement the planner never emits, whatever flag is given
// (plan §1 non-goals, D97, D106).
type neverRow struct {
	ID     string
	Family string
	// Prefix is a statement text prefix ('set', 'delete' and 'no' words
	// stripped); a statement matches when it equals the prefix or starts
	// with the prefix and a space.
	Prefix string
	// Contains, when not empty, must also be in the statement.
	Contains string
}

// neverEmitted is the "never" list as data. Plan refuses to return a Delta
// with a line that matches (a defensive check: the sections they live in are
// not planned, and the rendering carries none of them as '-' lines).
var neverEmitted = []neverRow{
	{ID: "junos.netconf", Family: "junos", Prefix: "system services netconf"},
	{ID: "junos.ssh", Family: "junos", Prefix: "system services ssh"},
	{ID: "junos.root", Family: "junos", Prefix: "system root-authentication"},
	{ID: "junos.lo0", Family: "junos", Prefix: "interfaces lo0"},
	{ID: "junos.groups", Family: "junos", Prefix: "groups"},
	{ID: "junos.apply-groups", Family: "junos", Prefix: "apply-groups"},
	// a template user's class leaf is roles; an authentication leaf is the
	// break-glass step
	{ID: "junos.breakglass", Family: "junos", Prefix: "system login user", Contains: " authentication "},
	// a line header is never removed: 'no line vty 0 15' takes the lines the
	// back-out is typed on (handled in neverMatch, which sees the 'no')
	{ID: "ios.enable-secret", Family: "ios", Prefix: "enable secret"},
	{ID: "ios.enable-password", Family: "ios", Prefix: "enable password"},
	{ID: "ios.username", Family: "ios", Prefix: "username"},
	{ID: "ios.netconf-yang", Family: "ios", Prefix: "netconf-yang"},
	{ID: "ios.transport", Family: "ios", Prefix: "transport input"},
	{ID: "ios.ip-ssh", Family: "ios", Prefix: "ip ssh"},
}

// neverMatch reports whether a produced line is on the never list ('no aaa
// new-model' as a forward change is on it too).
func neverMatch(family string, l Line) (string, bool) {
	text := strings.TrimSpace(l.Text)
	if family == "junos" {
		for _, w := range []string{"set ", "delete ", "insert ", "deactivate ", "activate "} {
			if rest, ok := strings.CutPrefix(text, w); ok {
				text = rest
				break
			}
		}
	} else if l.Op == OpNo && len(l.Context) == 0 {
		switch {
		case text == "aaa new-model":
			return "ios.no-aaa-new-model", true
		case strings.HasPrefix(text, "line "):
			return "ios.no-line", true
		}
	}
	for _, r := range neverEmitted {
		if r.Family != family {
			continue
		}
		// the exact statements of an enabled or disabled service, in the
		// netconf section's own lines (D147); the allow-list holds them
		// against the rendering
		if r.ID == "junos.netconf" && l.Section == devconf.SectionNetconf && NetconfStatementAllowed(l.Text) {
			continue
		}
		// the three ssh settings a scope's system block states (0.2.19); no
		// other 'ip ssh' statement is ever emitted
		if r.ID == "ios.ip-ssh" && l.Section == devconf.SectionSystem && systemSSHStatement(text) {
			continue
		}
		if (text == r.Prefix || strings.HasPrefix(text, r.Prefix+" ")) && strings.Contains(" "+text+" ", r.Contains) {
			return r.ID, true
		}
	}
	return "", false
}

// --- the class table ------------------------------------------------------------

// Class is the login class the person pastes under. Permissions are its
// permission bits ('view', 'system-control', ...). A nil Class means the
// caller did not say: every section is planned.
type Class struct {
	Name        string
	Permissions []string
}

// ClassRule maps a statement prefix to the permission bits it needs. [S: lab
// check L1, observed on one class] On the lab switch an EN-CLASS login (the
// bits of devices' engineerBits) could load and 'commit check' a firewall
// filter and re-set 'system authentication-order', and answered 'syntax
// error' (the node is hidden from the class) to 'system tacplus-server',
// 'system accounting', 'system login' and 'snmp'. The bits below are the ones
// the Junos reference names; the hidden nodes of the observed class are the
// rows it lacks a bit of ([A] for which bit hides which node: only the
// outcome was observed).
type ClassRule struct {
	// Prefix is a statement path prefix, space separated.
	Prefix  string
	Section string
	// Bits are all required.
	Bits []string
	// Observed is what the lab check saw for EN-CLASS: "visible", "hidden".
	Observed string
}

// classRules is the data: longest prefix wins.
var classRules = []ClassRule{
	{Prefix: "system authentication-order", Section: "aaa", Bits: []string{"system-control"}, Observed: "visible"},
	{Prefix: "system tacplus-server", Section: "aaa", Bits: []string{"admin-control", "secret-control"}, Observed: "hidden"},
	{Prefix: "system radius-server", Section: "aaa", Bits: []string{"admin-control", "secret-control"}, Observed: "hidden"},
	{Prefix: "system accounting", Section: "aaa", Bits: []string{"admin-control"}, Observed: "hidden"},
	{Prefix: "system login", Section: "roles", Bits: []string{"admin-control"}, Observed: "hidden"},
	{Prefix: "snmp", Section: "snmp", Bits: []string{"snmp-control"}, Observed: "hidden"},
	{Prefix: "firewall", Section: "mgmt-acl", Bits: []string{"firewall-control"}, Observed: "visible"},
	// [A] The policy-options hierarchy (the block of that name) takes the
	// routing bits on Junos; not observed on a lab device, the column is what
	// the bits say of EN-CLASS (which has routing-control). A login without
	// the bit does not see the hierarchy, and an absent list cannot be told
	// from one it may not read: the section is withheld, not planned.
	{Prefix: "policy-options", Section: "policy-options", Bits: []string{"routing-control"}, Observed: "visible"},
}

// ClassRules returns the class table.
func ClassRules() []ClassRule { return slices.Clone(classRules) }

// Needs returns the permission bits a section needs on Junos, the union of
// its class rows (the section-to-bits map of apply-deferred.md D87, as the
// lab check L1 corrected it).
func Needs(section string) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range classRules {
		if r.Section != section {
			continue
		}
		for _, b := range r.Bits {
			if !seen[b] {
				seen[b] = true
				out = append(out, b)
			}
		}
	}
	sort.Strings(out)
	return out
}

// classRuleFor returns the longest class row whose prefix the path starts
// with.
func classRuleFor(path []string) (ClassRule, bool) {
	best := -1
	var out ClassRule
	for _, r := range classRules {
		p := strings.Fields(r.Prefix)
		if len(p) <= len(path) && slices.Equal(p, path[:len(p)]) && len(p) > best {
			best, out = len(p), r
		}
	}
	return out, best >= 0
}

// allows reports whether the class has every bit of the row. A class with
// 'all' has them all.
func (c *Class) allows(bits []string) bool {
	if c == nil {
		return true
	}
	if slices.Contains(c.Permissions, "all") {
		return true
	}
	for _, b := range bits {
		if !slices.Contains(c.Permissions, b) {
			return false
		}
	}
	return true
}

// Sees reports whether the class sees the hierarchy of a section: it has the
// bits the section needs. A nil class sees everything.
func (c *Class) Sees(section string) bool { return c.allows(Needs(section)) }

// canSee reports whether the class sees the hierarchy of a Junos statement
// (its path); when not, it returns the row that hides it.
func (c *Class) canSee(path []string) (bool, ClassRule) {
	r, ok := classRuleFor(path)
	if !ok {
		return true, ClassRule{}
	}
	return c.allows(r.Bits), r
}

// shows reports whether the class is shown the hierarchy: the interfaces, the
// firewall and the policy-options take their own bit or its control bit, the
// authentication servers the bits of their rows. A nil class is shown
// everything.
func (c *Class) shows(hierarchy string) bool {
	bit, ok := map[string]string{devconf.HierarchyInterfaces: "interface", devconf.HierarchyFirewall: "firewall", devconf.HierarchyPolicy: "routing"}[hierarchy]
	if !ok {
		seen, _ := c.canSee([]string{"system", "tacplus-server"})
		return seen
	}
	return c.allows([]string{bit}) || c.allows([]string{bit + "-control"})
}

// Unseen are the hierarchies the lock-out guard reads that the class is not
// shown.
func (c *Class) Unseen() []string {
	var out []string
	for _, h := range []string{devconf.HierarchyInterfaces, devconf.HierarchyFirewall, devconf.HierarchyPolicy, devconf.HierarchyAAA} {
		if !c.shows(h) {
			out = append(out, h)
		}
	}
	return out
}

// --- pattern helpers ---------------------------------------------------------------

// matchPrefix matches a pattern against the start of a path. '$' captures
// the object's name. It returns the captured name and where it was.
func matchPrefix(pattern, path []string) (name string, at int, ok bool) {
	if len(path) < len(pattern) {
		return "", -1, false
	}
	at = -1
	for i, p := range pattern {
		if p == "$" {
			name, at = path[i], i
			continue
		}
		if p != path[i] {
			return "", -1, false
		}
	}
	return name, at, true
}

// systemSSHStatement reports the 'ip ssh' statements of the IOS system block.
func systemSSHStatement(text string) bool {
	f := strings.Fields(text)
	return len(f) >= 3 && f[0] == "ip" && f[1] == "ssh" && (f[2] == "version" || f[2] == "time-out" || f[2] == "authentication-retries")
}
