package cli

// The 'device' family (docs/plans/operator-console.md 3 and 7): the registry
// of the network devices that authenticate against this server, in
// /etc/tacctl/devices.yaml (internal/devreg). It registers itself with
// registerFamily, registerSpecs and registerDeviceNames; root.go and
// completion.go know nothing of it. The registry never writes store.yaml:
// scope and vendor tag are looked up per display, and every write takes a
// snapshot first. Host-key pinning is device_hostkey.go ('add' scans and
// pins, 'hostkey' re-pins); the seen cache, the seen columns and 'device
// scan|discover|check' are device_scan.go.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/rett/tacctl/internal/audit"
	"github.com/rett/tacctl/internal/conf"
	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devreg"
	"github.com/rett/tacctl/internal/devssh"
	"github.com/rett/tacctl/internal/names"
	"github.com/rett/tacctl/internal/shellquote"
	"github.com/rett/tacctl/internal/tier"
	"github.com/rett/tacctl/internal/ui"
)

func init() {
	registerFamily(deviceCmd)
	// 'device <verb>' is deviceSpecs; 'device config <verb>' is
	// deviceConfigSpecs (device_config.go); 'device reports <verb>' is
	// deviceReportsSpecs (device_reports.go).
	registerSpecFunc("device", func(path []string) (Spec, bool) {
		switch {
		case len(path) == 3 && path[1] == "config":
			s, ok := deviceConfigSpecs[path[2]]
			return s, ok
		case len(path) == 3 && path[1] == "reports":
			s, ok := deviceReportsSpecs[path[2]]
			return s, ok
		case len(path) == 2 && (path[1] == "config" || path[1] == "reports"):
			// A node of its own verbs: none of its flags is the node's.
			return Spec{}, false
		case len(path) == 2:
			s, ok := deviceSpecs[path[1]]
			return s, ok
		}
		return Spec{}, false
	})
	registerDeviceNames(deviceRegistryNames)
	shellHelpBlocks["device config"] = func(*invocation) string { return deviceConfigUsage() }
}

var (
	flagYes          = Flag{Names: []string{"--yes"}}
	flagJSON         = Flag{Names: []string{"--json"}}
	flagApply        = Flag{Names: []string{"--apply"}}
	flagAllowGeneric = Flag{Names: []string{"--allow-generic"}}
	flagAllNotices   = Flag{Names: []string{"--all"}}
	noticeWords      = strings.Join(devreg.AckableKinds, "|")
)

// deviceSpecs are the arguments of each verb, for the parser and for
// completion (args.go).
var deviceSpecs = map[string]Spec{
	"list": {MaxArgs: 1, Args: []string{""}, Flags: []Flag{{Names: []string{"--stale"}}, {Names: []string{"--unconfigured"}}, {Names: []string{"--differs"}},
		{Names: []string{"--name"}, Value: true}, {Names: []string{"--ip"}, Value: true},
		{Names: []string{"--vendor"}, Value: true, Kind: KindVendors}, {Names: []string{"--scope"}, Value: true, Kind: KindScopes},
		{Names: []string{"--scan"}}, {Names: []string{"--probe"}}, flagJSON}},
	"show": {MinArgs: 1, MaxArgs: 1, Args: []string{KindDevices}, Flags: []Flag{flagJSON, flagAllNotices}},
	"add": {MinArgs: 1, MaxArgs: 2, Args: []string{"", ""}, Flags: []Flag{
		{Names: []string{"--vendor"}, Value: true, Kind: KindVendors},
		{Names: []string{"--hostname"}, Value: true},
		{Names: []string{"--port"}, Value: true},
		{Names: []string{"--description"}, Value: true},
		{Names: []string{"--snmp-location"}, Value: true},
		{Names: []string{"--legacy-ssh"}},
		{Names: []string{"--ios-syntax"}, Value: true, Kind: "auto|ios12|modern"},
		{Names: []string{"--host-key"}, Value: true},
		{Names: []string{"--no-host-key"}},
		{Names: []string{"--no-lookup"}},
		{Names: []string{"--pull"}},
		flagAllowGeneric}},
	// 'onboard' (0.2.9, D136): a blank Junos device, as its local account.
	"onboard": {MinArgs: 1, MaxArgs: 1, Args: []string{""}, Flags: []Flag{
		{Names: []string{"--login"}, Value: true},
		{Names: []string{"--name"}, Value: true},
		{Names: []string{"--host-key"}, Value: true},
		{Names: []string{"--legacy-ssh"}},
		{Names: []string{"--check"}},
		{Names: []string{"--section"}, Value: true, Kind: strings.Join(planSections, "|") + KindList},
		flagJSON}},
	// 'collect' and 'sync' (0.2.9, D137): the login before the
	// registration, and the registry's empty fields from the records.
	"collect": {MaxArgs: -1, Args: []string{""}, Flags: []Flag{
		{Names: []string{"--discovered"}, Alone: true},
		{Names: []string{"--login"}, Value: true},
		{Names: []string{"--host-key"}, Value: true},
		{Names: []string{"--register"}},
		flagYes, flagJSON}},
	// 'enroll' (0.2.17, D261): scan, the key accepted by the device's name,
	// register, pull, the device's own name, plan, and the apply review.
	"enroll": {MaxArgs: -1, Args: []string{""}, Flags: []Flag{
		{Names: []string{"--discovered"}, Alone: true},
		{Names: []string{"--host-key"}, Value: true},
		{Names: []string{"--vendor"}, Value: true, Kind: KindVendors},
		{Names: []string{"--name"}, Value: true},
		{Names: []string{"--legacy-ssh"}},
		flagJSON}},
	// 'support-bundle' (0.2.19): what a developer needs of one device,
	// scrubbed (device_support_bundle.go).
	"support-bundle": {MinArgs: 1, MaxArgs: 1, Args: []string{KindDevices}, Flags: []Flag{
		{Names: []string{"--vendor"}, Value: true, Kind: "cisco|juniper|wti"},
		{Names: []string{"--login"}, Value: true},
		{Names: []string{"--out"}, Value: true}}},
	// 'clone' (0.2.23, D307): a copy of a device's intent at a bench address.
	"clone": {MinArgs: 2, MaxArgs: 2, Args: []string{KindDevices, ""}, Flags: []Flag{
		{Names: []string{"--staging"}, Value: true, Arg: "<bench-ip>", Desc: "The address the copy has on the bench (required)",
			Long: "The address the copy has on the bench. It is required: the registry holds one device for each address. It is added to the scope of the original as a /32 until the copy replaces the original; an address the scope answers already needs none"},
		{Names: []string{"--allow-generic"}, Desc: "Allow a generic name such as 'switch'"}}},
	"sync": {MaxArgs: -1, Args: []string{KindDevices + KindList}, Flags: []Flag{
		{Names: []string{"--all"}, Alone: true},
		{Names: []string{"--scope"}, Value: true, Kind: KindScopes},
		{Names: []string{"--vendor"}, Value: true, Kind: "cisco|juniper|wti"},
		flagApply, {Names: []string{"--overwrite"}}, flagYes, flagJSON}},
	"remove": {MaxArgs: -1, Args: []string{KindDevices + KindList}, Flags: []Flag{{Names: []string{"--all"}, Alone: true}, flagYes}},
	// 'rename <new> <name> --replace' (0.2.23, D308): the device registered at
	// a bench address takes the place of the original.
	"rename": {MinArgs: 2, MaxArgs: 2, Args: []string{KindDevices, ""}, Flags: []Flag{flagAllowGeneric,
		{Names: []string{"--replace"}, Desc: "Take the place of the second device, which is removed",
			Long: "Treat the first device as the replacement of the second: the second is removed with its files, the first takes its name and its address (which ends its staging /32) and a break-glass hold on the second is cleared, never moved. One question asks first; an original with a hold needs the superuser"},
		{Names: []string{"--yes"}, Desc: "Do not ask for confirmation",
			Long: "Do not ask for confirmation of --replace (the only way to skip the question; it is not implied by any other option)"}}},
	"address":     {MinArgs: 1, MaxArgs: 2, Args: []string{KindDevices, ""}, Flags: []Flag{flagApply, flagYes}},
	"hostname":    {MinArgs: 1, MaxArgs: 2, Args: []string{KindDevices, "clear"}},
	"vendor":      {MinArgs: 1, MaxArgs: 2, Args: []string{KindDevices, KindVendors + "|clear"}, Flags: []Flag{{Names: []string{"--from-device"}}, flagYes}},
	"port":        {MinArgs: 1, MaxArgs: 2, Args: []string{KindDevices, "clear"}},
	"description": {MinArgs: 1, MaxArgs: -1, Args: []string{KindDevices, "clear"}, Flags: []Flag{flagApply}},
	"location":    {MinArgs: 1, MaxArgs: -1, Args: []string{KindDevices, "clear"}, Flags: []Flag{{Names: []string{"--from-device"}}, flagYes, flagApply}},
	"legacy-ssh":  {MinArgs: 1, MaxArgs: 2, Args: []string{KindDevices, "enable|disable"}},
	// The Cisco configuration syntax (D113).
	"ios-syntax": {MinArgs: 1, MaxArgs: 2, Args: []string{KindCiscoDevices, "auto|ios12|modern"}, Flags: []Flag{flagApply}},
	// The NETCONF service of a Junos device (0.2.10, D145).
	"netconf":    {MinArgs: 1, MaxArgs: 2, Args: []string{KindJuniperDevices, "show|enable|disable|leave|clear"}, Flags: deviceNetconfFlags},
	"stale-days": {MaxArgs: 1, Args: []string{""}},
	// The timing scale of a device (0.2.22).
	"timeout-scale": {MinArgs: 1, MaxArgs: 2, Args: []string{KindDevices, timeoutScaleWords}},
	// 'notice list [<name>] [--all]' and 'notice <name> ack|unack <kind>'
	// (0.2.18, D274): three words are the second form, so a device named
	// 'list' still takes ack and unack.
	"notice": {MinArgs: 1, MaxArgs: 3, Args: []string{Either("list", KindDevices), Cond("list", KindDevices, "ack|unack"), Cond("list", "", noticeWords)},
		Flags: []Flag{{Names: []string{"--all"}, Only: "list"}}},
	"import": {MinArgs: 1, MaxArgs: 1, Args: []string{KindFile}, Flags: []Flag{
		{Names: []string{"--check"}}, {Names: []string{"--replace"}}, flagAllowGeneric, flagYes}},
	"export":  {MaxArgs: 0, Flags: []Flag{{Names: []string{"--csv"}}, flagJSON}},
	"hostkey": {MinArgs: 1, MaxArgs: 3, Args: []string{KindDevices, "show|accept|set", ""}, Flags: []Flag{flagYes}},
	// 'device snmp' (D72) parses each verb with deviceSNMPSpecs; this is
	// the whole of it for completion.
	"snmp": deviceSNMPCompletion,
	// 'device block' parses each verb with deviceBlockSpecs.
	"block": deviceBlockCompletion,
	// 'device ssh' is 'tacctl ssh' (ssh.go); client-config is
	// device_clientconfig.go.
	"ssh":           sshSpec,
	"client-config": {MaxArgs: 0},
	"scan": {MaxArgs: 0, Flags: []Flag{{Names: []string{"--full"}}, {Names: []string{"--since"}, Value: true},
		{Names: []string{"--if-stale"}}, {Names: []string{"--quiet"}}, {Names: []string{"--sources"}},
		{Names: []string{"--backend"}, Value: true, Kind: KindBackends}}},
	"discover": {MaxArgs: 0, Flags: []Flag{{Names: []string{"--all"}}, {Names: []string{"--snmp"}}, {Names: []string{"--backend"}, Value: true, Kind: KindBackends}}},
	"check":    {MaxArgs: 1, Args: []string{KindDevices}, Flags: []Flag{{Names: []string{"--all"}, Alone: true}, {Names: []string{"--sources"}}, flagJSON}},
	// 'device config show <name>' is device_config.go.
	"config": {MinArgs: 1, MaxArgs: 2, Args: []string{"show", KindDevices}, Flags: []Flag{
		{Names: []string{"--protocol"}, Value: true, Kind: "tacacs|radius"},
		{Names: []string{"--legacy"}},
		{Names: []string{"--server"}, Value: true},
		{Names: []string{"--source"}, Value: true}}},
}

// deviceVerbs are the verbs ({Use, Short}), in usage order.
var deviceVerbs = [][2]string{
	{"list [<word>] [--name <text>] [--ip <addr|cidr|text>] [--vendor <vendor>] [--scope <scope>] [--stale] [--unconfigured] [--differs] [--scan] [--probe] [--json]", "Registered devices, by name: scope, state, last seen, notices"},
	{"show <name|address> [--all] [--json]", "One device or host in full (--all: the acknowledged notices too)"},
	{"add [<name>] <address> [options]", "Register a device (no name: offer the one it gives itself by SNMP); the vendor the device names by SNMP is shown, and offered at a terminal"},
	{"onboard <address> --login <local-user> [--name <name>] [--host-key SHA256:<fp>] [--legacy-ssh] [--check] [--section <list>] [--json]", "Engineers, Junos devices: register a blank device reached with one of its local accounts (its host key accepted first by typing its name) and commit its first configuration as that account, kept only after your own TACACS+ login proves it"},
	{"collect <address>... | --discovered [--login <local-user>] [--host-key SHA256:<fp>] [--register [--yes]] [--json]", "Engineers, Junos devices: log in once to each address nobody registered and read what it is (each one's host key shown and accepted first by typing its name or address; show version and the configuration, nothing else), as one table; --register registers them through 'device add' and keeps the read as their first record"},
	{"enroll <address>... | --discovered [--host-key SHA256:<fp>] [--vendor cisco|juniper|wti|other] [--name <name>] [--legacy-ssh] [--json]", "Engineers: per address, accept the one host key shown by typing the device's name, read its name and vendor by SNMP (asking for what cannot be read), register it, pull it as you, take the name it is configured with, plan it and, for Junos devices, offer the apply review"},
	{"support-bundle <name> [--vendor cisco|juniper|wti] [--login <local-user>] [--out <name>]", "Engineers: log in once to a registered device and collect what a developer needs to make tacctl read it right (the version, hardware or inventory, stack, the login's permissions and the commit history of a Junos device, the screens of a WTI unit, the SNMP system group; the configuration itself is not collected), scrubbed: names, users, addresses, serial numbers and time zones become examples and secrets are removed; what was replaced is kept in a private file beside the directory; it all goes under support-bundles in your home"},
	{"clone <name> <new> --staging <bench-ip> [--allow-generic]", "Register a copy of a device at its bench address"},
	{"sync <name>[,<name>...] | --all | --scope <scope> | --vendor <vendor> [--apply] [--overwrite] [--json] [--yes]", "Engineers: fill the registry's empty hostname, location and description from what each device's last pull record says of itself (no login; the preview first, --apply writes after one question)"},
	{"remove <name>[,<name>...] | --all [--yes]", "Remove devices from the registry (confirms)"},
	{"rename <old> <new> [--allow-generic]", "Rename a device"},
	{"rename <replacement> <name> --replace [--yes]", "Replace a device with one registered at a bench address"},
	{"address <name> [<address>] [--yes]", "Show or set the address (--apply: then run 'device config apply' for the device); on a device with a break-glass hold, the hold moves with it after one question (--yes: no question)"},
	{"hostname <name> [<dns>|clear]", "Show, set or clear the DNS name"},
	{"vendor <name> [cisco|juniper|wti|other|--from-device [--yes]]", "Show or set the vendor (--from-device: read it from the device by SNMP)"},
	{"port <name> [<n>|clear]", "Show, set or clear the ssh port"},
	{"description <name> [<text>|clear]", "Show, set or clear the description (--apply: then run 'device config apply' for the device)"},
	{"location <name> [<text>|clear|--from-device [--yes]]", "Show, set or clear the place, for the SNMP location in the walkthroughs (--from-device: read it from the device; --apply: then run 'device config apply' for the device)"},
	{"legacy-ssh <name> [enable|disable]", "Opt in to the legacy ssh algorithms (SHA-1 key exchange, CBC ciphers, ssh-rsa)"},
	{"ios-syntax <name> [auto|ios12|modern]", "Show or set the Cisco configuration syntax (IOS 12.x or modern) of the walkthrough and the comparison (--apply: then run 'device config apply' for the device)"},
	{"stale-days [<n>]", "Show or set the days after which a device counts as stale"},
	{"notice list [<name>] [--all]", "The open notices, with what to do about each (--all: the acknowledged ones too)"},
	{"notice <name> ack|unack <kind>", "Acknowledge or reopen a notice"},
	{"import [--check] [--replace] [--allow-generic] [--yes] <file|->", "Import devices from CSV or the registry's YAML (an engineer: from standard input only, `-` first)"},
	{"export [--csv|--json]", "Print the registry (YAML by default)"},
	{"hostkey <name> [show|accept [--yes]|set SHA256:<fp>]", "Show the pinned ssh host keys, or re-pin them after a verified change"},
	{deviceNetconfUse, deviceNetconfShort},
	{deviceTimeoutScaleUse, deviceTimeoutScaleShort},
	// 'device snmp': one row for each verb.
	{"snmp <name> show [--reveal [<user>]]", "A device's own SNMP settings over its scope's: version, port, timeout, allowed clients and credentials, and where each comes from"},
	{"snmp <name> version [v2c|v3]", "Show or set the device's own SNMP version"},
	{"snmp <name> port [<n>]", "Show or set the device's own agent port (1-65535)"},
	{"snmp <name> timeout [<seconds>]", "Show or set the device's own wait for an answer (1-10 seconds)"},
	{"snmp <name> clients list|add|remove [<cidr>[,<cidr>...]]", "The ranges allowed to query the device: its own list replaces its scope's"},
	{"snmp <name> community [--stdin]", "Set the device's own v2c community (asked twice, not echoed)"},
	{"snmp <name> v3-user add|remove|default|list [<user>]", "The device's v3 user pool: add, remove, default (any pool it sees), list"},
	{"snmp <name> clear", "Remove everything the device sets of its own: its scope's settings apply again"},
	{deviceBlockUse, "A device's own configuration blocks (snmp and system for Junos and IOS, policy-options and firewall for Junos) over its scope's: list, show, check, set, remove, edit, adopt"},
	{"ssh <name|address> [--login <local-user>] [-p <port>] [-X|-Y] [-g] [-L|-R|-D <spec>]... [-- <ssh args>]", "Alias of 'tacctl ssh': a session to a device, as you or a local account"},
	{"client-config", "Print an ssh_config Include for your devices (Host blocks, pinned keys)"},
	{"scan [--full] [--since <dur>] [--backend <id>] [--sources]", "Read the logs for the devices seen; re-scan pinned host keys"},
	{"discover [--all] [--snmp] [--backend <id>]", "Scan, then list the addresses that authenticated unregistered (--snmp: read each one's name and vendor by SNMP for the add lines)"},
	{"check <name>|--all [--sources] [--json]", "Checklist: scope, tag, seen, reachable, host key, SNMP name, location and vendor"},
	{"config show <name> [--protocol tacacs|radius] [--legacy] [--server <address|name>] [--source <address>]", "The device's data, then its vendor walkthrough for its scope"},
	{"config pull <name>[,<name>...] | --all | --scope <scope> | --vendor <vendor> | --stale | --differs | --name <text> | --ip <addr|cidr|text> [options]", "Read the devices' configuration as you and compare the managed sections with what tacctl renders"},
	{"config diff <name>[,<name>...] | --all | --scope <scope> | --vendor <vendor> | --stale | --differs | --name <text> | --ip <addr|cidr|text> [--pull] [--timing] [--section <list>] [--blocks] [--exit-code] [--json]", "The last pull against what tacctl renders now, section by section"},
	{"config plan <name>[,<name>...] | --all | --scope <scope> | --vendor <vendor> | --stale | --differs | --name <text> | --ip <addr|cidr|text> [--pull] [--timing] [--section <list>] [--blocks] [--converge] [--secrets|--no-secrets] [--plain|--json|--backout] [--out <file>|--out-dir <dir>] [--force] [--from <address>] [--restore-point[=<fs>]] [--exit-code]", "What to paste (a WTI unit: what to type) to make each device match what tacctl renders: the report, the region or the steps, the check and the back-out"},
	{"config apply <name>[,<name>...] | --all | --scope <scope> | --vendor <vendor> | --stale | --differs | --name <text> | --ip <addr|cidr|text> [--check] [--confirmed] [--max <n>] [--pause <seconds>] [--hold] [--no-canary] [--section <list>] [--blocks] [--pull] [--timing] [--json] [--yes]", "Engineers, Junos devices: type the plan into the devices under a confirmed commit. Each device is checked first on the device (--check stops there; --pull reads the devices first); devices that need the same change share a shape and are reviewed together, unless their warnings or notes differ (then each kind has its own heading), then each device's name is typed back; the first device of each shape goes alone (the canary), and each is proved by a fresh login and the landed change, then confirmed"},
	{"config shapes [list [--show <hash>] [--json] | seed <name>[,<name>...] [--yes]]", "Superusers: the shapes of the changes 'apply' has seen (a shape is the same change on several devices) and whether a verified apply confirmed each; 'seed' files a device's shape as confirmed on your word, for a change applied and verified by hand"},
	{"config list [--stale] [--never] [--failed] [--differs] [--name <text>] [--ip <addr|cidr|text>] [--transport netconf|ssh|none] [--scope <scope>] [--vendor <vendor>] [--json]", "Each device's configuration state, when it was read, by whom and over what"},
	{"config forget <name>[,<name>...] | --all", "Delete the pull records (a pull makes them again)"},
	{"reports generate --type inventory|members|software|config [--scope <scope>] [--vendor <vendor>] [--format text|csv|json|pdf] [--name <name>] [--stdout] [--pull]", "Make a dated report of the registered devices from what is stored"},
	{"reports list [--json] [--user <name> | --all-users]", "List your saved reports, newest first"},
	{"reports show <report> [--content]", "Show when, by whom and how a report was made"},
	{"reports export <report> [--out <file>] [--force]", "Copy a report to standard output or to a file"},
	{"reports rename <report> <new>", "Rename a report and its metadata file"},
	{"reports remove <report> [--yes]", "Remove a report and its metadata file (confirms)"},
	{"reports prune --older-than <age> [--user <name> | --all-users] [--dry-run] [--yes]", "Remove your reports made longer ago than an age (confirms)"},
}

// deviceOptions are the option lines under a verb's row in the usage, one
// per flag ({flag, description}), so the shell's '?' describes each.
var deviceOptions = map[string][][2]string{
	"list": {
		{"--stale", "Only the devices not seen for stale-days"},
		{"--unconfigured", "Only the devices no scope's prefixes cover"},
		{"--differs", "Only the devices whose last pull differs from what is rendered now"},
		{"--name <text>", "Only names containing the text (a comma list: any of them)"},
		{"--ip <addr|cidr|text>", "Only an address equal to, inside, or containing it (a comma list)"},
		{"--vendor <vendor>", "Only that vendor: cisco, juniper, wti or other (a comma list)"},
		{"--scope <scope>", "Only the devices that scope answers (a comma list)"},
		{"--scan", "Scan the logs first (as 'device scan')"},
		{"--probe", "Add REACH: a TCP connect to each ssh port (3 s)"},
		{"--json", "(list, show, export, check) Print JSON"},
	},
	"add": {
		{"--vendor cisco|juniper|wti|other", "The vendor (default other)"},
		{"--hostname <dns>", "Its DNS name"},
		{"--port <n>", "Its ssh port (default 22)"},
		{"--description <text>", "A description"},
		{"--snmp-location <text>", "Its place (the SNMP location the walkthroughs render)"},
		{"--legacy-ssh", "SHA-1 key exchange, CBC ciphers and ssh-rsa; the configuration syntax is --ios-syntax"},
		{"--ios-syntax <syntax>", "(cisco) The configuration syntax: auto, ios12 or modern (default auto: the pull's version line says)"},
		{"--host-key SHA256:<fp>", "Register only if the device offers this key; pin it alone"},
		{"--no-host-key", "Register without a pinned key (a hostkey-unpinned notice)"},
		{"--no-lookup", "Do not read the device's own name, location and vendor by SNMP"},
		{"--pull", "After registering, read its configuration as 'device config pull' does (as you; needs a vendor and a scope)"},
		{"--allow-generic", "(add, rename, import) Allow a generic name such as 'switch'"},
	},
	"onboard": {
		{"--login <local-user>", "(onboard, collect; config pull, diff --pull, plan --pull) The device's local account to log in as (any, a break-glass one included; root through its csh wrapper): its password is asked once on the terminal and never kept"},
		{"--name <name>", "The registry name, typed back at the key's question (default: its SNMP sysName, else the name typed there; with --host-key, the name the device reports, a generic one asked for)"},
		{"--check", "(onboard) Register, read and check the first-time plan on the device; commit nothing"},
	},
	"collect": {
		{"--discovered", "The addresses of 'device discover' (the seen cache: unregistered, authenticated) that no registry entry holds"},
		{"--host-key SHA256:<fp>", "Accept only this key, read on the device's console (no question; needed without a terminal, with one address)"},
		{"--register", "(collect) Register each device collected through 'device add', the key accepted pinned, and keep the read as its first pull record (one question; the key's question takes its SNMP sysName)"},
		{"--yes", "(collect) Answer yes to the registration question of --register (needed without a terminal); never a host key's question"},
	},
	"enroll": {
		{"--host-key SHA256:<fp>", "(enroll) Pin this key of ONE address, read on its console: no question (the only form without a terminal)"},
		{"--name <name>", "(enroll) The name of ONE address (default: its SNMP sysName, else the name typed at the key's question)"},
		{"--vendor cisco|juniper|wti|other", "(enroll) The vendor of ONE address (default: the one it names by SNMP, else asked)"},
		{"--legacy-ssh", "(enroll) Scan and register every device of the run with the legacy algorithms"},
	},
	"support-bundle": {
		{"--login <local-user>", "(support-bundle) A Junos device's local account to log in as instead of you, as for a pull (the device needs a pinned host key): its password is asked once on the terminal and never kept or cached"},
		{"--vendor cisco|juniper|wti", "(support-bundle) Read the device as this vendor for this run (the registered vendor otherwise; nothing is saved)"},
		{"--out <name>", "(support-bundle) The bundle's name, not a path (default: <device>-<UTC time>): written to support-bundles/<name> in your home, with the private map <name>.map; it must not exist"},
	},
	"sync": {
		{"--apply", "(sync) Write the fields, in one registry write, after one question"},
		{"--overwrite", "Also replace a field that is set, showing the old value"},
		{"--yes", "(sync) Answer yes to the question of --apply (needed without a terminal)"},
	},
	"remove": {
		{"--all", "(remove, check) Every device; (show, notice list) the acknowledged notices too"},
		{"--yes", "(remove, import, hostkey, location, vendor, address) Answer yes to the confirmation"},
	},
	"location": {
		{"--from-device", "(location, vendor) Read the location (SNMP sysLocation) or the vendor (sysObjectID and sysDescr) from the device and store it"},
		{"--apply", "(address, description, location, ios-syntax, netconf) After the change, run 'device config apply' for the device: the same review and confirmed commit; engineers, Junos devices; (sync) write the fields, after one question"},
	},
	"import": {
		{"--check", "Write nothing; say what the import would do"},
		{"--replace", "Replace the registry instead of merging into it"},
	},
	"export": {
		{"--csv", "Print CSV instead of YAML"},
	},
	"snmp":    deviceSNMPOptions,
	"netconf": deviceNetconfOptions,
	"block": {
		{"--effective", "(block show) The block as rendered for the device, with the layer each object is from"},
		{"--reveal", "(block show) Print the strings (an engineer: their own scopes' devices; logged)"},
		{"--file <path>", "(block check, set) The text to look at, read as you"},
		{"--yes", "(block set, remove, edit, adopt) Answer yes to the question"},
		{"--against", "(block check) Plan the device with the text in force and print its section's statements"},
	},
	"ssh": {
		{"--login <local-user>", "(ssh) Log in as this local account of the device, not as you (engineer and up)"},
		{"-p <port>", "Connect to this port (default: the device's port, else 22)"},
		{"-X, -Y", "Forward X11 (untrusted, trusted) to this server's display"},
		{"-L <spec>", "Forward a local port, as ssh -L (repeatable)"},
		{"-R <spec>", "Forward a remote port, as ssh -R (repeatable)"},
		{"-D <spec>", "Open a SOCKS proxy, as ssh -D (repeatable)"},
		{"-g", "Let -L and -D ports listen on every address, as ssh -g"},
	},
	"scan": {
		{"--full", "Re-read everything the logs still hold"},
		{"--since <dur>", "Read this stretch of the logs (7d, 12h, 2w)"},
		{"--if-stale", "The background form: read only when the data is older than five minutes and no scan is under way; re-scan a device's host keys only when its last scan is a day old"},
		{"--quiet", "Print nothing (with --if-stale: what a session start runs)"},
		{"--sources", "Test the AAA source addresses: read the host key, never log in"},
		{"--backend <id>", "(scan, discover) Only that backend's log"},
	},
	"discover": {
		{"--all", "Also list the addresses that were only refused"},
		{"--snmp", "Read each listed address's name and vendor by SNMP and put them in its 'device add' line"},
	},
	"config show": {
		{"--protocol tacacs|radius", "The protocol (default: the scope's auth-method, else its only protocol, else tacacs)"},
		{"--legacy", "(Cisco) The IOS 12.x syntax, whatever the device's ios-syntax is; TACACS+ only"},
		{"--server <address|name>", "The address the device is told to authenticate against"},
		{"--source <address>", "The address this server reaches the device from"},
	},
	"config pull": {
		{"--all", "(pull, diff, plan, forget) Every device of yours that a scope covers"},
		{"--scope <scope>", "(pull, diff, plan, apply, list) Only the devices of that scope"},
		{"--vendor cisco|juniper|wti", "(pull, diff, plan, apply, list) Only that vendor's devices"},
		{"--stale", "(pull, diff, plan, apply, list) Only the devices never read, last read in failure, or differing"},
		{"--differs", "(pull, diff, plan, apply, list) Only the devices whose last pull differs from what tacctl renders now (from the records; no login)"},
		{"--name <text>", "(pull, diff, plan, apply, list) Only the devices whose name contains the text (comma list: any of them)"},
		{"--ip <addr|cidr|text>", "(pull, diff, plan, apply, list) Only the devices whose address is that address, lies in that prefix or contains the text (comma list: any of them)"},
		{"--transport auto|netconf|ssh", "(pull, diff, plan) NETCONF where the device answers (auto, default), NETCONF only, or the ssh command line only; (list) netconf, ssh or none: only the devices last read over that transport (none: never read)"},
		{"--concurrency <n>", "Read at most n devices at once (never above device.config.max_concurrency)"},
		{"--timeout <seconds>", "Per device, connect included (10-600; default device.config.timeout)"},
		{"--max-failures <n>", "Stop starting devices after n failures"},
		{"--timing", "Show where each device's time went and the slowest device"},
		{"--diff", "Print the differences after the summary"},
		{"--server <address|name>", "The address the devices are told to authenticate against (not stored)"},
		{"--source <address>", "The address this server reaches the devices from (not stored)"},
		{"--login <local-user>", "(pull, diff --pull, plan --pull) Engineers, one registered Junos device with a pinned key: log in as that local account of the device instead of you (any local account, a break-glass one included; only root is handled apart: a device never read as you, through its csh wrapper); its password is asked once on the terminal and never kept or cached"},
		{"--json", "(pull, diff, plan, list) Print JSON (a pull: one line per device, then the summary)"},
	},
	"config diff": {
		{"--pull", "Read the devices first (takes the pull options)"},
		{"--section <list>", "Only these sections: aaa, roles, mgmt-acl, snmp, system, policy-options, firewall, netconf, breakglass (a WTI unit has aaa, mgmt-acl, snmp and breakglass)"},
		{"--blocks", "Only the blocks' statements; nothing else is planned or proved"},
		{"--exit-code", "Exit 2 when a device differs (and none failed)"},
	},
	"config plan": {
		{"--pull", "Read the devices first (takes the pull options); the plan is made from that pull"},
		{"--section <list>", "Only these sections: aaa, roles, mgmt-acl, snmp, system, policy-options, firewall, netconf (the report still names the others; a WTI unit has aaa, snmp and mgmt-acl)"},
		{"--blocks", "Only the blocks' statements; nothing else is planned or proved"},
		{"--converge", "Add the cleanup of a device with nothing else to paste: the region that removes the old servers and the like (a device with a first region gets that and a line to plan again after the paste; a WTI unit: the read/write community and the other protocol's switch)"},
		{"--secrets", "Type every secret of the planned sections, also the ones the device has (a WTI step names the command that shows the value unless given)"},
		{"--no-secrets", "Leave each secret as a marked line to fill in (no plain form; a WTI step already does)"},
		{"--plain", "The statements of one device alone, for 'load set' (--converge: two files, with --out or --out-dir); a WTI unit has none"},
		{"--json", "One object per device: the findings, the region, the cleanup and the back-out; values elided"},
		{"--backout", "Only the back-out region (what puts the pulled lines back; the one kept from the plan once a later pull replaced them; not with --pull)"},
		{"--out <file>", "Write one device's output to a file in your home (0600)"},
		{"--out-dir <dir>", "One file per device (<name>.txt, .set with --plain, .json with --json; each plan's .backout.txt) and COVER.txt, 0600 in a 0700 directory in your home"},
		{"--force", "Replace files --out or --out-dir would write"},
		{"--from <address>", "The address you are logged in from: the cleanup keeps it; the management filter check (in either filter mode) and a WTI unit's IP tables check use it"},
		{"--restore-point[=<fs>]", "(IOS and IOS-XE only) A restore point block before the plan: a copy of the running configuration on <fs> (flash:, bootflash:, disk0:), or, bare, 'archive config' where the pull read an archive path; the back-out names 'configure replace' with it; a file, not a timer (the bare form has not been checked on a device)"},
		{"--exit-code", "Exit 2 when a device needs a change (and none could not be planned)"},
	},
	"config apply": {
		{"--all", "(pull, diff, plan, apply, forget) Every device of yours that a scope covers"},
		{"--check", "Stop after the device's own commit check: nothing is committed, the device's shape (its change, as one id) is filed as new unless it is already known"},
		{"--confirmed", "Apply only the shapes a verified apply confirmed, or 'shapes seed' filed (the others are skipped), the one form --yes answers the review of"},
		{"--max <n>", "Apply at most n devices in one run, in registry order (default 5; the rest are skipped, run it again)"},
		{"--pause <seconds>", "Wait <seconds> from one device's end to the next one's start, 0-3600 (default device.apply.pause; the first device starts at once)"},
		{"--hold", "After the fresh login keep the change only when you log in with one account of each class and type OK (needs a terminal)"},
		{"--no-canary", "Start a shape's devices together, not its first one (the canary) alone"},
		{"--transport auto|cli|netconf", "(apply) How the check and the apply reach a device: auto (NETCONF where the last read found it answering and the login may commit, else the command line), cli or netconf (default device.apply.transport)"},
		{"--pull", "(apply) Read the devices first, as 'config pull' does (over device.config.transport), with the same password; a device whose pull fails is not checked, and --stale and --differs select from the fresh records"},
		{"--section <list>", "Only these sections, as 'plan --section' names them"},
		{"--blocks", "Only the blocks' statements; nothing else is planned or proved"},
		{"--json", "(apply) One object per device and phase, then the summary; the review goes to standard error"},
		{"--exit-code", "(apply) With --check: exit 2 when a device needs a change (and none failed)"},
		{"--yes", "(apply) With --confirmed: answer the review (no terminal needed)"},
	},
	"config shapes": {
		{"--show <hash>", "(list) The statements of one shape, who confirmed it and the devices at it now"},
		{"--yes", "(seed) Answer the question: mark the shape confirmed on your word"},
	},
	"config list": {
		{"--never", "Only the devices not pulled yet"},
		{"--failed", "Only the devices whose last pull failed"},
		{"--transport netconf|ssh|none", "Only the devices last read over that transport (none: never read)"},
	},
}

func deviceCmd(inv *invocation) *cobra.Command {
	c := verb("device <subcommand>", "Device registry: names, addresses and notices for the devices that authenticate here")
	c.RunE = inv.native(withPreflight, inv.device)
	// 'device config' has verbs of its own (show, pull, diff, list, forget):
	// its rows are the sub-commands of one node.
	var cfg, rep *cobra.Command
	for _, v := range deviceVerbs {
		f := strings.Fields(v[0])
		word := f[0]
		// 'device reports' is a node of its own verbs as well.
		if word == "reports" && len(f) > 1 {
			if rep == nil {
				rep = verb("reports <subcommand>", "Saved reports of the registered devices")
				rep.RunE = inv.native(withPreflight, func(args []string) error {
					return inv.device(append([]string{"reports"}, args...))
				})
				c.AddCommand(rep)
			}
			sub := f[1]
			rep.AddCommand(withRun(verb(strings.TrimPrefix(v[0], "reports "), v[1]), inv.native(withPreflight, func(args []string) error {
				return inv.device(append([]string{"reports", sub}, args...))
			})))
			continue
		}
		if word == "config" && len(f) > 1 {
			if cfg == nil {
				cfg = verb("config <subcommand>", "A device's walkthrough, reading its configuration (pull, diff, list, forget), what to paste (plan) and writing it (apply, shapes)")
				cfg.RunE = inv.native(withPreflight, func(args []string) error {
					return inv.device(append([]string{"config"}, args...))
				})
				c.AddCommand(cfg)
			}
			sub := f[1]
			cfg.AddCommand(withRun(verb(strings.TrimPrefix(v[0], "config "), v[1]), inv.native(withPreflight, func(args []string) error {
				return inv.device(append([]string{"config", sub}, args...))
			})))
			continue
		}
		// 'notice' is two rows (list, ack|unack) of one command.
		if child(c, word) != nil {
			continue
		}
		c.AddCommand(withRun(verb(v[0], v[1]), inv.native(withPreflight, func(args []string) error {
			return inv.device(append([]string{word}, args...))
		})))
	}
	return c
}

// deviceOptKey is the key of a verb row's option lines in deviceOptions: its
// first word, and for a 'config' row the second as well.
func deviceOptKey(use string) string {
	f := strings.Fields(use)
	if (f[0] == "config" || f[0] == "reports") && len(f) > 1 {
		return f[0] + " " + f[1]
	}
	return f[0]
}

// deviceRegUsage is the usage of the family.
func deviceRegUsage() string {
	var b strings.Builder
	b.WriteString("\n" + ui.Bold + "Device Registry" + ui.NC + "\n\nUsage: tacctl device <subcommand> [arguments]\n\nSubcommands:\n")
	for i, v := range deviceVerbs {
		use, short := v[0], v[1]
		if len(use) > 56 {
			b.WriteString("  " + use + "\n  " + strings.Repeat(" ", 56) + "  " + short + "\n")
		} else {
			fmt.Fprintf(&b, "  %-56s  %s\n", use, short)
		}
		// A verb of several rows ('snmp') has its options under the last.
		if i+1 < len(deviceVerbs) && deviceOptKey(deviceVerbs[i+1][0]) == deviceOptKey(use) {
			continue
		}
		for _, o := range deviceOptions[deviceOptKey(use)] {
			fmt.Fprintf(&b, "      %-52s  %s\n", o[0], o[1])
		}
	}
	b.WriteString(`
Host keys: 'add' reads the device's ssh host keys (ssh-keyscan of the address
and port; for a legacy-ssh device that ssh-keyscan cannot read, tacctl's own
ssh client, which stops at the key and sends no password) and pins them; compare the fingerprints it prints with the device
console. --host-key SHA256:<fp> registers only when the device offers a key
with that fingerprint, and pins that key alone. --no-host-key registers without
a pinned key (a hostkey-unpinned notice). A device that does not answer is
refused unless --no-host-key is given. Only 'hostkey <name> accept' (re-scan,
confirm, pin) or 'hostkey <name> set SHA256:<fp>' changes a pin; 'tacctl ssh'
refuses a device whose key no longer matches.

Name hint: 'add' also reads the device's own name (SNMP sysName.0) and
compares it with the name given or its --hostname; a different one is a
warning, and the add goes ahead. A device that does not answer is added as
before; the NAS-Identifier a scan recorded for the address is shown instead
when there is one. 'add <address>' with no name offers the sysName,
lowercased, at a terminal ('y' to take it), and asks a terminal for the name
when there is none to offer. --no-lookup skips the hint. SNMP is set up with
'tacctl config snmp'; 'check' shows the sysName too.

Vendor: 'add' also reads the device's sysObjectID.0 and sysDescr.0 and says
which vendor they name: cisco for enterprise 9 with a sysDescr that starts
'Cisco IOS Software' or 'Cisco IOS XE Software'; juniper for enterprise 2636
with a sysDescr that names Junos; wti for enterprise 2634. Any other
enterprise 9 sysDescr, an unknown enterprise or a missing value names none.
A --vendor that disagrees is a warning; without --vendor a terminal is asked
one y/N to take the vendor named. 'check' shows it in a Vendor row, 'vendor
<name> --from-device' sets it, 'discover --snmp' puts it in the add lines, and
one that is not the registered vendor is a vendor-differs notice. A vendor
change marks the last pull 'needs pull'.

Location: when no --snmp-location is given, 'add' also reads the device's own
location (SNMP sysLocation.0) and stores it, saying so. A device that reports
none gets one line with the command that sets it; at a terminal 'add' offers
to enter one (blank skips). A location the registry does not accept is shown
and not stored. 'check' compares the device's location with the registry's in
a Location row and writes nothing. 'location <name> --from-device' reads it
now and stores it: an empty answer is refused, and a different registered
location is shown beside the new one and asked about (--yes answers yes).

Pulling: 'add --pull' registers the device and then runs 'config pull' for it,
as you (the pull's own output follows the add's). It needs the vendor cisco,
juniper or wti (--vendor, or the one the device names and the question takes)
and the tier of 'config pull', and is refused before anything is registered
when they are missing. A device no scope covers is registered
and not pulled (the line says which commands to run); a failed pull leaves it
registered and the command returns the pull's status.

Enrolling: 'enroll <address>...' (or --discovered: the addresses 'discover'
lists) runs the chain per address, at a terminal: the host keys are scanned
and the one that would be pinned (ed25519 first) is shown; compare it with the
device's console and type the device's name (the SNMP sysName, else the name
to register it as) to accept it; Enter skips the device, any other answer
refuses it. The vendor the device names by SNMP is taken, else asked (other
registers the device and ends its chain). After one y/N the device is
registered at once (one snapshot for the run), then pulled as you (one
password), renamed in the registry to the name it is configured with when
that name is free (nothing is written to the device), and planned; for Junos
devices whose plan has a change the apply review is offered. Without a
terminal: --host-key with one address, and --vendor and --name where SNMP
reads none; --json ends at the plan. A device registered stays registered
if a later stage fails; the summary says each one's next step.

Configuration: 'config show <name>' prints the device's data (name, address,
hostname, vendor, the scope that covers it, description, location), then the
walkthrough 'tacctl config <vendor> --scope <its scope> --name <name>' prints,
with the device's own values in the SNMP step. Only cisco, juniper and wti
devices have one.

SNMP of its own: 'snmp <name>' gives one device a version, port, timeout,
allowed clients and credentials of its own, over its scope's ('tacctl scope
snmp') and the default's ('tacctl config snmp'): the device's value wins, then
the scope's, then the default's, then the built-in; 'snmp <name> show', 'show'
and 'check' say which one each value is, and a secret only as set or not
('snmp <name> show --reveal' prints it). A device's own list of allowed clients
replaces its scope's. The credentials are /etc/tacctl/snmp/devices/<name>.yaml
(0600); 'remove' deletes them and 'rename' moves them. Setting and clearing
are the superuser's; an engineer reads the devices of their own scopes.

Seen data: 'scan' reads each enabled backend's log (the tacquito journal,
FreeRADIUS's tacctl-auth.log) from where the last scan stopped into
/var/lib/tacctl/devices-seen.json, and re-scans the pinned host keys (a scan
never changes a pin). 'list' and 'show' read that cache only; 'list --scan'
scans first, and an interactive session of the console or of 'tacctl shell'
starts 'scan --if-stale --quiet' in the background (operator tier and up). --full re-reads everything the logs still hold, --since <dur>
(7d, 12h, 2w) that stretch. 'discover' lists the addresses that authenticated
without being registered, each with its 'device add' line (--all: those only
refused too; --snmp: the name and vendor read by SNMP in each line). 'check' and 'list --probe' connect to each ssh port (3 s): this
server often has no path to management ports, so a timeout may be a false
alarm. 'scan --sources' and 'check --sources' also test the source addresses of a
device's TACACS+ and RADIUS clients (read from its last pull): each but the registered
address is connected to, its SSH host key read without logging in and compared with
the key pinned for the device; an address that does not answer or presents another key
is a warning (it may belong to another device, or be out of this server's reach by
design), never a difference. Scans, discover and check are for the operator tier and up.

A device is found by name or by its registered address. A name is letters,
digits, '.', '_' and '-', at most 253 characters, each dotted part at most 63:
a fully qualified host name (sw1.site-a.example) is one. Enrolled Linux hosts
('tacctl host') are listed and found too, read-only. The registry is
/etc/tacctl/devices.yaml; scope and vendor tag are looked up, never stored.

Examples:
  tacctl device add core-sw1 10.99.0.1 --vendor cisco --no-host-key
  tacctl device list
  tacctl device scan
  tacctl device discover
  tacctl device rename core-sw1 dc1-core1
  tacctl device snmp core-sw1 community
  tacctl device snmp core-sw1 clients add 192.0.2.0/24
  tacctl device export --csv > devices.csv
  tacctl device client-config > ~/.ssh/tacctl.conf

`)
	return b.String()
}

// device dispatches: no sub-command, help, -h and --help are the usage
// (exit 0); anything else unknown is an error, then the usage (exit 1).
func (inv *invocation) device(args []string) error {
	var rest []string
	if len(args) > 1 {
		rest = args[1:]
	}
	run := map[string]func([]string) error{
		"list": inv.deviceList, "show": inv.deviceShow, "add": inv.deviceAdd, "remove": inv.deviceRemove,
		"rename": inv.deviceRename, "legacy-ssh": inv.deviceLegacySSH, "ios-syntax": inv.deviceIOSSyntax, "netconf": inv.deviceNetconf, "timeout-scale": inv.deviceTimeoutScale, "stale-days": inv.deviceStaleDays,
		"notice": inv.deviceNotice, "import": inv.deviceImport, "export": inv.deviceExport,
		"hostkey": inv.deviceHostkey, "onboard": inv.deviceOnboard, "collect": inv.deviceCollect, "enroll": inv.deviceEnroll, "sync": inv.deviceSync, "support-bundle": inv.deviceSupportBundle, "clone": inv.deviceClone, "snmp": inv.deviceSNMP, "block": inv.deviceBlock, "ssh": inv.ssh, "client-config": inv.deviceClientConfig, "config": inv.deviceConfig, "reports": inv.deviceReports,
		"scan": inv.deviceScan, "discover": inv.deviceDiscover, "check": inv.deviceCheck,
		"address": inv.deviceSetter("address"), "hostname": inv.deviceSetter("hostname"), "vendor": inv.deviceSetter("vendor"),
		"port": inv.deviceSetter("port"), "description": inv.deviceSetter("description"), "location": inv.deviceSetter("location"),
	}
	switch sub := arg(args, 0); sub {
	case "", "-h", "--help", "help":
		inv.write(deviceRegUsage())
		return nil
	default:
		if f, ok := run[sub]; ok {
			return f(rest)
		}
		return inv.unknownSub(sub)
	}
}

// --- shared ----------------------------------------------------------------------

// deviceParse parses a verb's arguments with its Spec; a bad one is the
// error line and the verb's usage, exit 1.
func (inv *invocation) deviceParse(verbName string, args []string) (Parsed, error) {
	p, err := Parse(deviceSpecs[verbName], args)
	if err == nil {
		return p, nil
	}
	return p, inv.deviceParseErr(verbName, err)
}

// deviceParseErr is the message of a parse error of a device verb and its
// usage: every row of the verb ('notice' has two; 'config' is several, and
// this is the one of 'config show').
func (inv *invocation) deviceParseErr(verbName string, err error) error {
	msg := err.Error()
	var uf *UnknownFlagError
	if errors.As(err, &uf) {
		msg = "Unknown option: '" + uf.Flag + "'"
	}
	return inv.usageErr(append([]string{msg}, deviceUsageLines(verbName)...)...)
}

// deviceUsageLines are the 'Usage:' lines of a device verb.
func deviceUsageLines(verbName string) []string {
	var out []string
	for _, v := range deviceVerbs {
		if f := strings.Fields(v[0]); f[0] == verbName && (verbName != "config" || (len(f) > 1 && f[1] == "show")) {
			lead := "Usage: tacctl device "
			if len(out) > 0 {
				lead = "       tacctl device "
			}
			out = append(out, lead+v[0])
		}
	}
	return out
}

func (inv *invocation) deviceFilter() devreg.ScopeFilter {
	f := inv.callerScopes()
	return devreg.ScopeFilter{Restricted: f.restricted, Scopes: f.scopes}
}

// deviceLoad reads the registry, the enrolled hosts and the store, and
// joins them.
func (inv *invocation) deviceLoad() (*devreg.File, *devreg.Resolver, error) {
	f, err := devreg.Load(inv.app.Paths.DevicesFile)
	if err != nil {
		return nil, nil, err
	}
	if !inv.registryNoted {
		inv.registryNoted = true
		for _, n := range f.Notes {
			inv.app.Out.Warn(inv.app.Paths.DevicesFile + ": " + n)
		}
	}
	reg, err := inv.registry()
	if err != nil {
		return nil, nil, err
	}
	m, err := inv.model()
	if err != nil {
		return nil, nil, err
	}
	res := devreg.NewResolver(f, reg, m)
	res.Seen = inv.seenLoad()
	return f, res, nil
}

// deviceWrite changes the registry: fn runs first on a copy, so every
// refusal comes before the snapshot; then, under the lock and after a
// snapshot of the current state, on the file itself. The resolver it
// returns is the state after the change. A caller the scope filter
// restricts (an engineer) may change only what is in their own scopes
// (deviceChangeScopes), checked on the copy and again on the file.
func (inv *invocation) deviceWrite(fn func(*devreg.File, *devreg.Resolver) error) (*devreg.Resolver, error) {
	f, res, err := inv.deviceLoad()
	if err != nil {
		return nil, err
	}
	scopes := inv.callerScopes()
	resolver := func(f *devreg.File) *devreg.Resolver {
		r := devreg.NewResolver(f, nil, res.Model)
		r.Hosts = res.Hosts
		return r
	}
	trial := f.Clone()
	after := resolver(trial)
	if err := fn(trial, after); err != nil {
		return nil, err
	}
	if err := inv.deviceChangeScopes(scopes, resolver(f), after); err != nil {
		return nil, err
	}
	if err := inv.snmpNewNamesFree(f, trial); err != nil {
		return nil, err
	}
	if err := inv.blocksNewNamesFree(f, trial); err != nil {
		return nil, err
	}
	if _, err := trial.Text(); err != nil {
		return nil, err
	}
	inv.app.Audit().Touch()
	var entryWas, entryNow map[string]bool
	_, err = devreg.Mutate(inv.app.Paths.DevicesFile, inv.app.Paths.KnownHosts, func() error {
		inv.hooks.deviceStep()
		return inv.snapshotFirst()
	}, func(live *devreg.File) error {
		// The enrolled hosts are read again under the registry's lock: a
		// host enrolled or renamed since the trial run takes a name from
		// the device (a rename checks the devices under the same lock, so
		// one of the two sees the other).
		cur, err := inv.registry()
		if err != nil {
			return err
		}
		fresh := func(f *devreg.File) *devreg.Resolver {
			r := resolver(f)
			r.Hosts = cur.Entries()
			return r
		}
		before := fresh(live.Clone())
		r := fresh(live)
		entryWas = snmpEntryState(live)
		if err := fn(live, r); err != nil {
			return err
		}
		entryNow = snmpEntryState(live)
		return inv.deviceChangeScopes(scopes, before, r)
	})
	if err == nil {
		// A device that gained or lost its snmp: entry has its credentials
		// file brought to the version the entry allows.
		inv.snmpReconcile(entryWas, entryNow)
		// A device registered at, or moved to, its scope's prefixes ends
		// its staging address.
		inv.stagingSweep()
	}
	return after, err
}

// deviceChangeScopes is nil when a caller f restricts (an engineer) may
// make the change from before to after: every device or host record it
// adds, alters or removes is in one of their own scopes, where it was and
// where it is now (a device's scope is the one that answers its address,
// so a device moved to another scope's address is refused too), and the
// registry's own settings stay as they are. An unrestricted caller may
// make any change. The refusal is printed, exit 1.
func (inv *invocation) deviceChangeScopes(f scopeFilter, before, after *devreg.Resolver) error {
	if !f.restricted {
		return nil
	}
	bf, af := before.File, after.File
	if bf.StaleDays != af.StaleDays || !slices.Equal(bf.GenericNames, af.GenericNames) {
		return inv.deniedUsage(reasonSuperuser, "The registry's settings are not the engineer tier's to change. Nothing was changed.")
	}
	in := func(r *devreg.Resolver, name string) error {
		e, _ := r.Lookup(name, devreg.ScopeFilter{})
		if e.Scope == "" {
			return inv.deniedUsage(reasonScope, "'"+name+"' is at an address no scope answers: the engineer tier registers devices at the addresses of its own scopes only. Nothing was changed.")
		}
		return inv.ownScope(f, e.Scope)
	}
	changed := func(name string, was, is any, wasThere, isThere bool) error {
		if wasThere && isThere && reflect.DeepEqual(was, is) {
			return nil
		}
		if wasThere {
			if err := in(before, name); err != nil {
				return err
			}
		}
		if isThere {
			return in(after, name)
		}
		return nil
	}
	seen := map[string]bool{}
	for _, d := range append(slices.Clone(bf.Devices), af.Devices...) {
		if key := strings.ToLower(d.Name); !seen[key] {
			seen[key] = true
			was, is := bf.Find(d.Name), af.Find(d.Name)
			// A device's SNMP settings are the superuser's to set (D72, D48):
			// an engineer's import or registration cannot carry them in or
			// change them. Removing a device, or renaming it (the same
			// address with the same settings under a new name), is not a
			// change of them.
			if is != nil && !is.SNMP.Empty() {
				switch {
				case was != nil && reflect.DeepEqual(was.SNMP, is.SNMP):
				case was == nil && slices.ContainsFunc(bf.Devices, func(o *devreg.Device) bool {
					return o.Address == is.Address && reflect.DeepEqual(o.SNMP, is.SNMP)
				}):
				// 'device clone' copies the device's settings to the copy: the
				// same settings, from a device the caller sees.
				case was == nil && inv.cloneOf != "" && slices.ContainsFunc(bf.Devices, func(o *devreg.Device) bool {
					return strings.EqualFold(o.Name, inv.cloneOf) && reflect.DeepEqual(o.SNMP, is.SNMP)
				}):
				default:
					return inv.deniedUsage(reasonSuperuser, "A device's SNMP settings are not the engineer tier's to change (tacctl device snmp is the superuser's); '"+d.Name+"' was not changed. Nothing was changed.")
				}
			} else if is != nil && was != nil && !was.SNMP.Empty() {
				return inv.deniedUsage(reasonSuperuser, "A device's SNMP settings are not the engineer tier's to change (tacctl device snmp is the superuser's); '"+d.Name+"' was not changed. Nothing was changed.")
			}
			if err := changed(d.Name, was, is, was != nil, is != nil); err != nil {
				return err
			}
		}
	}
	for _, h := range append(slices.Clone(bf.Hosts), af.Hosts...) {
		if key := "host " + h.Name; !seen[key] {
			seen[key] = true
			was, is := bf.Host(h.Name), af.Host(h.Name)
			if err := changed(h.Name, was, is, was != nil, is != nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// deviceFind finds the device a verb names (by name or address; hosts
// too) among what the caller may see.
func (inv *invocation) deviceFind(res *devreg.Resolver, key string) (devreg.Entry, error) {
	e, ok := res.Lookup(key, inv.deviceFilter())
	if !ok {
		return e, inv.deviceNotFound(res, key)
	}
	return e, nil
}

// deviceNotFound is the refusal for a device that is not among what the
// caller may see. A name the caller's scopes hide (it exists, in another
// scope) is the typed scope denial (audit.go); the message is the same as
// for a name that is not there.
func (inv *invocation) deviceNotFound(res *devreg.Resolver, key string) error {
	err := inv.usageErr("Device '" + key + "' not found. List them with: tacctl device list")
	if inv.deviceFilter().Restricted {
		if _, exists := res.Lookup(key, devreg.ScopeFilter{}); exists {
			return inv.denied(reasonScope, err)
		}
	}
	return err
}

// deviceEditable is the registry device a write names: an enrolled host
// is refused, with where to change it. A device the caller may not see
// (another scope's, for an engineer) is not found.
func (inv *invocation) deviceEditable(res *devreg.Resolver, f *devreg.File, key string) (*devreg.Device, error) {
	d := f.Find(key)
	if d == nil {
		d = f.FindAddress(key)
	}
	if d != nil {
		if _, ok := res.Lookup(d.Name, inv.deviceFilter()); ok {
			return d, nil
		}
		return nil, inv.deviceNotFound(res, key)
	}
	// A host is not a device: an engineer, who reads hosts and deploys none
	// (host deployment is the superuser's), is told it is not found.
	if e, ok := res.NameTaken(key); ok && e.Source == devreg.SourceHost && !inv.callerScopes().restricted {
		return nil, inv.usageErr("'" + e.Name + "' is an enrolled host; 'tacctl host' manages it.")
	}
	return nil, inv.usageErr("Device '" + key + "' not found. List them with: tacctl device list")
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func kinds(ns []devreg.Notice) string {
	var k []string
	for _, n := range devreg.Open(ns) {
		k = append(k, n.Kind)
	}
	return strings.Join(k, ",")
}

// --- list and show ---------------------------------------------------------------

type deviceNoticeJSON struct {
	Kind  string `json:"kind"`
	Text  string `json:"text"`
	Acked bool   `json:"acked"`
}

type deviceJSON struct {
	Name      string `json:"name"`
	Source    string `json:"source"`
	Address   string `json:"address"`
	Hostname  string `json:"hostname,omitempty"`
	Vendor    string `json:"vendor"`
	Port      int    `json:"port"`
	LegacySSH bool   `json:"legacy_ssh"`
	// IOSSyntax is the Cisco configuration syntax setting (auto, ios12
	// or modern; Cisco devices and devices that have one set only), Syntax
	// what it resolves to (ios12 or modern, from the setting or the last
	// pull; absent while unknown) and SyntaxSource where that comes from
	// (setting or pull). The resolution is part of the configuration state:
	// the caller who is not shown that state does not get it.
	// SyntaxConflict is set when the explicit setting is not the syntax the
	// last pull's version line (OS) derives to: the setting wins, and
	// ImageSyntax is what the line says.
	IOSSyntax string `json:"ios_syntax,omitempty"`
	// Netconf is a Junos device's NETCONF service setting (0.2.10), only
	// when it is not the default.
	Netconf *netconfJSON `json:"netconf,omitempty"`
	// TimeoutScale is the timing scale in force for the device and where it
	// comes from (0.2.22), only when it is not 1.
	TimeoutScale *timeoutScaleJSON `json:"timeout_scale,omitempty"`
	// Applied is what 'device config apply' last did to the device (a
	// check or an apply), for the tiers that see the configuration state.
	Applied        *appliedJSON       `json:"applied,omitempty"`
	Syntax         string             `json:"syntax,omitempty"`
	SyntaxSource   string             `json:"syntax_source,omitempty"`
	SyntaxConflict bool               `json:"syntax_conflict,omitempty"`
	ImageSyntax    string             `json:"image_syntax,omitempty"`
	OS             string             `json:"os,omitempty"`
	Description    string             `json:"description,omitempty"`
	Location       string             `json:"location,omitempty"`
	Scope          string             `json:"scope"`
	Tag            string             `json:"tag"`
	Shadowed       []string           `json:"shadowed_by"`
	State          string             `json:"state"`
	HostKeys       []string           `json:"host_keys"`
	Notices        []deviceNoticeJSON `json:"notices"`
	Seen           *deviceSeenJSON    `json:"seen,omitempty"`
	// Config is the state of the configuration pull: ok, differs, never or
	// failed (none for a host and for a vendor that is not read).
	Config string `json:"config,omitempty"`
	// DiffersIn names the sections of the last pull that differ from what
	// tacctl renders now; present only for 'device list --differs'.
	DiffersIn []string `json:"differs_in,omitempty"`
	// Release, Model and Serial are what the last good pull read from the
	// device about itself (read-only facts of the pull, shown to whoever is
	// shown Config; each is absent when the pull did not read it).
	Release string `json:"release,omitempty"`
	Model   string `json:"model,omitempty"`
	Serial  string `json:"serial,omitempty"`
	// Members are the units of a chassis as the last good pull read them
	// (D319); absent when it read none.
	Members []deviceMemberJSON `json:"members,omitempty"`
	// SNMP is what the device is read with and where each value comes from
	// (D72); 'show' only, never a secret.
	SNMP *deviceSNMPJSON `json:"snmp,omitempty"`
	// Breakglass is the hold on the device ('tacctl breakglass'): present
	// while the server is told not to answer its address.
	Breakglass *deviceHoldJSON `json:"breakglass,omitempty"`
}

// deviceHoldJSON is the break-glass hold of a device as the displays give it.
type deviceHoldJSON struct {
	Held    bool   `json:"held"`
	Address string `json:"address"`
	Since   string `json:"since"`
	By      string `json:"by"`
	Reason  string `json:"reason"`
}

// deviceHoldOf is the hold of a registered device as JSON (nil when none).
func (inv *invocation) deviceHoldOf(e devreg.Entry) *deviceHoldJSON {
	if e.Source != devreg.SourceDevice {
		return nil
	}
	h, ok := inv.holdOf(e.Name, e.Address)
	if !ok {
		return nil
	}
	return &deviceHoldJSON{Held: true, Address: h.Address, Since: h.Since, By: h.By, Reason: h.Reason}
}

// holdRowText is the Break-glass row of 'device show' and the Scope row's
// note of 'device check'.
func (inv *invocation) holdRowText(h conf.Hold) string {
	return "HELD since " + holdTime(h) + " (" + holdAge(h, inv.app.Knobs.Now()) + ") by " + h.By + ": " + h.Reason +
		"; the server does not answer " + h.Address
}

// deviceSeenJSON is what the seen cache knows of an entry's address.
type deviceSeenJSON struct {
	First       string `json:"first"`
	Last        string `json:"last"`
	Count       int    `json:"count"`
	LastUser    string `json:"last_user"`
	LastOutcome string `json:"last_outcome"`
	Via         string `json:"via"`
	NASID       string `json:"nas_id"`
	Stale       bool   `json:"stale"`
}

// deviceJSONOf is one entry as JSON; recs are the configuration records of
// the pulls, nil when the caller is not shown them (a read-only user).
func deviceJSONOf(inv *invocation, res *devreg.Resolver, e devreg.Entry, recs *devconf.Records) deviceJSON {
	j := deviceJSON{Name: e.Name, Source: string(e.Source), Address: e.Address, Hostname: e.Hostname, Vendor: e.Vendor,
		Port: e.SSHPort(), LegacySSH: e.LegacySSH, Description: e.Description, Location: e.Location, Scope: e.Scope, Tag: e.Tag,
		Shadowed: append([]string{}, e.Shadowed...), State: e.State(), HostKeys: append([]string{}, e.HostKeys...),
		Notices: []deviceNoticeJSON{}}
	for _, n := range res.NoticesFor(e) {
		j.Notices = append(j.Notices, deviceNoticeJSON{Kind: n.Kind, Text: n.Text, Acked: n.Acked})
	}
	j.Seen = deviceSeenJSONOf(inv, res, e)
	j.Breakglass = inv.deviceHoldOf(e)
	if e.Source == devreg.SourceDevice && e.Vendor == "juniper" {
		if eff := inv.netconfOf(e.Scope, e.Netconf); eff.shown(e.Netconf) {
			j.Netconf = eff.json()
		}
	}
	if ts := inv.timeoutScaleOf(e.Scope, e.TimeoutScale); ts.N != devssh.MinTimeoutScale {
		j.TimeoutScale = ts.json()
	}
	if e.Source == devreg.SourceDevice && (e.Vendor == "cisco" || e.IOSSyntax != "") {
		j.IOSSyntax = devreg.SyntaxAuto
		if e.IOSSyntax != "" {
			j.IOSSyntax = e.IOSSyntax
		}
	}
	if recs != nil {
		rec, _ := recs.Of(e.Name)
		if j.IOSSyntax != "" {
			r := syntaxOf(e, rec)
			j.Syntax, j.SyntaxSource = r.Syntax, r.Source
			if rec != nil && e.Vendor == "cisco" {
				j.OS = cleanLine(rec.OS)
				if r.Conflict {
					j.SyntaxConflict, j.ImageSyntax = true, r.ImageSyntax
				}
			}
		}
		if st := inv.configStateOf(e, rec); st != "-" {
			j.Config = st
		}
		if rec != nil && e.Source == devreg.SourceDevice {
			j.Release, j.Model, j.Serial = cleanLine(rec.Release), cleanLine(rec.Model), cleanLine(rec.Serial)
			j.Applied = appliedJSONOf(rec.Applied)
		}
	}
	return j
}

// deviceSeenJSONOf is what the seen cache knows of e's address (nil when
// nothing).
func deviceSeenJSONOf(inv *invocation, res *devreg.Resolver, e devreg.Entry) *deviceSeenJSON {
	x, ok := res.Seen.Of(e.Address)
	if !ok || e.Address == "" {
		return nil
	}
	_, _, _, stale := deviceSeenCols(inv, res, e)
	const layout = "2006-01-02T15:04:05Z07:00"
	return &deviceSeenJSON{First: x.First.Format(layout), Last: x.Last.Format(layout), Count: x.Count,
		LastUser: x.LastUser, LastOutcome: x.LastOutcome, Via: x.Via, NASID: x.LastNASID, Stale: stale}
}

// deviceMemberJSON is a chassis member in 'device show --json'.
type deviceMemberJSON struct {
	ID       string `json:"id"`
	Role     string `json:"role"`
	Model    string `json:"model"`
	Serial   string `json:"serial"`
	Release  string `json:"release"`
	Status   string `json:"status"`
	Priority int    `json:"priority"`
}

func (inv *invocation) printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	inv.write(string(b) + "\n")
	return nil
}

func (inv *invocation) deviceList(args []string) error {
	p, err := inv.deviceParse("list", args)
	if err != nil {
		return err
	}
	if (p.Has("--scan") || p.Has("--probe")) && !inv.scanAllowed() {
		return inv.usageErr("--scan and --probe are for the operator tier and up.")
	}
	var res *devreg.Resolver
	if p.Has("--scan") {
		sr, err := inv.runScan(scanRequest{})
		if err != nil {
			return err
		}
		if !p.Has("--json") {
			inv.printScan(sr)
		}
		res = sr.res
	} else if _, res, err = inv.deviceLoad(); err != nil {
		return err
	}
	var devices []devreg.Entry
	for _, e := range res.Visible(inv.deviceFilter()) {
		// The enrolled hosts are listed by 'host list'.
		if e.Source == devreg.SourceDevice {
			devices = append(devices, e)
		}
	}
	// --differs: the state of each device's last pull against what tacctl
	// renders now, from the records with no login, as 'device config list'
	// computes it.
	var now map[string]configNowState
	if p.Has("--differs") {
		if err := inv.deviceVerbAllowed("device", "list --differs", tier.Operator); err != nil {
			return err
		}
		now = inv.configNowStates(devices)
	}
	var shown []devreg.Entry
	narrow := newListFilter(p)
	total := 0
	for _, e := range devices {
		_, _, _, stale := deviceSeenCols(inv, res, e)
		if (p.Has("--unconfigured") && e.Configured) || (p.Has("--stale") && !stale) {
			continue
		}
		if p.Has("--differs") && (!e.Configured || now[e.Name].state != string(devconf.StaleDiffers)) {
			continue
		}
		total++
		if !narrow.match(e) {
			continue
		}
		shown = append(shown, e)
	}
	sortEntriesByName(shown)
	// The configuration state is the operator tier's (D69): a read-only user
	// is not shown it, in the table or in the JSON.
	var configs *devconf.Records
	if inv.configVisible() {
		configs = inv.configRecords()
	}
	if p.Has("--json") {
		out := []deviceJSON{}
		for _, e := range shown {
			j := deviceJSONOf(inv, res, e, configs)
			if n, ok := now[e.Name]; ok {
				j.Config, j.DiffersIn = n.state, n.differs
			}
			out = append(out, j)
		}
		return inv.printJSON(out)
	}
	// --stale, --unconfigured and --differs narrow the list as the filters do.
	narrowed := !narrow.empty() || p.Has("--stale") || p.Has("--unconfigured") || p.Has("--differs")
	head := listHead("Registered devices", len(shown), total, narrowed)
	inv.echo("")
	if len(shown) == 0 {
		inv.listNone(head, narrowed, "None. Register one with: tacctl device add <name> <address>")
		return nil
	}
	cols := []ui.Col{ui.Left("NAME"), ui.Left("ADDRESS"), ui.Left("VENDOR"), ui.Left("SCOPE"), ui.Left("STATE"), ui.Left("LAST SEEN"), ui.Left("BY"), ui.Left("VIA"), ui.Left("NOTICES")}
	if configs != nil {
		cols = slices.Insert(cols, 8, ui.Left("CONFIG"))
	}
	var reach []string
	if p.Has("--probe") {
		cols = slices.Insert(cols, len(cols)-1, ui.Left("REACH"))
		reach = inv.probeEntries(shown)
	}
	tb := ui.NewTable(head, cols...)
	open, heldCount := 0, 0
	for i, e := range shown {
		last, by, via, stale := deviceSeenCols(inv, res, e)
		_, held := inv.holdOf(e.Name, e.Address)
		if held {
			heldCount++
		}
		state := listStateCell(e.State(), stale, held)
		ns := res.NoticesFor(e)
		open += len(devreg.Open(ns))
		row := []any{e.Name, dash(e.Address), e.Vendor, dash(e.Scope), state, last, by, via, dash(kinds(ns))}
		if configs != nil {
			rec, _ := configs.Of(e.Name)
			cell := inv.configStateOf(e, rec)
			if n, ok := now[e.Name]; ok {
				cell = n.state
			}
			row = slices.Insert(row, 8, any(cell))
		}
		if reach != nil {
			row = slices.Insert(row, len(row)-1, any(reach[i]))
		}
		tb.Add(row...)
	}
	inv.write(tb.String())
	inv.echo("")
	inv.echo("  " + inv.deviceSeenFooter(res))
	if reach != nil {
		inv.echo("  REACH: a TCP connect to the ssh port; this server often has no path to management ports, so a timeout may be a false alarm")
	}
	inv.listOpenNotices(open)
	if heldCount > 0 {
		inv.echoE(fmt.Sprintf("  %s%d device(s) held for break-glass%s: tacctl breakglass list", ui.Red, heldCount, ui.NC))
	}
	inv.echo("")
	return nil
}

func (inv *invocation) deviceShow(args []string) error {
	p, err := inv.deviceParse("show", args)
	if err != nil {
		return err
	}
	_, res, err := inv.deviceLoad()
	if err != nil {
		return err
	}
	e, err := inv.deviceFind(res, p.Args[0])
	if err != nil {
		return err
	}
	if p.Has("--json") {
		var configs *devconf.Records
		if inv.configVisible() {
			configs = inv.configRecords()
		}
		j := deviceJSONOf(inv, res, e, configs)
		if rec, _ := configs.Of(e.Name); rec != nil && e.Source == devreg.SourceDevice {
			// the chassis members (D319): 'show' only, a list stays short
			for _, m := range rec.Members {
				j.Members = append(j.Members, deviceMemberJSON{ID: cleanLine(m.ID), Role: cleanLine(m.Role), Model: cleanLine(m.Model),
					Serial: cleanLine(m.Serial), Release: cleanLine(m.Release), Status: cleanLine(m.Status), Priority: m.Priority})
			}
		}
		if e.Source == devreg.SourceDevice {
			if info, err := inv.deviceSNMPInfoOf(e); err == nil {
				j.SNMP = info.json()
			}
		}
		return inv.printJSON(j)
	}
	kind := "Device"
	if e.Source == devreg.SourceHost {
		kind = "Enrolled host"
	}
	inv.echo("")
	inv.echoE(ui.Bold + kind + " " + e.Name + ui.NC)
	inv.echo(ui.Rule(kind + " " + e.Name))
	row := func(k, v string) {
		if k != "" {
			k += ":"
		}
		inv.write(fmt.Sprintf("  %-13s %s\n", k, v))
	}
	row("Name", e.Name)
	row("Address", dash(e.Address))
	row("Hostname", dash(e.Hostname))
	row("Vendor", e.Vendor)
	row("Port", strconv.Itoa(e.SSHPort()))
	if e.Source == devreg.SourceHost {
		row("Target", e.Target)
		row("Identity", dash(e.Identity))
	} else {
		row("Legacy ssh", map[bool]string{true: "enabled", false: "disabled"}[e.LegacySSH])
		if e.Vendor == "cisco" || e.IOSSyntax != "" {
			row("Config syntax", inv.iosSyntaxText(e))
		}
		// a Junos device's NETCONF service setting, when it is not the
		// default (0.2.10)
		if e.Vendor == "juniper" {
			if eff := inv.netconfOf(e.Scope, e.Netconf); eff.shown(e.Netconf) {
				row("NETCONF", eff.words()+"  ("+eff.sourceText(e.Scope)+")")
			}
		}
		row("Description", dash(e.Description))
		row("Location", dash(e.Location))
	}
	// the timing scale, when it is not 1 (0.2.22)
	if ts := inv.timeoutScaleOf(e.Scope, e.TimeoutScale); ts.N != devssh.MinTimeoutScale {
		row("Timeout scale", ts.text(e.Scope))
	}
	switch {
	case e.Source == devreg.SourceHost && e.Configured:
		row("Scope", e.Scope)
	case e.Source == devreg.SourceHost:
		row("Scope", dash(e.Scope)+"  (no such scope)")
	case e.Configured:
		row("Scope", e.Scope+"  (via prefix "+e.Prefix+")")
	default:
		row("Scope", "-  (no scope's prefixes cover "+e.Address+")")
	}
	if len(e.Shadowed) > 0 {
		row("Shadowed", "also covered by "+strings.Join(e.Shadowed, ", ")+" (the more specific prefix wins)")
	}
	row("State", e.State())
	if h := inv.deviceHoldOf(e); h != nil {
		hold, _ := inv.holdOf(e.Name, e.Address)
		row("Break-glass", ui.Red+inv.holdRowText(hold)+ui.NC)
	}
	if e.Source == devreg.SourceDevice {
		switch {
		case e.Tag != "":
			row("Vendor tag", e.Tag)
		case slices.Contains(sortedVendors(), e.Vendor) && e.Configured:
			row("Vendor tag", "none  (over RADIUS: tacctl scope devices "+e.Scope+" set "+e.Address+" "+e.Vendor+")")
		default:
			row("Vendor tag", "none")
		}
		if e.Tag != "" && e.Vendor != devreg.VendorOther && e.Tag != e.Vendor {
			inv.app.Out.Warn("The vendor tag (" + e.Tag + ") and the registered vendor (" + e.Vendor + ") disagree.")
		}
	}
	if keys := devreg.ParseHostKeys(e.HostKeys); len(keys) == 0 {
		row("Host keys", "none pinned")
	} else {
		for i, k := range keys {
			row(map[bool]string{true: "Host keys", false: ""}[i == 0], k.Display())
		}
	}
	last, by, via, stale := deviceSeenCols(inv, res, e)
	if stale {
		last += "  (stale: older than " + strconv.Itoa(res.File.StaleDays) + " days)"
	}
	if old := inv.seenOldText(res); old != "" && last != "-" {
		last += "  (seen data is " + old + " old: " + inv.seenRunText() + ")"
	}
	row("Last seen", last)
	if by != "-" || via != "-" {
		row("Seen by", by+" via "+via)
	}
	if x, ok := res.Seen.Of(e.Address); ok && e.Address != "" {
		row("First seen", seenTime(x.First)+"  ("+howMany(x.Count, "sighting")+")")
		if x.LastNASID != "" {
			row("Identifies", "as '"+x.LastNASID+"' (NAS-Identifier)")
		}
	}
	if e.Source == devreg.SourceDevice {
		inv.deviceSNMPRows(e, row)
	}
	if e.Source == devreg.SourceDevice && slices.Contains(sortedVendors(), e.Vendor) && inv.configVisible() {
		rec, _ := inv.configRecords().Of(e.Name)
		row("Configuration", configBlock(e, rec))
		// What the device reported of itself at that pull (facts.go); a row
		// the pull did not read is not shown.
		if rec != nil {
			for _, f := range [][2]string{{"Release", rec.Release}, {"Model", rec.Model}, {"Serial", rec.Serial}} {
				if v := cleanLine(f[1]); v != "" {
					row(f[0], v)
				}
			}
		}
	}
	ns := res.NoticesFor(e)
	acked := len(ns) - len(devreg.Open(ns))
	if !p.Has("--all") {
		ns = devreg.Open(ns)
	}
	hidden := ""
	if acked > 0 && !p.Has("--all") {
		hidden = howMany(acked, "acknowledged notice") + " not shown: tacctl device show " + e.Name + " --all"
	}
	if len(ns) == 0 && hidden != "" {
		row("Notices", "none open; "+hidden)
		hidden = ""
	} else if len(ns) == 0 {
		row("Notices", "none")
	}
	for i, n := range ns {
		k := "Notices"
		if i > 0 {
			k = ""
		}
		mark := ""
		if n.Acked {
			mark = " (acknowledged)"
		}
		row(k, n.Kind+mark+": "+n.Text)
	}
	if hidden != "" {
		row("", hidden)
	}
	inv.echo("")
	// the chassis members of the last pull (D319), a table of their own
	inv.printMembers(e)
	return nil
}

// retyped is the command line prefix args, as the user typed it (each
// word quoted for the shell where it needs it), without the value flag
// drop and with the switch add once at the end: the command a refusal
// suggests keeps every other flag.
func retyped(prefix string, args []string, drop, add string) string {
	words := []string{prefix}
	for i := 0; i < len(args); i++ {
		w := args[i]
		switch {
		case w == drop:
			i++
			continue
		case strings.HasPrefix(w, drop+"="), w == add:
			continue
		}
		words = append(words, shellquote.Q(w))
	}
	return strings.Join(append(words, add), " ")
}

func sortedVendors() []string { return []string{"cisco", "juniper", "wti"} }

// --- add -------------------------------------------------------------------------

func (inv *invocation) deviceAdd(args []string) error { return inv.deviceAddWith(args, nil) }

// deviceAddWith is 'device add'. trusted, when not nil, are host keys the
// caller already scanned ('device enroll', 'collect', 'onboard'): they stand
// for a new scan, so that what is pinned is exactly what was shown (the key
// the person accepted, named by --host-key). Every registration goes
// through here.
func (inv *invocation) deviceAddWith(args []string, trusted []devreg.HostKey) error {
	p, err := inv.deviceParse("add", args)
	if err != nil {
		return err
	}
	// The device's own name, read next to the host-key scan; with no name
	// given it is read first, and offered.
	if err := inv.deviceAddPullCheck(p); err != nil {
		return err
	}
	hint := make(chan nameHint, 1)
	// The vendor the device names (D260), read with the name.
	vend := make(chan vendorRead, 1)
	var off addOffer
	if len(p.Args) == 1 {
		off, err = inv.deviceAddOffered(p, "Usage: tacctl device add [<name>] <address> [options]")
		if err != nil || off.name == "" {
			return err
		}
		p.Args = []string{off.name, p.Args[0]}
		args = append([]string{off.name}, args...)
		hint <- off.hint
		vend <- off.vend
	}
	d := devreg.Device{Name: p.Args[0], Vendor: devreg.VendorOther, LegacySSH: p.Has("--legacy-ssh")}
	checks := []error{devreg.ValidateName(d.Name)}
	if p.Has("--ios-syntax") {
		var serr error
		d.IOSSyntax, serr = devreg.ValidateIOSSyntax(p.Value("--ios-syntax"))
		checks = append(checks, serr)
	}
	if d.Address, err = devreg.NormalizeAddress(p.Args[1]); err != nil {
		checks = append(checks, err)
	}
	if p.Has("--vendor") {
		d.Vendor = strings.ToLower(p.Value("--vendor"))
		checks = append(checks, devreg.ValidateVendor(d.Vendor))
	}
	if p.Has("--port") {
		var perr error
		d.Port, perr = devreg.ValidatePort(p.Value("--port"))
		checks = append(checks, perr)
	}
	if p.Has("--hostname") {
		d.Hostname = p.Value("--hostname")
		checks = append(checks, devreg.ValidateHostname(d.Hostname))
	}
	d.Description = p.Value("--description")
	checks = append(checks, devreg.ValidateNewDescription(d.Description))
	if p.Has("--snmp-location") {
		d.Location = p.Value("--snmp-location")
		checks = append(checks, devreg.ValidateLocation(d.Location))
	}
	for _, e := range checks {
		if e != nil {
			return e
		}
	}
	if d.IOSSyntax != "" && d.Vendor != "cisco" {
		return inv.usageErr("--ios-syntax is the Cisco configuration syntax; give --vendor cisco.")
	}
	if p.Has("--host-key") && p.Has("--no-host-key") {
		return inv.usageErr("Give --host-key or --no-host-key, not both.")
	}
	if fp := p.Value("--host-key"); p.Has("--host-key") && !devreg.ValidFingerprint(fp) {
		return inv.usageErr("Invalid --host-key '" + fp + "': expected SHA256:<fingerprint> as ssh prints it.")
	}
	keep := retyped("tacctl device add", args, "--host-key", "--allow-generic")
	check := func(r *devreg.Resolver) error {
		if err := r.CheckName(d.Name, d.Vendor, p.Has("--allow-generic"), keep); err != nil {
			return err
		}
		// A name taken in another case is that refusal; a free name is
		// lower case (0.2.14).
		if err := names.RequireLower(d.Name); err != nil {
			return err
		}
		return r.CheckAddress(d.Address, "")
	}
	// The refusals that need no device come before the scan.
	_, res, err := inv.deviceLoad()
	if err != nil {
		return err
	}
	if err := check(res); err != nil {
		return err
	}
	lookup := !p.Has("--no-lookup")
	if lookup && len(hint) == 0 {
		go func() { hint <- inv.lookupNameHint(d.Address) }()
		go func() { vend <- inv.readVendor(d.Address) }()
	}
	// The device's own location, read alongside, unless one was given.
	var locCh chan locRead
	switch {
	case !lookup || p.Has("--snmp-location"):
	case off.nameFailed:
		// The name was typed after the device did not answer it: it is not
		// asked again (a second timeout); the name hint says so.
		locCh = make(chan locRead, 1)
		locCh <- locRead{problem: off.vend.problem, err: off.vend.err}
	default:
		locCh = make(chan locRead, 1)
		go func() { locCh <- inv.readLocation(d.Address) }()
	}
	retry := retyped("tacctl device add", args, "--host-key", "--no-host-key")
	pin, offered, err := inv.deviceAddKeys(d, p, retry, trusted)
	if err != nil {
		return err
	}
	d.HostKeys = devreg.KeyStrings(pin)
	// The vendor: offered at a terminal when --vendor is not given (one y/N,
	// default no; folded into the name's question when there was one).
	var vr vendorRead
	shown := off.vendorAsked
	if lookup {
		vr = <-vend
		if off.vendorTaken {
			d.Vendor = vr.vendor
		}
		if pr := inv.app.Prompter(); !p.Has("--vendor") && !off.vendorAsked && vr.vendor != "" && vr.vendor != d.Vendor && pr.Interactive() {
			inv.echo("  " + vr.says() + ".")
			shown = true
			if pr.Confirm("  Register it as " + vr.vendor + "? [y/N]: ") {
				d.Vendor = vr.vendor
			}
		}
	}
	// --pull without --vendor needs the vendor the device named.
	if p.Has("--pull") {
		if err := inv.deviceAddPullVendor(d.Vendor); err != nil {
			return err
		}
	}
	var loc locRead
	stored := false
	if locCh != nil {
		loc = <-locCh
		if ok, _ := loc.storable(); ok {
			d.Location, stored = loc.text, true
		}
	}
	after, err := inv.deviceWrite(func(f *devreg.File, r *devreg.Resolver) error {
		if err := check(r); err != nil {
			return err
		}
		nd := d.Clone()
		f.Devices = append(f.Devices, &nd)
		return nil
	})
	if err != nil {
		return err
	}
	a := inv.app
	inv.detail("device add", kvp("name", d.Name), kvp("address", d.Address), kvp("vendor", d.Vendor), kvp("count", "1"))
	a.Out.Info("Device '" + d.Name + "' registered: " + d.Address + ", " + d.Vendor + ".")
	if lookup {
		inv.printNameHint(d, <-hint)
		inv.printVendor(d, vr, shown)
		inv.keepDetections(map[string]vendorRead{d.Address: vr})
	}
	inv.deviceAddReport(d, p, pin, offered)
	e, _ := after.Lookup(d.Name, devreg.ScopeFilter{})
	if e.Configured {
		inv.echo("  Scope: " + e.Scope + " (via prefix " + e.Prefix + ")")
	} else {
		inv.echo("  Scope: none yet; no scope's prefixes cover " + d.Address + " ('tacctl scope prefixes <scope> add <cidr>').")
	}
	if locCh != nil {
		inv.printLocation(d, loc, stored)
	}
	for _, n := range devreg.Open(after.NoticesFor(e)) {
		a.Out.Warn(n.Kind + ": " + n.Text)
	}
	inv.echo("")
	if !p.Has("--pull") {
		return nil
	}
	// --pull: the pull verb for this one device, as the caller; a device no
	// scope covers is not read (the pull would refuse it).
	if !e.Configured {
		inv.echo("Not pulled: no scope's prefixes cover " + d.Address + ". Add them with 'tacctl scope prefixes <scope> add <cidr>', then run 'tacctl device config pull " + d.Name + "'.")
		inv.echo("")
		return nil
	}
	return inv.deviceConfigPull([]string{d.Name})
}

// deviceAddPullCheck is the refusal of --pull that needs no device, made
// before anything is read: the caller's tier, the account the pull logs in
// as, and a vendor the pull reads when --vendor (or --no-lookup) leaves the
// device nothing to say; otherwise the vendor is checked once the device
// was read (deviceAddPullVendor), still before anything is registered.
func (inv *invocation) deviceAddPullCheck(p Parsed) error {
	if !p.Has("--pull") {
		return nil
	}
	if t, ok := inv.deviceConfigPermits("pull"); !ok {
		return inv.deniedUsage(reasonSuperuser, "--pull runs 'tacctl device config pull', which is not permitted for the "+string(t)+" tier.")
	}
	if _, err := inv.configLogin("device add --pull"); err != nil {
		return err
	}
	if p.Has("--vendor") || p.Has("--no-lookup") {
		return inv.deviceAddPullVendor(strings.ToLower(p.Value("--vendor")))
	}
	return nil
}

// deviceAddPullVendor is the refusal of --pull for a vendor the pull does not
// read.
func (inv *invocation) deviceAddPullVendor(vendor string) error {
	if !slices.Contains(sortedVendors(), vendor) {
		return inv.usageErr("--pull reads the configuration, which needs --vendor cisco, juniper or wti.")
	}
	return nil
}

// --- remove and rename -----------------------------------------------------------

func (inv *invocation) deviceRemove(args []string) error {
	p, err := inv.deviceParse("remove", args)
	if err != nil {
		return err
	}
	f, res, err := inv.deviceLoad()
	if err != nil {
		return err
	}
	var targets []string
	switch {
	case p.Has("--all") && len(p.Args) > 0:
		return inv.usageErr("--all takes no names.", "Usage: tacctl device remove <name>[,<name>...] | --all [--yes]")
	case p.Has("--all"):
		// The caller's devices: every one, or an engineer's own scopes'.
		for _, e := range res.Visible(inv.deviceFilter()) {
			if e.Source == devreg.SourceDevice {
				targets = append(targets, e.Name)
			}
		}
		if len(targets) == 0 {
			inv.app.Out.Info("The registry is empty.")
			return nil
		}
	case len(p.Args) == 0:
		return inv.usageErr("Usage: tacctl device remove <name>[,<name>...] | --all [--yes]")
	default:
		for _, a := range p.Args {
			for _, n := range strings.Split(a, ",") {
				if n == "" {
					continue
				}
				d, err := inv.deviceEditable(res, f, n)
				if err != nil {
					return err
				}
				if !slices.Contains(targets, d.Name) {
					targets = append(targets, d.Name)
				}
			}
		}
	}
	// A record without its device would silence an address nobody can find.
	var heldTargets, rel []string
	for _, n := range targets {
		if d := f.Find(n); d != nil && inv.isHeld(n, d.Address) {
			heldTargets = append(heldTargets, n)
			rel = append(rel, "tacctl breakglass release "+n)
		}
	}
	if len(heldTargets) > 0 {
		return inv.usageErr("break-glass is held on " + strings.Join(heldTargets, ", ") + ": release it first (" + strings.Join(rel, "; ") + "). Nothing was changed.")
	}
	a := inv.app
	a.Out.Warn(fmt.Sprintf("About to remove %d device(s) from the registry: %s.", len(targets), strings.Join(targets, ", ")))
	a.Out.Warn("Enrolled hosts, scopes and vendor tags are not touched.")
	if note := inv.deviceBlocksRemovalNote(targets); note != "" {
		a.Out.Warn(note)
	}
	if !p.Has("--yes") && !a.Prompter().ConfirmPrefix("  Confirm removal? [y/N]: ") {
		a.Out.Info("Aborted.")
		return nil
	}
	if _, err := inv.deviceWrite(func(f *devreg.File, _ *devreg.Resolver) error {
		for _, n := range targets {
			f.Remove(n)
		}
		return nil
	}); err != nil {
		return err
	}
	for _, n := range targets {
		inv.configCarry(n, "")
		inv.snmpDeviceCarry(n, "")
		inv.blocksDeviceCarry(n, "")
	}
	inv.app.Audit().Line(inv.auditPriority(), "device remove", audit.Wide("names", namesList(targets, 20)), kvp("count", strconv.Itoa(len(targets))), kvp("by", inv.sudoUser()))
	a.Out.Info(fmt.Sprintf("Removed %d device(s).", len(targets)))
	inv.echo("")
	return nil
}

func (inv *invocation) deviceRename(args []string) error {
	p, err := inv.deviceParse("rename", args)
	if err != nil {
		return err
	}
	if p.Has("--replace") {
		return inv.deviceReplace(p)
	}
	if p.Has("--yes") {
		return inv.usageErr(append([]string{"--yes goes with --replace: a rename asks no question."}, deviceUsageLines("rename")...)...)
	}
	f, res, err := inv.deviceLoad()
	if err != nil {
		return err
	}
	old, err := inv.deviceEditable(res, f, p.Args[0])
	if err != nil {
		return err
	}
	oldName, newName := old.Name, p.Args[1]
	if err := inv.renameDevice(oldName, newName, old.Address, p.Has("--allow-generic")); err != nil {
		return err
	}
	inv.app.Out.Info("Device '" + oldName + "' renamed to '" + newName + "'.")
	inv.app.Out.Info("The device's own host name is unchanged: tacctl does not plan it.")
	inv.echo("")
	return nil
}

// renameDevice renames the registry entry oldName (at address) to newName:
// the name rules, the names taken (devices and enrolled hosts) and the
// generic-name refusal unless allowGeneric, then the write and what follows
// the name (the pull record and sections, the SNMP credentials, the blocks,
// a break-glass hold, the staging address) and the D253 line, with extra keys
// after count=. It prints nothing on success; a refusal is printed as the write prints it.
// Nothing is written to the device.
func (inv *invocation) renameDevice(oldName, newName, address string, allowGeneric bool, extra ...audit.KV) error {
	if err := devreg.ValidateName(newName); err != nil {
		return err
	}
	keep := "tacctl device rename " + oldName + " " + newName + " --allow-generic"
	if _, err := inv.deviceWrite(func(f *devreg.File, r *devreg.Resolver) error {
		d := f.Find(oldName)
		if d == nil {
			return inv.usageErr("Device '" + oldName + "' not found.")
		}
		// Changing only the spelling of a name is a rename too.
		if !strings.EqualFold(oldName, newName) {
			if err := r.CheckName(newName, d.Vendor, allowGeneric, keep); err != nil {
				return err
			}
		} else if oldName == newName {
			return inv.usageErr("'" + oldName + "' already has that name.")
		}
		// A new name is lower case; changing only the spelling to lower case
		// is how an old name is fixed.
		if err := names.RequireLower(newName); err != nil {
			return err
		}
		d.Name = newName
		return nil
	}); err != nil {
		return err
	}
	inv.configCarry(oldName, newName)
	inv.snmpDeviceCarry(oldName, newName)
	inv.blocksDeviceCarry(oldName, newName)
	inv.holdCarry(oldName, newName, address)
	inv.stagingRenameDevice(oldName, newName)
	inv.detail("device rename", append([]audit.KV{kvp("from", oldName), kvp("to", newName), kvp("count", "1")}, extra...)...)
	return nil
}

// --- scalar setters ---------------------------------------------------------------

// deviceSetter is the getter/setter of one field: no value shows it, 'clear'
// unsets an optional one, anything else sets it.
func (inv *invocation) deviceSetter(field string) func([]string) error {
	return func(args []string) error {
		p, err := inv.deviceParse(field, args)
		if err != nil {
			return err
		}
		f, res, err := inv.deviceLoad()
		if err != nil {
			return err
		}
		applyReq := p.Has("--apply")
		switch {
		case applyReq && field == "location" && p.Has("--from-device"):
			return inv.usageErr("--apply goes with a value to set: --from-device stores what the device reports, so there is nothing to apply.")
		case applyReq && len(p.Args) == 1:
			return inv.usageErr("--apply goes with a value to set: tacctl device " + field + " <name> <value> --apply")
		}
		if field == "location" && (p.Has("--from-device") || p.Has("--yes")) {
			return inv.deviceLocationFromDevice(p, f, res)
		}
		if field == "vendor" && (p.Has("--from-device") || p.Has("--yes")) {
			return inv.deviceVendorFromDevice(p, f, res)
		}
		if len(p.Args) == 1 {
			e, err := inv.deviceFind(res, p.Args[0])
			if err != nil {
				return err
			}
			inv.echo(map[string]string{
				"address": dash(e.Address), "hostname": dash(e.Hostname), "vendor": e.Vendor,
				"port": strconv.Itoa(e.SSHPort()), "description": dash(e.Description), "location": dash(e.Location),
			}[field])
			return nil
		}
		d, err := inv.deviceEditable(res, f, p.Args[0])
		if err != nil {
			return err
		}
		name := d.Name
		value := strings.Join(p.Args[1:], " ")
		if field != "description" && field != "location" && len(p.Args) > 2 {
			return inv.usageErr("Usage: tacctl device " + field + " <name> [<value>|clear]")
		}
		clearing := value == "clear" || (field == "location" && value == "")
		set := func(d *devreg.Device) error { return setField(d, field, value, clearing) }
		// Validate before the snapshot, on a copy.
		probe := d.Clone()
		if err := set(&probe); err != nil {
			return err
		}
		// The hold is on the address the server sees: a held device that
		// moves takes the hold with it (D175).
		if field == "address" && probe.Address != d.Address && inv.isHeld(name, d.Address) {
			if applyReq {
				return inv.usageErr("--apply does not go with a held device: the device does not authenticate your login until the hold is released (tacctl breakglass release " + name + "). Nothing was changed.")
			}
			if err := inv.holdMove(f, res, d, probe.Address, p.Has("--yes")); err != nil {
				return err
			}
			// No configuration nudge: pull, plan and apply refuse a held
			// device, and the move's report says what to do next.
			return nil
		}
		// A configuration syntax setting is a Cisco setting: it goes with
		// the vendor, and the message says which one went.
		droppedSyntax := d.IOSSyntax != "" && probe.IOSSyntax == ""
		droppedNetconf := !d.Netconf.Empty() && probe.Netconf.Empty()
		changed := fieldValue(d, field) != fieldValue(&probe, field)
		if applyReq && changed {
			e, err := inv.deviceFind(res, name)
			if err != nil {
				return err
			}
			if err := inv.applyPreflight(e); err != nil {
				return err
			}
		}
		warnKeys := false
		if _, err := inv.deviceWrite(func(f *devreg.File, r *devreg.Resolver) error {
			live := f.Find(name)
			if live == nil {
				return inv.usageErr("Device '" + name + "' not found.")
			}
			if field == "address" && !clearing {
				a, _ := devreg.NormalizeAddress(value)
				if err := r.CheckAddress(a, name); err != nil {
					return err
				}
			}
			if err := set(live); err != nil {
				return err
			}
			if field == "address" {
				warnKeys = len(d.HostKeys) > 0 && live.Address != d.Address
				if live.Address != d.Address {
					live.HostKeys = nil
				}
			}
			return nil
		}); err != nil {
			return err
		}
		inv.detail("device set", kvp("name", name), kvp("field", field), kvp("from", setterText(d, field)), kvp("to", setterText(&probe, field)))
		verbText := "set to " + value
		if clearing {
			verbText = "cleared"
		}
		inv.app.Out.Info("Device '" + name + "' " + field + " " + verbText + ".")
		if warnKeys {
			inv.app.Out.Warn("The pinned host keys belonged to the old address and were dropped.")
		}
		if droppedSyntax {
			inv.app.Out.Warn("The configuration syntax setting (" + d.IOSSyntax + ") was removed: it is a Cisco setting.")
		}
		if droppedNetconf {
			inv.app.Out.Warn("The NETCONF service setting (" + d.Netconf.State + ") was removed: it is a Junos setting.")
		}
		return inv.afterSetter(name, field, changed, applyReq)
	}
}

// setterText is fieldValue as the audit line writes it: the ssh port that is
// not set is 22.
func setterText(d *devreg.Device, field string) string {
	v := fieldValue(d, field)
	if field == "port" && v == "0" {
		return "22"
	}
	return v
}

// fieldValue is the value a setter's field holds, to tell whether a set
// changed it.
func fieldValue(d *devreg.Device, field string) string {
	switch field {
	case "address":
		return d.Address
	case "hostname":
		return d.Hostname
	case "vendor":
		return d.Vendor
	case "port":
		return strconv.Itoa(d.Port)
	case "description":
		return d.Description
	case "location":
		return d.Location
	case "ios-syntax":
		return d.IOSSyntax
	}
	return ""
}

// afterSetter is what follows a setter that stored its value: --apply runs
// 'device config apply' for the device (the exit status is the apply's),
// otherwise a field that is rendered says, when the stored pull would now
// change, how to look at it. A set that changed nothing does neither.
func (inv *invocation) afterSetter(name, field string, changed, applyReq bool) error {
	switch {
	case !changed && applyReq:
		inv.app.Out.Info("Nothing changed, so nothing was applied.")
	case changed && applyReq:
		inv.app.Out.Info("Applying it to the device: tacctl device config apply " + name)
		return inv.deviceConfigApply([]string{name})
	case changed && rendersField(field):
		inv.configNudge(name)
	}
	return nil
}

func setField(d *devreg.Device, field, value string, clearing bool) error {
	switch field {
	case "address":
		if clearing {
			return fail1("The address is required; to drop the device: tacctl device remove " + d.Name)
		}
		a, err := devreg.NormalizeAddress(value)
		if err != nil {
			return err
		}
		d.Address = a
	case "hostname":
		d.Hostname = ""
		if !clearing {
			d.Hostname = value
			return devreg.ValidateHostname(value)
		}
	case "vendor":
		d.Vendor = devreg.VendorOther
		if !clearing {
			d.Vendor = strings.ToLower(value)
			if err := devreg.ValidateVendor(d.Vendor); err != nil {
				return err
			}
		}
		// The configuration syntax is a Cisco setting: a device that stops
		// being one does not keep it (the registry refuses the pair).
		if d.Vendor != "cisco" {
			d.IOSSyntax = ""
		}
		// And the NETCONF service setting is a Junos one.
		if d.Vendor != "juniper" {
			d.Netconf = devreg.Netconf{}
		}
	case "port":
		d.Port = 0
		if !clearing {
			n, err := devreg.ValidatePort(value)
			d.Port = n
			return err
		}
	case "description":
		d.Description = ""
		if !clearing {
			d.Description = value
			return devreg.ValidateNewDescription(value)
		}
	case "location":
		d.Location = ""
		if !clearing {
			d.Location = value
			return devreg.ValidateLocation(value)
		}
	}
	return nil
}

func fail1(msg string) error { return &ExitError{Code: 1, Err: errors.New(msg)} }

func (inv *invocation) deviceLegacySSH(args []string) error {
	p, err := inv.deviceParse("legacy-ssh", args)
	if err != nil {
		return err
	}
	f, res, err := inv.deviceLoad()
	if err != nil {
		return err
	}
	if len(p.Args) == 1 {
		e, err := inv.deviceFind(res, p.Args[0])
		if err != nil {
			return err
		}
		inv.echo(map[bool]string{true: "enabled", false: "disabled"}[e.LegacySSH])
		return nil
	}
	on := p.Args[1] == "enable"
	if !on && p.Args[1] != "disable" {
		return inv.usageErr("Usage: tacctl device legacy-ssh <name> [enable|disable]")
	}
	d, err := inv.deviceEditable(res, f, p.Args[0])
	if err != nil {
		return err
	}
	name := d.Name
	if _, err := inv.deviceWrite(func(f *devreg.File, _ *devreg.Resolver) error {
		f.Find(name).LegacySSH = on
		return nil
	}); err != nil {
		return err
	}
	inv.detail("device set", kvp("name", name), kvp("field", "legacy-ssh"), kvp("from", onOff(d.LegacySSH)), kvp("to", onOff(on)))
	inv.app.Out.Info("Device '" + name + "' legacy-ssh " + p.Args[1] + "d.")
	return nil
}

func (inv *invocation) deviceStaleDays(args []string) error {
	p, err := inv.deviceParse("stale-days", args)
	if err != nil {
		return err
	}
	f, _, err := inv.deviceLoad()
	if err != nil {
		return err
	}
	if len(p.Args) == 0 {
		inv.echo(strconv.Itoa(f.StaleDays))
		return nil
	}
	n, err := strconv.Atoi(p.Args[0])
	if err != nil || n < 1 || n > devreg.MaxStaleDays || strconv.Itoa(n) != p.Args[0] {
		return inv.usageErr("Invalid number of days '" + p.Args[0] + "': expected 1-" + strconv.Itoa(devreg.MaxStaleDays) + ".")
	}
	was := f.StaleDays
	if _, err := inv.deviceWrite(func(f *devreg.File, _ *devreg.Resolver) error { f.StaleDays = n; return nil }); err != nil {
		return err
	}
	inv.detail("device set", kvp("name", ""), kvp("field", "stale-days"), kvp("from", strconv.Itoa(was)), kvp("to", strconv.Itoa(n)))
	inv.app.Out.Info("Devices count as stale after " + p.Args[0] + " day(s) without a sighting.")
	return nil
}

// --- notices ---------------------------------------------------------------------

// noticeListForm reports whether the words after 'device notice' are its
// list form, 'list [<name>] [--all]' (D274): 'list' and at most one name.
// Three words are the ack|unack form, so a device named 'list' still takes
// it.
func noticeListForm(rest []string) bool {
	p, err := Parse(deviceSpecs["notice"], rest)
	if err != nil {
		var ac *ArgCountError
		if !errors.As(err, &ac) {
			return false
		}
	}
	return len(p.Args) >= 1 && len(p.Args) <= 2 && p.Args[0] == "list"
}

// deviceNotice is 'device notice list [<name>] [--all]' (a read, every
// tier) and 'device notice <name> ack|unack <kind>' (the superuser's: the
// gate sees 'device notice' only).
func (inv *invocation) deviceNotice(args []string) error {
	p, err := inv.deviceParse("notice", args)
	if err != nil {
		return err
	}
	if noticeListForm(args) {
		return inv.deviceNoticeList(p)
	}
	if len(p.Args) != 3 || p.Has("--all") {
		return inv.usageErr(deviceUsageLines("notice")...)
	}
	action, kind := p.Args[1], p.Args[2]
	if action != "ack" && action != "unack" {
		return inv.usageErr("Usage: tacctl device notice <name> ack|unack <kind>")
	}
	if inv.callerScopes().restricted {
		return inv.deniedUsage(reasonSuperuser, "Acknowledging or reopening a notice is the superuser's; every tier may read them: tacctl device notice list. Nothing was changed.")
	}
	f, res, err := inv.deviceLoad()
	if err != nil {
		return err
	}
	if kind == devreg.NoticeHostKeyChanged {
		return inv.usageErr("'" + kind + "' cannot be acknowledged: it stays until the host key is verified and pinned again.")
	}
	if !slices.Contains(devreg.AckableKinds, kind) {
		return inv.usageErr("Unknown notice kind '"+kind+"'.", "Kinds: "+strings.Join(devreg.AckableKinds, ", ")+".")
	}
	if e, ok := res.Lookup(p.Args[0], inv.deviceFilter()); ok && e.Source == devreg.SourceHost {
		return inv.hostNotice(e, action, kind)
	}
	d, err := inv.deviceEditable(res, f, p.Args[0])
	if err != nil {
		return err
	}
	name := d.Name
	had := slices.Contains(d.Ack, kind)
	if (action == "ack") == had {
		inv.app.Out.Info("Notice '" + kind + "' of '" + name + "' is " + map[bool]string{true: "already", false: "not"}[had] + " acknowledged.")
		return nil
	}
	if _, err := inv.deviceWrite(func(f *devreg.File, _ *devreg.Resolver) error {
		live := f.Find(name)
		if action == "ack" {
			live.Ack = append(live.Ack, kind)
		} else {
			live.Ack = slices.DeleteFunc(live.Ack, func(k string) bool { return k == kind })
		}
		return nil
	}); err != nil {
		return err
	}
	inv.detail("device set", kvp("name", name), kvp("field", "notice:"+kind), kvp("from", noticeState(had)), kvp("to", noticeState(action == "ack")))
	inv.app.Out.Info("Notice '" + kind + "' of '" + name + "' " + map[string]string{"ack": "acknowledged", "unack": "reopened"}[action] + ".")
	return nil
}

// noticeState is how a notice's acknowledgement reads in the audit line.
func noticeState(acked bool) string {
	if acked {
		return "acknowledged"
	}
	return "open"
}

// hostNotice acknowledges or reopens a notice of the enrolled host e: only
// the kinds an enrolled host may acknowledge (its other notices are
// cleared on the host).
func (inv *invocation) hostNotice(e devreg.Entry, action, kind string) error {
	if !slices.Contains(devreg.HostAckableKinds, kind) {
		return inv.usageErr("'"+e.Name+"' is an enrolled host; its '"+kind+"' notice is cleared on the host, not acknowledged.",
			"An enrolled host can acknowledge: "+strings.Join(devreg.HostAckableKinds, ", ")+".")
	}
	name := e.Name
	had := slices.Contains(e.Ack, kind)
	if (action == "ack") == had {
		inv.app.Out.Info("Notice '" + kind + "' of '" + name + "' is " + map[bool]string{true: "already", false: "not"}[had] + " acknowledged.")
		return nil
	}
	if action == "ack" && kind == devreg.NoticeAddressChanged && e.PrevAddress == "" {
		return inv.usageErr("'" + name + "' has no " + kind + " notice.")
	}
	if _, err := inv.deviceWrite(func(f *devreg.File, _ *devreg.Resolver) error {
		h := f.Host(name)
		if h == nil {
			return inv.usageErr("'" + name + "' has no " + kind + " notice.")
		}
		if action == "ack" {
			h.Ack = append(h.Ack, kind)
		} else {
			h.Ack = slices.DeleteFunc(h.Ack, func(k string) bool { return k == kind })
		}
		return nil
	}); err != nil {
		return err
	}
	inv.detail("device set", kvp("name", name), kvp("field", "notice:"+kind), kvp("from", noticeState(had)), kvp("to", noticeState(action == "ack")))
	inv.app.Out.Info("Notice '" + kind + "' of '" + name + "' " + map[string]string{"ack": "acknowledged", "unack": "reopened"}[action] + ".")
	return nil
}

// deviceNoticeList is 'device notice list [<name>] [--all]'.
func (inv *invocation) deviceNoticeList(p Parsed) error {
	_, res, err := inv.deviceLoad()
	if err != nil {
		return err
	}
	entries := res.Visible(inv.deviceFilter())
	if len(p.Args) == 2 {
		e, err := inv.deviceFind(res, p.Args[1])
		if err != nil {
			return err
		}
		entries = []devreg.Entry{e}
	}
	n := 0
	inv.echo("")
	for _, e := range entries {
		ns := res.NoticesFor(e)
		if !p.Has("--all") {
			ns = devreg.Open(ns)
		}
		for _, no := range ns {
			mark := ""
			if no.Acked {
				mark = " (acknowledged)"
			}
			inv.echo("  " + e.Name + "  " + no.Kind + mark + ": " + no.Text)
			n++
		}
	}
	if n == 0 && p.Has("--all") {
		inv.echo("  No notices.")
	} else if n == 0 {
		inv.echo("  No open notices.")
	}
	inv.echo("")
	return nil
}

// --- import and export -----------------------------------------------------------

func (inv *invocation) deviceImport(args []string) error {
	p, err := inv.deviceParse("import", args)
	if err != nil {
		return err
	}
	// sudoers lets an engineer's tacctl start with 'device import -' only;
	// this is the same rule where sudoers does not run (root's tacctl, the
	// tests).
	if inv.callerScopes().restricted && arg(args, 0) != "-" {
		return inv.deniedUsage(reasonSuperuser, "The engineer tier imports from standard input only: tacctl device import - [--check|--replace] < file")
	}
	var data []byte
	if p.Args[0] == "-" {
		data, err = io.ReadAll(inv.app.Stdin)
	} else {
		data, err = os.ReadFile(p.Args[0])
	}
	if err != nil {
		return inv.usageErr("Cannot read '" + p.Args[0] + "'.")
	}
	rows, err := devreg.ParseImport(data)
	if err != nil {
		return err
	}
	f, res, err := inv.deviceLoad()
	if err != nil {
		return err
	}
	var hostEntries []devreg.Entry
	for _, e := range res.All() {
		if e.Source == devreg.SourceHost {
			hostEntries = append(hostEntries, e)
		}
	}
	trial := f.Clone()
	plan, err := trial.Import(rows, p.Has("--replace"), p.Has("--allow-generic"), hostEntries)
	if err != nil {
		return err
	}
	// An import that removes a held device or moves it to another address
	// is refused, as 'remove' is: 'device address' moves a hold, an import
	// does not.
	for _, h := range inv.holds() {
		// A record holds the device only while the device is registered at
		// the record's address; an orphan is not the import's to refuse.
		if cur := f.Find(h.Device); cur == nil || !sameAddress(cur.Address, h.Address) {
			continue
		}
		if d := trial.Find(h.Device); d == nil || !sameAddress(d.Address, h.Address) {
			return inv.usageErr("break-glass is held on " + h.Device + ": an import neither removes it nor moves it to another address; move the hold with 'tacctl device address " + h.Device + " <address>', or release it first (tacctl breakglass release " + h.Device + "). Nothing was changed.")
		}
	}
	a := inv.app
	summary := fmt.Sprintf("%d added, %d updated, %d unchanged, %d removed.", len(plan.Added), len(plan.Updated), len(plan.Unchanged), len(plan.Removed))
	if p.Has("--check") {
		a.Out.Info("Check passed; nothing written. Would import: " + summary)
		inv.deviceImportMixedNote(plan.Mixed)
		return nil
	}
	if len(plan.Removed) > 0 {
		a.Out.Warn(fmt.Sprintf("--replace removes %d device(s) the file does not name: %s.", len(plan.Removed), strings.Join(plan.Removed, ", ")))
		if note := inv.deviceBlocksRemovalNote(plan.Removed); note != "" {
			a.Out.Warn(note)
		}
		if !p.Has("--yes") && !a.Prompter().ConfirmPrefix("  Confirm import? [y/N]: ") {
			a.Out.Info("Aborted.")
			return nil
		}
	}
	if _, err := inv.deviceWrite(func(f *devreg.File, r *devreg.Resolver) error {
		var hs []devreg.Entry
		for _, e := range r.All() {
			if e.Source == devreg.SourceHost {
				hs = append(hs, e)
			}
		}
		_, err := f.Import(rows, p.Has("--replace"), p.Has("--allow-generic"), hs)
		return err
	}); err != nil {
		return err
	}
	// A device the import removed takes its configuration record and its
	// SNMP credentials with it, as 'device remove' does.
	for _, n := range plan.Removed {
		inv.configCarry(n, "")
		inv.snmpDeviceCarry(n, "")
		inv.blocksDeviceCarry(n, "")
	}
	inv.detail("device import", kvp("source", p.Args[0]), kvp("added", strconv.Itoa(len(plan.Added))), kvp("updated", strconv.Itoa(len(plan.Updated))),
		kvp("removed", strconv.Itoa(len(plan.Removed))), kvp("count", strconv.Itoa(len(plan.Added)+len(plan.Updated)+len(plan.Removed))))
	a.Out.Info("Imported: " + summary)
	inv.deviceImportMixedNote(plan.Mixed)
	for _, n := range plan.Added {
		if devreg.IsGeneric(n, f.GenericNames) {
			a.Out.Warn("'" + n + "' is a generic name: 'tacctl device notice list'.")
		}
	}
	return nil
}

// deviceImportMixedNote is the one line an import says when the file has
// device names with upper case: they are loaded as they are (existing data),
// and 'config validate' lists them with the verb that renames each.
func (inv *invocation) deviceImportMixedNote(mixed []string) {
	if len(mixed) > 0 {
		inv.app.Out.Info(fmt.Sprintf("%d device name(s) have upper case and are loaded as they are; new names are lower case (tacctl config validate lists them).", len(mixed)))
	}
}

func (inv *invocation) deviceExport(args []string) error {
	p, err := inv.deviceParse("export", args)
	if err != nil {
		return err
	}
	if p.Has("--csv") && p.Has("--json") {
		return inv.usageErr("Give --csv or --json, not both.")
	}
	f, res, err := inv.deviceLoad()
	if err != nil {
		return err
	}
	vis := f.Clone()
	vis.Devices, vis.Hosts = nil, nil
	filter := inv.deviceFilter()
	var devs []devreg.Device
	for _, e := range res.Visible(filter) {
		if e.Source == devreg.SourceDevice {
			devs = append(devs, e.Device)
			d := e.Clone()
			vis.Devices = append(vis.Devices, &d)
		}
	}
	switch {
	case p.Has("--csv"):
		inv.write(string(devreg.CSV(devs)))
	case p.Has("--json"):
		b, err := devreg.JSON(devs)
		if err != nil {
			return err
		}
		inv.write(string(b))
	default:
		b, err := vis.Text()
		if err != nil {
			return err
		}
		inv.write(string(b))
	}
	return nil
}

// --- names for completion and for 'host enroll' ------------------------------------

// deviceRegistryNames are the registry's device names the caller may see
// (the 'devices' completion kind adds the enrolled hosts').
func deviceRegistryNames(inv *invocation, f scopeFilter) []string {
	file, err := devreg.Load(inv.app.Paths.DevicesFile)
	if err != nil {
		return nil
	}
	var out []string
	if !f.restricted {
		for _, d := range file.Devices {
			out = append(out, d.Name)
		}
		return out
	}
	m, err := inv.model()
	if err != nil {
		return nil
	}
	res := devreg.NewResolver(file, nil, m)
	for _, e := range res.Visible(devreg.ScopeFilter{Restricted: true, Scopes: f.scopes}) {
		out = append(out, e.Name)
	}
	return out
}

// hostNameCheck is what 'host enroll' asks before it takes a name: the
// registry's namespace and its generic-name rule (devreg.CheckHostName).
func (inv *invocation) hostNameCheck(name string, enrolled bool) error {
	f, err := devreg.Load(inv.app.Paths.DevicesFile)
	if err != nil {
		return err
	}
	return devreg.CheckHostName(f, name, enrolled)
}
