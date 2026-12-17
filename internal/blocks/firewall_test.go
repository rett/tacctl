package blocks

import (
	"strings"
	"testing"
)

// realistic is the block of a scope that lets two lists of sources in: terms by
// protocol and port, established traffic, a catch-all, in a filter of each
// family. The names are the examples of the documentation, not a rule.
const firewallRealistic = `# the edge filter
set firewall family inet filter edge-in term allow-mgmt from source-prefix-list mgmt-hosts
set firewall family inet filter edge-in term allow-mgmt from protocol tcp
set firewall family inet filter edge-in term allow-mgmt from destination-port ssh
set firewall family inet filter edge-in term allow-mgmt then accept
insert firewall family inet filter edge-in term allow-mgmt before term deny-rest

set firewall family inet filter edge-in term allow-snmp from source-prefix-list snmp-pollers
set firewall family inet filter edge-in term allow-snmp from protocol udp
set firewall family inet filter edge-in term allow-snmp from destination-port snmp
set firewall family inet filter edge-in term allow-snmp then count snmp-in
set firewall family inet filter edge-in term allow-snmp then accept
insert firewall family inet filter edge-in term allow-snmp after term allow-mgmt

set firewall family inet filter edge-in term established from protocol tcp
set firewall family inet filter edge-in term established from tcp-established
set firewall family inet filter edge-in term established then accept
insert firewall family inet filter edge-in term established after term allow-snmp

set firewall family inet filter edge-in term deny-rest then discard

set firewall family inet6 filter edge-in6 term allow-mgmt from source-address 2001:db8:10::/48
set firewall family inet6 filter edge-in6 term allow-mgmt from next-header tcp
set firewall family inet6 filter edge-in6 term allow-mgmt from source-address 2001:db8:10:ff::/64 except
set firewall family inet6 filter edge-in6 term allow-mgmt then accept
insert firewall family inet6 filter edge-in6 term allow-mgmt before term deny-rest
set firewall family inet6 filter edge-in6 term deny-rest then reject
`

func TestParseFirewallRealisticBlock(t *testing.T) {
	b, fs := ParseFirewall(firewallRealistic)
	if len(fs) != 0 {
		t.Fatalf("findings: %s", findingTexts(fs))
	}
	if got := strings.Join(b.FilterNames(), ","); got != "edge-in,edge-in6" {
		t.Errorf("filters = %q", got)
	}
	f := b.Filter("inet", "edge-in")
	if f == nil || len(f.Terms) != 4 {
		t.Fatalf("filter edge-in = %+v", f)
	}
	order, bad := FirewallOrder(f)
	if bad != "" || strings.Join(order, ",") != "allow-mgmt,allow-snmp,established,deny-rest" {
		t.Errorf("order = %v (%s)", order, bad)
	}
	st := FirewallStatements(b)
	want := "set firewall family inet filter edge-in term allow-mgmt from source-prefix-list mgmt-hosts"
	if st[0] != want {
		t.Errorf("first statement = %q", st[0])
	}
	if !strings.Contains(strings.Join(st, "\n"), "term allow-snmp then count snmp-in\nset firewall family inet filter edge-in term allow-snmp then accept") {
		t.Errorf("statements:\n%s", strings.Join(st, "\n"))
	}
	if ins := FirewallInserts(b); len(ins) != 4 || ins[0].Text() != "insert firewall family inet filter edge-in term allow-mgmt before term deny-rest" {
		t.Errorf("inserts = %v", ins)
	}
	// the canonical text reads back as the same block
	b2, fs := ParseFirewall(b.String(false))
	if len(fs) != 0 || b2.String(false) != b.String(false) {
		t.Errorf("round trip: %s\n%s\n---\n%s", findingTexts(fs), b.String(false), b2.String(false))
	}
}

func TestParseFirewallRefuses(t *testing.T) {
	const pre = "set firewall family inet filter F term T "
	cases := []struct{ line, want string }{
		{"set interfaces lo0 unit 0 family inet filter input F", "never attaches or detaches"},
		{"set firewall family inet filter F interface-specific", "takes 'term <name> ...'"},
		{"absent firewall family inet filter F term T from protocol tcp", "not taken yet"},
		{"set firewall family ethernet-switching filter F term T then accept", "takes inet and inet6"},
		{"set firewall filter F term T then accept", "(word 3)"},
		{pre + "from protocol 6", "is the number of tcp"},
		{pre + "from destination-port 22", "is the number of ssh"},
		{pre + "from destination-port 514", ""},
		{pre + "from destination-port syslog", "together with"},
		{pre + "from destination-port 70000", "is not a name"},
		{pre + "from destination-port 2000-1000", "range"},
		{pre + "from next-header tcp", "states a protocol with protocol"},
		{"set firewall family inet6 filter F term T from protocol tcp", "states a protocol with next-header"},
		{pre + "from source-address 192.0.2.0/24 except extra", "takes one prefix"},
		{pre + "from source-address 198.51.100.7", "needs a prefix length"},
		{pre + "from source-address 0.0.0.0/0", "matches every address"},
		{pre + "from source-address 192.0.2.1/24", "host bits"},
		{pre + "from source-address 2001:db8::/32", "not of the family inet"},
		{"set firewall family inet6 filter F term T from address 192.0.2.0/24", "not of the family inet6"},
		{pre + "from icmp-type echo-request", "is not one this block takes"},
		{pre + "from protocol tcp except", "-except"},
		{pre + "from destination-port [ ssh https ]", "bracket"},
		{pre + "from source-prefix-list \"mgmt hosts\"", "quote"},
		{pre + "from tcp-established now", "takes no value"},
		{pre + "then loss-priority high", "is not one this block takes"},
		{pre + "then count", "counter"},
		{pre + "then next", "is not one this block takes"},
		{pre + "then accept\n" + pre + "then discard", "two terminating actions"},
		{pre + "then count a\n" + pre + "then count b", "has two count actions, 'count a' (line 1) and 'count b': a term holds one"},
		{pre + "then policer a\n" + pre + "then log\n" + pre + "then policer b", "has two policer actions, 'policer a' (line 1)"},
		{pre + "when accept", "'from <match>' or 'then <action>'"},
		{"insert firewall family inet filter F term T before term T", "itself"},
		{"insert firewall family inet filter F term T beside term U", "before|after term"},
		{"set firewall family inet filter F term T then accept\ninsert firewall family inet filter F term T before term U\ninsert firewall family inet filter F term T after term U", "has a position already"},
		{"delete firewall family inet filter F term T from protocol tcp", "a filter or a term"},
		{"set policy-options prefix-list x 192.0.2.0/24", "only 'set firewall"},
		{"set firewall family inet filter " + strings.Repeat("a", 65) + " term T then accept", "is not a name"},
		{"set firewall family inet filter <name> term T then accept", "placeholder"},
		{"replace firewall family inet filter F term T then accept", "'set', 'insert' and 'delete'"},
	}
	for _, c := range cases {
		_, fs := ParseFirewall(c.line + "\n")
		got := findingTexts(fs)
		if c.want == "" {
			// 514 is a name for several: refused as a number too
			if !HasErrors(fs) {
				t.Errorf("%q: not refused", c.line)
			}
			continue
		}
		if !HasErrors(fs) || !strings.Contains(got, c.want) {
			t.Errorf("%q: want error containing %q, got %q", c.line, c.want, got)
		}
	}
}

func TestParseFirewallAcceptsTheTable(t *testing.T) {
	var lines []string
	pre := "set firewall family inet filter F term T "
	for _, m := range []string{
		"source-address 192.0.2.0/24", "destination-address 198.51.100.7/32 except", "address 203.0.113.0/24",
		"source-prefix-list a-list", "destination-prefix-list a-list except", "prefix-list b.list",
		"protocol icmp", "protocol-except tcp", "protocol 253",
		"port ssh", "source-port 1024-65535", "destination-port https", "destination-port-except 8080", "source-port-except domain",
		"tcp-established", "tcp-initial",
	} {
		lines = append(lines, pre+"from "+m)
	}
	for _, a := range []string{"accept", "count c1", "log", "syslog", "policer p1"} {
		lines = append(lines, pre+"then "+a)
	}
	lines = append(lines, "set firewall family inet6 filter G term T from next-header icmp6", "set firewall family inet6 filter G term T from next-header-except tcp",
		"set firewall family inet6 filter G term T then next term")
	b, fs := ParseFirewall(strings.Join(lines, "\n") + "\n")
	if HasErrors(fs) {
		t.Fatalf("findings: %s", findingTexts(fs))
	}
	if n := len(FirewallStatements(b)); n != len(lines) {
		t.Errorf("statements = %d, want %d", n, len(lines))
	}
}

func TestFirewallNotesAndChecks(t *testing.T) {
	// a term with no insert, a term with no action, an insert of a term the
	// block states nothing for, a position round a circle, a reference to a
	// term the block does not state
	text := `set firewall family inet filter F term a from protocol tcp
set firewall family inet filter F term b then accept
insert firewall family inet filter F term b before term c
set firewall family inet filter F term c then accept
insert firewall family inet filter F term c before term b
insert firewall family inet filter F term d before term a
set firewall family inet filter F term e then accept
insert firewall family inet filter F term e after term elsewhere
`
	_, fs := LintFirewall(text, LayerScope)
	got := findingTexts(fs)
	for _, w := range []string{
		"term a of filter F has no insert line",
		"term a of filter F states no action",
		"go round",
		"term d of filter F is placed and states no match or action",
		"term elsewhere, which this block does not state",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in\n%s", w, got)
		}
	}
	if !HasErrors(fs) {
		t.Errorf("expected errors")
	}
}

func TestFirewallDeleteLinesAndLayers(t *testing.T) {
	scope, fs := ParseFirewall(`set firewall family inet filter F term a from protocol tcp
set firewall family inet filter F term a then accept
insert firewall family inet filter F term a before term z
set firewall family inet filter F term b from source-prefix-list one
set firewall family inet filter F term b then discard
set firewall family inet filter G term c then accept
`)
	if len(fs) != 0 {
		t.Fatalf("scope: %s", findingTexts(fs))
	}
	dev, fs := ParseFirewall(`delete firewall family inet filter G
delete firewall family inet filter F term b
set firewall family inet filter F term a from destination-port ssh
set firewall family inet filter F term a then discard
set firewall family inet filter F term a then count n
set firewall family inet filter F term e then accept
insert firewall family inet filter F term e after term a
`)
	if len(fs) != 0 {
		t.Fatalf("device: %s", findingTexts(fs))
	}
	r := ResolveFirewall(nil, scope, dev)
	got := strings.Join(FirewallStatements(r), "\n")
	want := `set firewall family inet filter F term a from protocol tcp
set firewall family inet filter F term a from destination-port ssh
set firewall family inet filter F term a then discard
set firewall family inet filter F term a then count n
set firewall family inet filter F term e then accept`
	if got != want {
		t.Errorf("resolved:\n%s\nwant\n%s", got, want)
	}
	if r.Filter("inet", "G") != nil || r.Filter("inet", "F").Term("b") != nil {
		t.Errorf("the deleted filter or term is still there")
	}
	if p := r.Filter("inet", "F").Term("a").Pos; p == nil || p.Ref != "z" {
		t.Errorf("term a keeps the scope's position: %+v", p)
	}
	if p := r.Filter("inet", "F").Term("e").Pos; p == nil || p.Before || p.Ref != "a" {
		t.Errorf("term e position: %+v", p)
	}
	// the delete lines of both layers are kept, the less specific first
	if len(r.NotManaged) != 2 {
		t.Errorf("not managed = %v", r.NotManaged)
	}
}

// A counter and a policer are one each in a term, so the device's replace the
// scope's; log and syslog are added.
func TestFirewallLayersReplaceTheCounterAndThePolicer(t *testing.T) {
	const pre = "set firewall family inet filter F term a then "
	scope, fs := ParseFirewall(pre + "count one\n" + pre + "policer slow\n" + pre + "log\n" + pre + "accept\n")
	if len(fs) != 0 {
		t.Fatalf("scope: %s", findingTexts(fs))
	}
	dev, fs := ParseFirewall(pre + "count two\n" + pre + "syslog\n")
	if len(fs) != 0 {
		t.Fatalf("device: %s", findingTexts(fs))
	}
	got := strings.Join(FirewallStatements(ResolveFirewall(nil, scope, dev)), "\n")
	want := pre + "policer slow\n" + pre + "log\n" + pre + "accept\n" + pre + "count two\n" + pre + "syslog"
	if got != want {
		t.Errorf("resolved:\n%s\nwant\n%s", got, want)
	}
	if n := len(scope.Filter("inet", "F").Term("a").Then); n != 4 {
		t.Errorf("the scope's block was changed: %d actions", n)
	}
}

func TestFirewallDeleteContradictions(t *testing.T) {
	text := "set firewall family inet filter F term a then accept\ndelete firewall family inet filter F term a\n"
	if _, fs := LintFirewall(text, LayerScope); !HasErrors(fs) || !strings.Contains(findingTexts(fs), "un-manages it") {
		t.Errorf("scope: %s", findingTexts(fs))
	}
	text = "set firewall family inet filter F term a then accept\ndelete firewall family inet filter F\n"
	if _, fs := LintFirewall(text, LayerScope); !HasErrors(fs) {
		t.Errorf("a scope that states and deletes a filter is an error")
	}
	if _, fs := LintFirewall(text, LayerDevice); HasErrors(fs) {
		t.Errorf("a device may: %s", findingTexts(fs))
	}
}

func TestFirewallBlockIsKnownForJunosOnly(t *testing.T) {
	if !KnownFor(VendorJuniper, BlockFirewall) || KnownFor(VendorCisco, BlockFirewall) {
		t.Fatalf("the firewall block is a Junos block")
	}
	if err := ValidateBlockFor(VendorCisco, BlockFirewall); err == nil {
		t.Errorf("a Cisco scope has no firewall block")
	}
	d, fs, err := LintFor(VendorJuniper, BlockFirewall, "set firewall family inet filter F term T then accept\n", LayerScope)
	if err != nil || HasErrors(fs) || len(StatementsOf(d)) != 1 {
		t.Errorf("LintFor: %v %v", err, fs)
	}
}

func TestFirewallTemplateReadsBackClean(t *testing.T) {
	tpl := Template(BlockFirewall, LayerScope)
	var live []string
	for _, l := range strings.Split(tpl, "\n") {
		if strings.HasPrefix(l, "# set ") || strings.HasPrefix(l, "# insert ") {
			live = append(live, strings.TrimPrefix(l, "# "))
		}
	}
	if len(live) == 0 {
		t.Fatalf("the template has no example")
	}
	b, fs := LintFirewall(strings.Join(live, "\n")+"\n", LayerScope)
	if HasErrors(fs) {
		t.Fatalf("the example of the template: %s", findingTexts(fs))
	}
	if b.Empty() {
		t.Errorf("empty")
	}
}

// A block is Junos-only data: it holds no mgmt filter name, no interface and no
// list name with a meaning, whatever it is called.
func TestFirewallNamesAreFree(t *testing.T) {
	for _, n := range []string{"MGMT-ACL", "manager-ip", "Deny", "a.b_c-1"} {
		text := "set firewall family inet filter " + n + " term " + n + " from source-prefix-list " + n + "\nset firewall family inet filter " + n + " term " + n + " then accept\n"
		if _, fs := LintFirewall(text, LayerScope); HasErrors(fs) {
			t.Errorf("%s: %s", n, findingTexts(fs))
		}
	}
}
