package devconf

import (
	"slices"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devices"
)

const (
	appliedFilter = "set firewall family inet filter edge-in term allow-mgmt from source-prefix-list mgmt-hosts\n" +
		"set firewall family inet filter edge-in term allow-mgmt then accept\n"
	appliedPort = "set interfaces me0 unit 0 family inet address 192.0.2.10/24\n"
)

// Where a filter sees packets: the units that apply it, alone or beside
// others, the places of a filter that refers to it at any depth (a circle of
// references ends), and the groups that name it. A unit of another family only
// has the name.
func TestAppliedAtFollowsListsAndNestedFilters(t *testing.T) {
	rendering := fwRendering(t, fwBlock)
	unit := "set interfaces lo0 unit 0 family inet filter "
	for _, c := range []struct{ name, device, want string }{
		{"alone", unit + "input edge-in\n", "lo0 unit 0 family inet input (alone)"},
		{"an input-list", unit + "input-list other\n" + unit + "input-list edge-in\n", "lo0 unit 0 family inet input"},
		{"nested twice, in a circle", "set firewall family inet filter o1 term t filter edge-in\nset firewall filter o2 term t filter o1\n" +
			"set firewall family inet filter o1 term u filter o2\n" + unit + "output o2\n", "lo0 unit 0 family inet output, nested in the filter o2"},
		{"nested in a filter beside others", "set firewall family inet filter o1 term t filter edge-in\n" + unit + "input-list o1\n" + unit + "input-list o3\n",
			"lo0 unit 0 family inet input, nested in the filter o1"},
		{"nested and applied nowhere", "set firewall family inet filter o1 term t filter edge-in\n", ""},
		{"another family", "set interfaces lo0 unit 0 family inet6 filter input edge-in\n", ""},
		{"a group", "set groups g1 interfaces lo0 unit 0 family inet filter input edge-in\n",
			"a statement tacctl does not read as an application ('groups g1 ...')"},
		// counted all the same: activating the unit is one word away
		{"a deactivated unit", unit + "input edge-in\ndeactivate interfaces lo0 unit 0\n", "lo0 unit 0 family inet input (alone)"},
		{"a deactivated application", unit + "input edge-in\ndeactivate " + strings.TrimPrefix(unit, "set ") + "input edge-in\n", ""},
	} {
		r := fwExtract(t, appliedFilter+appliedPort+c.device, rendering).FWRefs
		var got []string
		for _, at := range r.applied("inet", "edge-in") {
			s := at.Where()
			if at.Alone() {
				s += " (alone)"
			}
			got = append(got, s)
		}
		if strings.Join(got, "; ") != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// What a read says of its login and of the device's ports, the policers there
// are, and the lists looked for; the older form is the same filter.
func TestFirewallRefsRecordWhatTheReadShows(t *testing.T) {
	rendering := fwRendering(t, fwBlock+
		"set firewall family inet filter edge-in term more from source-prefix-list more-hosts\nset firewall family inet filter edge-in term more then accept\n"+
		"insert firewall family inet filter edge-in term more before term deny-rest\n")
	device := strings.ReplaceAll(appliedFilter, "firewall family inet filter", "firewall filter") +
		"set firewall policer small if-exceeding bandwidth-limit 1m\nset policy-options prefix-list more-hosts 192.0.2.9/32\n" +
		"set system services ssh port 2222\nset system services netconf ssh port 8300\nset system services ftp port 2100\n"
	got := fwExtract(t, device, rendering)
	r := got.FWRefs
	if !slices.Contains(r.Unseen, HierarchyInterfaces) || !slices.Equal(r.LoginPorts, []int{2222, 8300}) {
		t.Errorf("reading %+v", r.Reading)
	}
	if !slices.Equal(r.Policers, []string{"small"}) || !slices.Contains(r.ListNames, "more-hosts") || !slices.Contains(r.ListNames, "mgmt-hosts") ||
		!slices.Contains(r.Lists, "set policy-options prefix-list more-hosts 192.0.2.9/32") {
		t.Errorf("policers %q, list names %q, lists %q", r.Policers, r.ListNames, r.Lists)
	}
	if ls := got.Sections[SectionFirewall].Lines; len(ls) != 2 || !strings.HasPrefix(ls[0], "set firewall filter edge-in ") {
		t.Errorf("the older form: %q", ls)
	}
	r = fwExtract(t, device+appliedPort+"deactivate system services ssh\n", rendering).FWRefs
	if len(r.Unseen) != 0 || !slices.Equal(r.LoginPorts, []int{8300}) {
		t.Errorf("reading %+v", r.Reading)
	}
	told, err := ExtractWith("junos", poDevice+device, Options{Expected: []devices.Section{rendering}, Unseen: []string{HierarchyFirewall}})
	if err != nil || !slices.Contains(told.FWRefs.Unseen, HierarchyFirewall) {
		t.Errorf("the caller's word of the login is not in the record: %v %+v", err, told.FWRefs)
	}
}
