package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devices"
)

// What an apply says of the statements the guards held back, through the real
// command: the device's line, the reason once per filter or list, the counts
// of the summary, the JSON.

// ownConfig adds statements to what the fake device runs.
func (b *applyBox) ownConfig(text string) {
	b.t.Helper()
	path := filepath.Join(b.dir, "config.set")
	cur, err := os.ReadFile(path)
	if err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(path, append(cur, []byte(text)...), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

// block stores a device block of the scope: kind is the section's name.
func (b *applyBox) block(kind, text string) {
	b.t.Helper()
	b.sb.blk("", "lab", "juniper", "set", kind, "--file", b.sb.blockFile(kind+".txt", text), "--yes")
	b.sb.expect(0, "", "")
}

// protectRE is a login-accepting filter on lo0: the management list accepts
// every address (the login's too), the rest is discarded.
const protectRE = "set policy-options prefix-list mgmt-hosts 0.0.0.0/0\n" +
	"set firewall family inet filter protect-re term allow from source-prefix-list mgmt-hosts\n" +
	"set firewall family inet filter protect-re term allow then accept\n" +
	"set firewall family inet filter protect-re term rest then discard\n" +
	"set interfaces lo0 unit 0 family inet filter input protect-re\n"

// A block whose only change would cut the login off types nothing, and the
// device's line says what was held back and why, once, with the statements
// named: not "no change".
func TestApplyOfAHeldBackFilterSaysSo(t *testing.T) {
	b := newApplyBox(t)
	b.register("example-sw1")
	b.ownConfig(protectRE)
	b.block("firewall", "set firewall family inet filter protect-re term block then discard\n"+
		"insert firewall family inet filter protect-re term block before term allow\n")
	before := b.committed()
	code, out, errs := b.apply("example-sw1", "--section", "firewall", "--check")
	if code != 0 {
		t.Errorf("a held-back change is no failure of the run (exit %d)\n%s\n%s", code, out, errs)
	}
	for _, w := range []string{
		"example-sw1  no change; held back, not typed: the firewall filter protect-re (inet): ",
		"could be cut off",
		"term block then discard",
		"before term allow",
		"1 no change, 1 with changes held back",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q\n%s", w, out)
		}
	}
	// two statements, one reason
	if n := strings.Count(out, "could be cut off"); n != 1 {
		t.Errorf("the reason is said %d times, not once\n%s", n, out)
	}
	if strings.Contains(out, "(firewall:") || b.committed() != before {
		t.Errorf("something was typed or changed\n%s", out)
	}
	code, out, _ = b.apply("example-sw1", "--section", "firewall", "--check", "--json")
	if code != 0 || !strings.Contains(out, `"held_back":[{"subject":"the firewall filter protect-re (inet)"`) || !strings.Contains(out, `"held_back":1`) {
		t.Errorf("json: exit %d\n%s", code, out)
	}
}

// One filter held back and another changed: the line says both, the check and
// the real apply alike, and only what was not held back reaches the device.
func TestApplyOfAMixedBlockSaysWhatWasHeldAndTypesTheRest(t *testing.T) {
	b := newApplyBox(t)
	b.register("example-sw1")
	b.ownConfig(protectRE + "set firewall family inet filter scratch term a then accept\n")
	b.block("firewall", "set firewall family inet filter protect-re term block then discard\n"+
		"insert firewall family inet filter protect-re term block before term allow\n"+
		"set firewall family inet filter scratch term z then discard\n"+
		"insert firewall family inet filter scratch term z before term a\n")
	code, out, errs := b.apply("example-sw1", "--section", "firewall", "--check")
	if code != 0 || !strings.Contains(out, "checked: ") || !strings.Contains(out, "(firewall: 1 set, 0 delete, 1 insert)") ||
		!strings.Contains(out, "held back, not typed: the firewall filter protect-re (inet): ") || strings.Contains(heldPart(out), "scratch") ||
		!strings.Contains(out, "1 checked, 1 with changes held back") {
		t.Errorf("check: exit %d\n%s\n%s", code, out, errs)
	}
	b.sb.cfgRun("", []string{"device", "config", "shapes", "seed", "example-sw1", "--yes"}, nil, "SUDO_USER=alice")
	if b.sb.code != 0 {
		t.Fatalf("seed: %d %s", b.sb.code, b.sb.err.String())
	}
	code, out, errs = b.apply("example-sw1", "--section", "firewall", "--confirmed", "--yes")
	if code != 0 || !strings.Contains(out, "held back, not typed: the firewall filter protect-re (inet): ") ||
		!strings.Contains(out, "1 applied, 1 with changes held back") {
		t.Errorf("apply: exit %d\n%s\n%s", code, out, errs)
	}
	got := b.committed()
	if !strings.Contains(got, "filter scratch term z") || strings.Contains(got, "term block") {
		t.Errorf("the rest was not typed, or the held term was:\n%s", got)
	}
}

// heldPart is the held-back words of an output: what follows "held back".
func heldPart(out string) string {
	_, after, _ := strings.Cut(out, "held back, not typed: ")
	return after
}

// An entry added to a list that a discarding term reads is held back with the
// list named and the entry shown.
func TestApplyOfAHeldBackAdditionNamesTheList(t *testing.T) {
	b := newApplyBox(t)
	b.register("example-sw1")
	b.ownConfig("set policy-options prefix-list bad 203.0.113.0/24\n" +
		"set firewall family inet filter edge-in term d from source-prefix-list bad\n" +
		"set firewall family inet filter edge-in term d then discard\n" +
		"set firewall family inet filter edge-in term allow then accept\n" +
		"set interfaces lo0 unit 0 family inet filter input edge-in\n")
	b.block("policy-options", "set policy-options prefix-list bad 127.0.0.1/32\n")
	code, out, errs := b.apply("example-sw1", "--section", "policy-options", "--check")
	if code != 0 || !strings.Contains(out, "example-sw1  no change; held back, not typed: the prefix list bad: ") ||
		!strings.Contains(out, "'set policy-options prefix-list bad 127.0.0.1/32'") || !strings.Contains(out, "1 no change, 1 with changes held back") {
		t.Errorf("exit %d\n%s\n%s", code, out, errs)
	}
}

// The fake device holds one counter in a term, as Junos is documented to: the
// apply replaces the device's and says so, and a second check has nothing to do.
func TestApplyReplacesTheCounterOfATerm(t *testing.T) {
	b := newApplyBox(t)
	b.register("example-sw1")
	b.ownConfig("set firewall family inet filter scratch term a then count old\nset firewall family inet filter scratch term a then accept\n")
	b.block("firewall", "set firewall family inet filter scratch term a then count new\n")
	if code, out, errs := b.apply("example-sw1", "--section", "firewall", "--check"); code != 0 || !strings.Contains(out, "(firewall: 1 set, 0 delete)") {
		t.Fatalf("check: exit %d\n%s\n%s", code, out, errs)
	}
	b.sb.cfgRun("", []string{"device", "config", "shapes", "seed", "example-sw1", "--yes"}, nil, "SUDO_USER=alice")
	if code, out, errs := b.apply("example-sw1", "--section", "firewall", "--confirmed", "--yes"); code != 0 {
		t.Fatalf("apply: exit %d\n%s\n%s", code, out, errs)
	}
	if got := b.committed(); !strings.Contains(got, "then count new") || strings.Contains(got, "count old") {
		t.Errorf("the device:\n%s", got)
	}
	if code, out, _ := b.apply("example-sw1", "--section", "firewall", "--check"); code != 0 || !strings.Contains(out, "example-sw1  no change") {
		t.Errorf("again: exit %d\n%s", code, out)
	}
}

// A device with nothing held back says nothing of it, in the line, the
// summary and the JSON.
func TestApplyWithNothingHeldBackSaysNothingOfIt(t *testing.T) {
	b := newApplyBox(t)
	b.register("example-sw1")
	b.ownConfig(protectRE)
	b.block("firewall", "set firewall family inet filter protect-re term icmp from protocol icmp\n"+
		"set firewall family inet filter protect-re term icmp then accept\n"+
		"insert firewall family inet filter protect-re term icmp before term rest\n")
	code, out, errs := b.apply("example-sw1", "--section", "firewall", "--check")
	if code != 0 || strings.Contains(out, "held back") {
		t.Errorf("exit %d\n%s\n%s", code, out, errs)
	}
	_, out, _ = b.apply("example-sw1", "--section", "firewall", "--check", "--json")
	if strings.Contains(out, `"held_back":[`) || !strings.Contains(out, `"held_back":0`) {
		t.Errorf("json:\n%s", out)
	}
}

// The planner is given every field of what the read extracted: a field a new
// release adds to devconf.Extracted reaches the plan of an apply with no
// line to add (the firewall block was left out of every apply once, for the
// want of one).
func TestPlanReadCarriesEveryFieldOfTheExtractedRead(t *testing.T) {
	var ext devconf.Extracted
	v := reflect.ValueOf(&ext).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		switch f.Kind() {
		case reflect.String:
			f.SetString("x")
		case reflect.Bool:
			f.SetBool(true)
		case reflect.Pointer:
			f.Set(reflect.New(f.Type().Elem()))
			if f.Elem().Kind() == reflect.Bool {
				f.Elem().SetBool(true)
			}
		case reflect.Slice:
			f.Set(reflect.MakeSlice(f.Type(), 1, 1))
		case reflect.Map:
			f.Set(reflect.MakeMap(f.Type()))
		default:
			t.Fatalf("field %s: a kind this test does not fill (%s): teach it", v.Type().Field(i).Name, f.Kind())
		}
		if f.IsZero() {
			t.Fatalf("field %s was not filled", v.Type().Field(i).Name)
		}
	}
	stored := map[string]devices.Section{"firewall": {Name: "firewall"}}
	cur := currentOf(ext, "junos", stored)
	c := reflect.ValueOf(cur)
	for i := 0; i < v.NumField(); i++ {
		name := v.Type().Field(i).Name
		switch name {
		case "Vendor":
			if cur.Vendor != "junos" {
				t.Errorf("Vendor is the family: %q", cur.Vendor)
			}
		case "Sections":
			if len(cur.Sections) != 1 || cur.Sections["firewall"].Name != "firewall" {
				t.Errorf("Sections are the stored form: %v", cur.Sections)
			}
		default:
			if !reflect.DeepEqual(c.Field(i).Interface(), v.Field(i).Interface()) {
				t.Errorf("the planner is not given the read's %s", name)
			}
		}
	}
}

// A client an add line states that the guard holds back is said by the line, the
// summary and the JSON, as a removal is, with the reason and no community
// string: not a bare "no change".
func TestApplyOfAHeldBackClientSaysSo(t *testing.T) {
	const client = "clients 192.0.2.60/32"
	for _, c := range []struct{ name, own, why string }{
		{"a community with no client", "set snmp community held-ro-secret authorization read-only\n", "community with no client"},
		{"a client list", "set snmp client-list pollers 192.0.2.1/32\nset snmp community held-ro-secret client-list-name pollers\n", "community that uses a client list"},
		{"the other flag", "set snmp community held-ro-secret " + client + " restrict\nset snmp community held-ro-secret clients 192.0.2.61/32\n", "client the device holds with another flag"},
	} {
		b := newApplyBox(t)
		b.register("example-sw1")
		b.ownConfig(c.own)
		b.block("snmp", "add snmp community held-ro-secret "+client+"\n")
		code, out, errs := b.apply("example-sw1", "--section", "snmp", "--check")
		if code != 0 || !strings.Contains(out, "example-sw1  no change; held back, not typed: the SNMP clients: "+c.why) ||
			!strings.Contains(out, "'set snmp community <secret:1> "+client) || !strings.Contains(out, "1 no change, 1 with changes held back") {
			t.Errorf("%s: exit %d\n%s\n%s", c.name, code, out, errs)
		}
		code, js, _ := b.apply("example-sw1", "--section", "snmp", "--check", "--json")
		if code != 0 || !strings.Contains(js, `"held_back":[{"subject":"the SNMP clients","why":"`+c.why) || !strings.Contains(js, `"held_back":1`) {
			t.Errorf("%s: json: exit %d\n%s", c.name, code, js)
		}
		if strings.Contains(out+errs+js, "held-ro-secret") {
			t.Errorf("%s: the community string is shown\n%s\n%s\n%s", c.name, out, errs, js)
		}
	}
}
