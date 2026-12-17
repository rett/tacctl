package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// planBoxCommunityClient is a Junos box whose scope has an SNMP community in
// its snmp block and whose device holds the community but not its client: the
// only change of the plan is the client line, which holds a community string,
// so the kept copy of its back-out would be empty.
func planBoxCommunityClient(t *testing.T) *pullBox {
	t.Helper()
	b := newPullBox(t)
	b.devices([3]string{"lab-j", "192.168.1.20", "juniper"})
	b.sb.blk("set snmp community example-ro authorization read-only\nset snmp community example-ro clients 192.0.2.0/24\n", "lab", "juniper", "set", "snmp", "-", "--yes")
	b.sb.expect(0, "", "")
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(b.expected("lab-j")), "\n") {
		if !strings.HasPrefix(l, "set snmp community example-ro clients ") {
			lines = append(lines, l)
		}
	}
	text := strings.Join(lines, "\n") + "\n"
	b.serve("juniper", text)
	b.servePlain(text)
	return b
}

// keptFiles lists what is under the device config store, as one text, so that
// a test can look for a secret in every stored file.
func keptFiles(t *testing.T, b *pullBox) string {
	t.Helper()
	var all strings.Builder
	root := b.sb.path("var-lib", "device-config")
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return err
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		all.WriteString("== " + p + "\n" + string(data) + "\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return all.String()
}

// A plan whose only change is a client of an SNMP community has a back-out
// (delete snmp community <string> clients ...), and the kept copy of it would
// be empty, because every line of it holds the community string: nothing is
// kept (no secret is stored), and the note says that, not that there is
// nothing to undo the plan with.
func TestPlanCommunityClientNoteSaysTheBackoutIsNotKept(t *testing.T) {
	b := planBoxCommunityClient(t)
	if out := b.run("device", "config", "pull", "lab-j"); b.sb.code != 0 {
		t.Fatalf("pull: %d\n%s", b.sb.code, out)
	}
	out := b.run("device", "config", "plan", "lab-j")
	if b.sb.code != 0 || !strings.Contains(out, "PASTE FROM HERE: lab-j") || !strings.Contains(out, "set snmp community example-ro clients 192.0.2.0/24") {
		t.Fatalf("plan: %d\n%s", b.sb.code, out)
	}
	errText := b.sb.stderr()
	if !strings.Contains(errText, "lab-j: the back-out of this plan is not kept: its lines hold a secret and tacctl stores none. "+
		"Print it before the next pull: tacctl device config plan lab-j --backout") {
		t.Errorf("the note:\n%s", errText)
	}
	for _, bad := range []string{"nothing tacctl can type", "could not be kept"} {
		if strings.Contains(errText, bad) || strings.Contains(out, bad) {
			t.Errorf("the output says %q:\n%s\n%s", bad, errText, out)
		}
	}
	// the plan's own text does not promise a kept back-out either
	flat := unwrapPlan(out)
	if strings.Contains(flat, "tacctl keeps this plan's back-out") || !strings.Contains(flat, "so tacctl does not keep this back-out: type that command before the next pull") {
		t.Errorf("the undo sentence of the plan:\n%s", out)
	}
	// nothing is kept, and no secret is in any stored file
	if _, err := os.Stat(b.sb.path("var-lib", "device-config", "lab-j.backout")); err == nil {
		t.Errorf("a back-out was kept")
	}
	if files := keptFiles(t, b); strings.Contains(files, "example-ro") {
		t.Errorf("the community string is in a stored file:\n%s", files)
	}
	// the back-out exists: --backout prints it from the plan, before the next pull
	bo := b.run("device", "config", "plan", "lab-j", "--backout")
	if b.sb.code != 0 || !strings.Contains(bo, "BACK-OUT FROM HERE: lab-j") || !strings.Contains(bo, "delete snmp community ") ||
		!strings.Contains(bo, " clients 192.0.2.0/24\n") {
		t.Errorf("--backout: %d\n%s", b.sb.code, bo)
	}
}

// With a back-out of an earlier pull kept, a plan whose back-out is not kept
// removes it and says so: --backout prints the kept one before it works one
// out, and would print the earlier plan's for this one.
func TestPlanCommunityClientRemovesTheBackoutOfAnEarlierPull(t *testing.T) {
	b := planBoxCommunityClient(t)
	// an earlier plan, from a pull of the device without its authentication
	// order: its back-out has lines without a secret and is kept
	exp := b.expected("lab-j")
	var earlier []string
	for _, l := range strings.Split(strings.TrimSpace(exp), "\n") {
		if !strings.HasPrefix(l, "set snmp community example-ro clients ") && !strings.HasPrefix(l, "set system authentication-order") {
			earlier = append(earlier, l)
		}
	}
	text := strings.Join(earlier, "\n") + "\n"
	b.serve("juniper", text)
	b.servePlain(text)
	b.run("device", "config", "pull", "lab-j")
	b.run("device", "config", "plan", "lab-j")
	kept := b.sb.path("var-lib", "device-config", "lab-j.backout")
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("no kept back-out for the earlier plan: %v", err)
	}
	// the paste is made, and the next pull shows the community without its client
	later := strings.Replace(exp, "set snmp community example-ro clients 192.0.2.0/24\n", "", 1)
	b.serve("juniper", later)
	b.servePlain(later)
	b.run("device", "config", "pull", "lab-j")
	out := b.run("device", "config", "plan", "lab-j")
	if b.sb.code != 0 || !strings.Contains(out, "set snmp community example-ro clients 192.0.2.0/24") {
		t.Fatalf("plan: %d\n%s", b.sb.code, out)
	}
	if _, err := os.Stat(kept); err == nil {
		t.Errorf("the back-out of the earlier pull is still kept")
	}
	if !strings.Contains(unwrapPlan(out), "WARNING: this plan has a back-out that is not kept (its lines hold a secret) and removes the kept back-out of the plan from the pull of ") {
		t.Errorf("no word of the removed back-out:\n%s", out)
	}
	bo := b.run("device", "config", "plan", "lab-j", "--backout")
	if strings.Contains(bo, "This back-out undoes the plan") || !strings.Contains(bo, "delete snmp community ") {
		t.Errorf("--backout:\n%s", bo)
	}
	if files := keptFiles(t, b); strings.Contains(files, "example-ro") {
		t.Errorf("the community string is in a stored file:\n%s", files)
	}
}

// leaksBlankCommunity reports where a text holds the community string
// "example ro" or a part of it: the whole, a quoted half, or a word of it on
// its own (as the device prints a quoted string with a blank: in double quotes).
func leaksBlankCommunity(text string) string {
	for _, bad := range []string{"example ro", `"example`, `ro"`} {
		if strings.Contains(text, bad) {
			return bad
		}
	}
	for _, f := range strings.Fields(text) {
		if f == "example" || f == "ro" {
			return f
		}
	}
	return ""
}

// outsideRegions is a plan's text without the lines a person pastes (the
// region and the back-out region hold the statements as the device takes
// them, and say so in their first comment): what is left is what is read.
func outsideRegions(text string) string {
	var keep []string
	in := false
	for _, l := range strings.Split(text, "\n") {
		switch {
		case strings.Contains(l, "PASTE FROM HERE") || strings.Contains(l, "BACK-OUT FROM HERE"):
			in = true
		case strings.Contains(l, "PASTE TO HERE") || strings.Contains(l, "BACK-OUT TO HERE"):
			in = false
		case !in:
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

// A community string that holds a blank is printed by the device in double
// quotes and is a secret like any other: the plan types it where it must (the
// region is the one place that holds it, and the report says so), and the
// report, the notes, the diff, the show, the JSON and every file under the
// store show no part of it, the kept back-out included (its lines that hold the
// string are not kept).
func TestPlanQuotedCommunityWithABlankIsNeverShownOrKept(t *testing.T) {
	b := newPullBox(t)
	b.devices([3]string{"lab-j", "192.168.1.20", "juniper"})
	b.sb.blk("set snmp community \"example ro\" authorization read-only\nset snmp community \"example ro\" clients 192.0.2.0/24\n", "lab", "juniper", "set", "snmp", "-", "--yes")
	b.sb.expect(0, "", "")
	exp := b.expected("lab-j")
	if !strings.Contains(exp, `"example ro"`) {
		t.Fatalf("the rendering does not hold the quoted string:\n%s", exp)
	}
	// the device holds the community without the client, and lacks the
	// authentication order (a change whose back-out holds no secret)
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(exp), "\n") {
		if !strings.HasPrefix(l, `set snmp community "example ro" clients `) && !strings.HasPrefix(l, "set system authentication-order") {
			lines = append(lines, l)
		}
	}
	text := strings.Join(lines, "\n") + "\n"
	b.serve("juniper", text)
	b.servePlain(text)
	b.mustRun("device", "config", "pull", "lab-j")

	out := b.run("device", "config", "plan", "lab-j")
	stderr := b.sb.stderr()
	if b.sb.code != 0 || !strings.Contains(out, "PASTE FROM HERE: lab-j") {
		t.Fatalf("plan: %d\n%s\n%s", b.sb.code, out, stderr)
	}
	// the region types the string as the device needs it, and nowhere else
	if !strings.Contains(out, `set snmp community "example ro" clients 192.0.2.0/24`) || !strings.Contains(out, "set snmp community <secret:1> clients 192.0.2.0/24") {
		t.Errorf("the region does not hold the line, or the report not its mark:\n%s", out)
	}
	texts := map[string]string{"plan": outsideRegions(out), "plan stderr": stderr}
	bo := b.run("device", "config", "plan", "lab-j", "--backout")
	texts["diff"] = b.run("device", "config", "diff", "lab-j")
	texts["list"] = b.run("device", "config", "list")
	for name, got := range texts {
		if bad := leaksBlankCommunity(got); bad != "" {
			t.Errorf("%s shows %q:\n%s", name, bad, got)
		}
	}
	// the kept back-out is the plan's as it printed it: the line that holds the
	// string is a comment that says to type it with its own value
	if !strings.Contains(bo, "# type yourself, with its own value: delete snmp community <secret:1> clients 192.0.2.0/24") {
		t.Errorf("the back-out does not hold the community's line as a mark:\n%s", bo)
	}
	if bad := leaksBlankCommunity(bo); bad != "" {
		t.Errorf("the back-out shows %q:\n%s", bad, bo)
	}
	// the kept back-out holds the lines without a string only: no part of the
	// string, and no line that names the community
	if _, err := os.Stat(b.sb.path("var-lib", "device-config", "lab-j.backout")); err != nil {
		t.Errorf("no kept back-out (the authentication order is undone by it): %v", err)
	}
	files := keptFiles(t, b)
	if bad := leaksBlankCommunity(files); bad != "" {
		t.Errorf("a stored file shows %q:\n%s", bad, files)
	}
	if strings.Contains(files, "delete snmp community") && !strings.Contains(files, "type yourself, with its own value: delete snmp community <secret:1> ") {
		t.Errorf("the kept back-out holds a line of the community that is no mark:\n%s", files)
	}
	// the JSON of the plan holds the lines without the string altogether
	js := b.run("device", "config", "plan", "lab-j", "--json")
	if bad := leaksBlankCommunity(strings.NewReplacer(`\"`, `"`, ",", " ", "[", " ", "]", " ", "{", " ", "}", " ", ":", " ").Replace(js)); bad != "" {
		t.Errorf("the JSON shows %q:\n%s", bad, js)
	}
}
