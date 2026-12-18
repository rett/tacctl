package fakedev

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const baseSet = `# a capture header comment
set system host-name sw-lab-1
set system login class eng permissions view
set system login user alice class super-user
set system login user alice uid 2001
set system tacplus-server 192.0.2.10 secret "$9$abc"
set system authentication-order tacplus
set system authentication-order password
set snmp community public authorization read-only
set firewall family inet filter MGMT term a from source-address 192.0.2.0/24
set firewall family inet filter MGMT term a then accept
set firewall family inet filter MGMT term b then discard
`

var promptRE = regexp.MustCompile(`\S+@\S+[>#%] $`)

// jclient is a minimal interactive ssh client for the model's tests.
type jclient struct {
	t    *testing.T
	conn *ssh.Client
	sess *ssh.Session
	in   io.WriteCloser
	out  io.Reader
	all  string
}

func dialJunos(t *testing.T, srv *Server, user, pw string) (*ssh.Client, error) {
	t.Helper()
	return ssh.Dial("tcp", srv.Addr(), &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
}

// shell logs in and reads up to the first prompt, returning that text too.
func shell(t *testing.T, srv *Server, user, pw string) (*jclient, string) {
	t.Helper()
	conn, err := dialJunos(t, srv, user, pw)
	if err != nil {
		t.Fatalf("login %s: %v", user, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	sess, err := conn.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := sess.StdinPipe()
	out, _ := sess.StdoutPipe()
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	c := &jclient{t: t, conn: conn, sess: sess, in: in, out: out}
	return c, c.read()
}

// read reads until a prompt ends the text; it fails the test after a few
// seconds without one.
func (c *jclient) read() string {
	c.t.Helper()
	done := make(chan string, 1)
	go func() {
		var got []byte
		b := make([]byte, 4096)
		for {
			n, err := c.out.Read(b)
			got = append(got, b[:n]...)
			if promptRE.Match(bytes.ReplaceAll(got, []byte("\r"), nil)) || err != nil {
				done <- string(got)
				return
			}
		}
	}()
	select {
	case s := <-done:
		s = strings.ReplaceAll(s, "\r", "")
		c.all += s
		return s
	case <-time.After(5 * time.Second):
		c.t.Fatal("no prompt")
		return ""
	}
}

// send types a command and returns what it printed, the echo and the
// prompt block dropped; the prompt that followed is in c.prompt().
func (c *jclient) send(cmd string) string {
	c.t.Helper()
	if _, err := io.WriteString(c.in, cmd+"\n"); err != nil {
		c.t.Fatal(err)
	}
	return c.strip(cmd, c.read())
}

func (c *jclient) strip(cmd, raw string) string {
	lines := strings.Split(raw, "\n")
	// the echo (with its trailing space)
	if len(lines) > 0 && strings.TrimSpace(lines[0]) == cmd {
		lines = lines[1:]
	}
	// the prompt, the [edit] / {master} lines, a pending commit's banner and
	// the blank before them
	for len(lines) > 0 {
		l := lines[len(lines)-1]
		if l == "" || promptRE.MatchString(l) || strings.HasPrefix(l, "{") || strings.HasPrefix(l, "[edit") || strings.HasPrefix(l, "# commit confirmed will be rolled back in ") {
			lines = lines[:len(lines)-1]
			continue
		}
		break
	}
	// "{master:0}[edit]" collapses into one line handled above
	return strings.Join(lines, "\n")
}

func (c *jclient) lastPrompt() string {
	ls := strings.Split(c.all, "\n")
	return ls[len(ls)-1]
}

func newJunos(t *testing.T, files map[string]string, opts ...Option) (*Server, string, *FakeClock) {
	t.Helper()
	dir := t.TempDir()
	if _, ok := files["config.set"]; !ok {
		files["config.set"] = baseSet
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	clk := NewFakeClock(time.Date(2026, 10, 12, 2, 0, 0, 0, time.UTC))
	opts = append([]Option{WithClock(clk)}, opts...)
	srv := New(dir, opts...)
	t.Cleanup(srv.Stop)
	return srv, dir, clk
}

func execOut(t *testing.T, srv *Server, user, pw, cmd string) (string, error) {
	t.Helper()
	conn, err := dialJunos(t, srv, user, pw)
	if err != nil {
		t.Fatalf("login %s: %v", user, err)
	}
	defer func() { _ = conn.Close() }()
	s, err := conn.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.Output(cmd)
	return string(out), err
}

func mustContain(t *testing.T, what, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("%s lacks %q:\n%s", what, w, got)
		}
	}
}

func TestJunosPromptAndModes(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{})
	c, first := shell(t, srv, DefaultUser, DefaultPassword)
	if first != "\n{master:0}\ngotest@sw-lab-1> " {
		t.Errorf("first prompt %q", first)
	}
	raw := ""
	if _, err := io.WriteString(c.in, "configure\n"); err != nil {
		t.Fatal(err)
	}
	raw = c.read()
	if raw != "configure \nEntering configuration mode\n\n{master:0}[edit]\ngotest@sw-lab-1# " {
		t.Errorf("configure: %q", raw)
	}
	c.send("edit system login")
	if !strings.HasSuffix(c.lastPrompt(), "gotest@sw-lab-1# ") {
		t.Errorf("prompt %q", c.lastPrompt())
	}
	if !strings.Contains(c.all, "{master:0}[edit system login]\n") {
		t.Errorf("no nested edit line:\n%s", c.all)
	}
	c.send("top")
	if _, err := io.WriteString(c.in, "exit\n"); err != nil {
		t.Fatal(err)
	}
	raw = c.read()
	if raw != "exit \nExiting configuration mode\n\n{master:0}\ngotest@sw-lab-1> " {
		t.Errorf("exit: %q", raw)
	}
}

func TestJunosSwitchOffAndPlainEcho(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{"switch": "off\n", "echo.plain": ""})
	c, first := shell(t, srv, DefaultUser, DefaultPassword)
	if first != "\ngotest@sw-lab-1> " {
		t.Errorf("first prompt %q", first)
	}
	if _, err := io.WriteString(c.in, "show cli authorization\n"); err != nil {
		t.Fatal(err)
	}
	raw := c.read()
	if !strings.HasPrefix(raw, "show cli authorization\n") {
		t.Errorf("echo: %q", raw)
	}
}

// an empty line echoes as nothing, not as a lone space: the prompt is
// simply reprinted, as on a device
func TestJunosEmptyLineEchoesNothing(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	if _, err := io.WriteString(c.in, "configure\n"); err != nil {
		t.Fatal(err)
	}
	c.read()
	if _, err := io.WriteString(c.in, "\n"); err != nil {
		t.Fatal(err)
	}
	raw := c.read()
	if raw != "\n{master:0}[edit]\ngotest@sw-lab-1# " {
		t.Errorf("empty line: %q", raw)
	}
}

func TestJunosConfirmedCommitExpiresOnTheClock(t *testing.T) {
	srv, dir, clk := newJunos(t, map[string]string{})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	if out := c.send("set system login idle-timeout 30"); out != "" {
		t.Errorf("set printed %q", out)
	}
	c.send("set system tacplus-server 192.0.2.10 secret plaintext-secret")
	c.send("delete snmp community public")
	cmp := c.send("show | compare")
	mustContain(t, "compare", cmp,
		"[edit system login]\n+   idle-timeout 30;\n",
		"[edit system tacplus-server 192.0.2.10]\n",
		"-   secret \"$9$abc\"; ## SECRET-DATA\n",
		"+   secret \"$9$", "[edit]\n-   snmp {\n-       community public {\n-           authorization read-only;\n-       }\n-   }\n")
	if strings.Contains(cmp, "plaintext-secret") {
		t.Errorf("the compare shows the secret:\n%s", cmp)
	}
	if got := c.send("commit check"); got != "configuration check succeeds" {
		t.Errorf("commit check: %q", got)
	}
	if strings.Contains(srv.Committed(), "idle-timeout") {
		t.Error("a commit check committed")
	}
	// the captured answer (lab L1), then the banner before the location line
	if _, err := io.WriteString(c.in, `commit confirmed 2 comment "tacctl apply x"`+"\n"); err != nil {
		t.Fatal(err)
	}
	if raw := c.read(); !strings.HasSuffix(raw, "\nconfiguration check succeeds\ncommit confirmed will be automatically rolled back in 2 minutes unless confirmed\ncommit complete\n\n# commit confirmed will be rolled back in 2 minutes\n{master:0}[edit]\ngotest@sw-lab-1# ") {
		t.Errorf("commit confirmed: %q", raw)
	}
	if !strings.Contains(srv.Committed(), "set system login idle-timeout 30\n") {
		t.Error("not committed")
	}
	until, ok := srv.PendingUntil()
	if !ok || !until.Equal(clk.Now().Add(2*time.Minute)) {
		t.Errorf("pending until %v %v", until, ok)
	}
	// the history, over an exec channel of another connection
	h, err := execOut(t, srv, DefaultUser, DefaultPassword, "show system commit")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "0   2026-10-12 02:00:00 UTC by gotest via cli commit confirmed, rollback in 2mins\n    tacctl apply x\n    rollback pending\n1   ") {
		t.Errorf("history:\n%s", h)
	}
	// the banner stands before every prompt of every session, the minutes
	// left rounded up, 'minute' for one
	other, first := shell(t, srv, DefaultUser, DefaultPassword)
	if first != "\n# commit confirmed will be rolled back in 2 minutes\n{master:0}\ngotest@sw-lab-1> " {
		t.Errorf("another session's prompt: %q", first)
	}
	clk.Advance(61 * time.Second)
	if _, err := io.WriteString(other.in, "\n"); err != nil {
		t.Fatal(err)
	}
	if raw := other.read(); raw != "\n# commit confirmed will be rolled back in 1 minute\n{master:0}\ngotest@sw-lab-1> " {
		t.Errorf("one minute left: %q", raw)
	}
	// the session is closed: the timer is not
	c.send("exit")
	_ = c.conn.Close()
	clk.Advance(58 * time.Second)
	if _, ok := srv.PendingUntil(); !ok {
		t.Fatal("rolled back early")
	}
	clk.Advance(2 * time.Second)
	if _, ok := srv.PendingUntil(); ok {
		t.Fatal("still pending after the window")
	}
	if got := srv.Committed(); got != parseSetText(baseSet).setText() {
		t.Errorf("not rolled back:\n%s", got)
	}
	hist := srv.History()
	if len(hist) != 3 || hist[0].User != "root" || hist[0].Via != "other" || hist[1].RollbackIn != 2 {
		t.Errorf("history %+v", hist)
	}
	// the expiry ended the banner
	if _, err := io.WriteString(other.in, "\n"); err != nil {
		t.Fatal(err)
	}
	if raw := other.read(); raw != "\n{master:0}\ngotest@sw-lab-1> " {
		t.Errorf("after the expiry: %q", raw)
	}
	b, err := os.ReadFile(filepath.Join(dir, "committed.set"))
	if err != nil || string(b) != srv.Committed() {
		t.Errorf("committed.set %q %v", b, err)
	}
	// the landed compare after the expiry: rollback 1 against the committed
	// configuration undoes the change
	out, err := execOut(t, srv, DefaultUser, DefaultPassword, "show configuration | compare rollback 1 | no-more")
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, "rollback compare", out, "[edit system login]\n-   idle-timeout 30;\n", "[edit]\n+   snmp {\n")
}

func TestJunosCommitConfirms(t *testing.T) {
	srv, _, clk := newJunos(t, map[string]string{})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	c.send("commit confirmed 5")
	if got := c.send(`commit comment "confirm"`); got != "configuration check succeeds\ncommit complete" {
		t.Errorf("commit: %q", got)
	}
	if strings.Contains(c.all[strings.LastIndex(c.all, "commit complete"):], "# commit confirmed") {
		t.Errorf("the banner outlived the confirm: %q", c.all)
	}
	if _, ok := srv.PendingUntil(); ok {
		t.Error("still pending")
	}
	h := srv.History()
	if h[0].Comment != "confirm" || h[0].RollbackIn != 0 || h[1].RollbackIn != 5 {
		t.Errorf("history %+v", h)
	}
	clk.Advance(time.Hour)
	if !strings.Contains(srv.Committed(), "idle-timeout 30") {
		t.Error("rolled back after the confirm")
	}
}

func TestJunosCommitCheckConfirmsAPendingCommit(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure")
	c.send("set system login idle-timeout 30")
	c.send("commit confirmed 5")
	other, _ := shell(t, srv, DefaultUser, DefaultPassword)
	other.send("configure")
	n := len(srv.History())
	if _, err := io.WriteString(other.in, "commit check\n"); err != nil {
		t.Fatal(err)
	}
	// the answer and no banner after it: the check confirmed
	if raw := other.read(); raw != "commit check \nconfiguration check succeeds\n\n{master:0}[edit]\ngotest@sw-lab-1# " {
		t.Errorf("commit check: %q", raw)
	}
	if _, ok := srv.PendingUntil(); ok {
		t.Error("a stranger's commit check did not confirm (lab L2)")
	}
	// The check leaves no history entry (lab L2; this test expected one
	// before the spike): entry 0 is still the confirmed commit with its
	// label, which is therefore no pending marker.
	if h := srv.History(); len(h) != n || h[0].RollbackIn != 5 {
		t.Errorf("history %+v", h)
	}
	if got := c.send("show | compare"); got != "" {
		t.Errorf("compare: %q", got)
	}
	if strings.Contains(c.all[strings.LastIndex(c.all, "show | compare"):], "# commit confirmed") {
		t.Errorf("the banner outlived the check: %q", c.all)
	}
}

func TestJunosExclusiveKeepsAStrangersCommitCheckOut(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	c.send("commit confirmed 5")
	other, _ := shell(t, srv, DefaultUser, DefaultPassword)
	// a shared configure enters under the lock and lists the holder (lab
	// L1; before the spike the fake refused it), and its commit check is
	// refused
	got := other.send("configure")
	mustContain(t, "configure under the lock", got, "Entering configuration mode\nUsers currently editing the configuration:\n  gotest terminal pts/", "      exclusive {master:0}[edit]")
	if got := other.send("commit check"); !strings.HasPrefix(got, "error: configuration database locked by:") {
		t.Errorf("commit check under the lock: %q", got)
	}
	if _, ok := srv.PendingUntil(); !ok {
		t.Error("the pending commit was confirmed by a session the lock keeps out")
	}
}

func TestJunosRollbackCancelsAPendingCommit(t *testing.T) {
	srv, _, clk := newJunos(t, map[string]string{})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	c.send("commit confirmed 5")
	if _, err := io.WriteString(c.in, "rollback 1\n"); err != nil {
		t.Fatal(err)
	}
	// the captured answer: the banner stays until the commit (lab L1)
	if raw := c.read(); raw != "rollback 1 \nload complete\n\n# commit confirmed will be rolled back in 5 minutes\n{master:0}[edit]\ngotest@sw-lab-1# " {
		t.Errorf("rollback 1: %q", raw)
	}
	if cmp := c.send("show | compare"); cmp != "[edit system login]\n-   idle-timeout 30;" {
		t.Errorf("compare after rollback 1:\n%s", cmp)
	}
	if _, err := io.WriteString(c.in, `commit comment "cancel"`+"\n"); err != nil {
		t.Fatal(err)
	}
	if raw := c.read(); raw != "commit comment \"cancel\" \nconfiguration check succeeds\ncommit complete\n\n{master:0}[edit]\ngotest@sw-lab-1# " {
		t.Errorf("cancel: %q", raw)
	}
	if h := srv.History(); h[0].Comment != "cancel" || h[0].RollbackIn != 0 {
		t.Errorf("the cancel is not a normal entry: %+v", h[0])
	}
	if _, ok := srv.PendingUntil(); ok {
		t.Error("still pending after rollback 1 and commit")
	}
	if strings.Contains(srv.Committed(), "idle-timeout") {
		t.Error("the change is still there")
	}
	clk.Advance(time.Hour)
	c.send("rollback 0")
	if got := c.send("show | compare"); got != "" {
		t.Errorf("compare after rollback 0: %q", got)
	}
}

func TestJunosExclusiveLockAndDirtyShared(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{})
	a, _ := shell(t, srv, DefaultUser, DefaultPassword)
	if got := a.send("configure exclusive"); got != "warning: uncommitted changes will be discarded on exit\nEntering configuration mode" {
		t.Errorf("configure exclusive: %q", got)
	}
	if srv.ExclusiveHolder() != DefaultUser {
		t.Errorf("holder %q", srv.ExclusiveHolder())
	}
	b, _ := shell(t, srv, DefaultUser, DefaultPassword)
	if _, err := io.WriteString(b.in, "configure exclusive\n"); err != nil {
		t.Fatal(err)
	}
	// the captured refusal (lab L1): the holder's line and its mode line,
	// and the session stays in operational mode
	raw := b.read()
	if !regexp.MustCompile(`^configure exclusive \nerror: configuration database locked by:\n  gotest terminal pts/\d+ \(pid \d+\) on since 2026-10-12 02:00:00 UTC\n      exclusive \{master:0\}\[edit\]\n\n\{master:0\}\ngotest@sw-lab-1> $`).MatchString(raw) {
		t.Errorf("second exclusive: %q", raw)
	}
	// a private session enters with a warning, and cannot commit
	if got := b.send("configure private"); !strings.HasPrefix(got, "warning: changes cannot be committed while 'configure exclusive' is active\nEntering configuration mode\n") {
		t.Errorf("private under the lock: %q", got)
	}
	if got := b.send("commit"); !strings.HasPrefix(got, "error: configuration database locked by:") {
		t.Errorf("a private commit under the lock: %q", got)
	}
	b.send("exit")
	a.send("set system login idle-timeout 30")
	a.send("exit")
	if srv.ExclusiveHolder() != "" {
		t.Error("the lock outlived exit")
	}
	if strings.Contains(srv.Candidate(), "idle-timeout") {
		t.Error("the exclusive session's staged change survived exit")
	}
	// a shared session's staged change dirties the candidate
	b.send("configure")
	b.send("set system login idle-timeout 30")
	a2, _ := shell(t, srv, DefaultUser, DefaultPassword)
	if got := a2.send("configure exclusive"); got != "error: configuration database modified" {
		t.Errorf("exclusive over staged: %q", got)
	}
	got := a2.send("configure")
	mustContain(t, "users", got, "Users currently editing the configuration:", "[edit]")
	a2.send("show | compare")
	if got := a2.send("show | compare"); !strings.Contains(got, "idle-timeout 30") {
		t.Errorf("the shared candidate is shared: %q", got)
	}
	a2.send("exit")
	// closing the session that staged it does not discard a shared candidate
	if !strings.Contains(srv.Candidate(), "idle-timeout 30") {
		t.Error("the shared candidate went with the session")
	}
}

// The 'rescue' knob ends 'show system commit' with the rescue line.
func TestJunosRescueKnob(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{"rescue": ""})
	h, err := execOut(t, srv, DefaultUser, DefaultPassword, "show system commit")
	if err != nil {
		t.Fatal(err)
	}
	ls := strings.Split(strings.TrimRight(h, "\r\n"), "\n")
	if last := ls[len(ls)-1]; !strings.HasPrefix(last, "rescue  ") || !strings.HasSuffix(last, " by root via cli") {
		t.Errorf("history:\n%s", h)
	}
}

func TestJunosKnobHeldByAndDirtyShared(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{
		"exclusive.held-by": "carol\n",
		"dirty.shared":      "user dave\nset system login idle-timeout 5\n",
	})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	got := c.send("configure exclusive")
	mustContain(t, "held-by", got, "locked by:", "carol")
	if srv.ExclusiveHolder() != "carol" {
		t.Errorf("holder %q", srv.ExclusiveHolder())
	}
	if !strings.Contains(srv.Candidate(), "idle-timeout 5") {
		t.Error("the stranger's staged change is not in the candidate")
	}
}

func TestJunosDirtySharedGate(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{"dirty.shared": "user dave\nset system login idle-timeout 5\n"})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	got := c.send("configure")
	mustContain(t, "gate", got, "Entering configuration mode", "Users currently editing the configuration:", "dave")
	cmp := c.send("show | compare | no-more")
	mustContain(t, "gate compare", cmp, "+   idle-timeout 5;")
	got = c.send("exit")
	mustContain(t, "gate exit", got, "The configuration has been changed but not committed", "Exiting configuration mode")
	c2, _ := shell(t, srv, DefaultUser, DefaultPassword)
	if got := c2.send("configure exclusive"); got != "error: configuration database modified" {
		t.Errorf("exclusive: %q", got)
	}
}

func TestJunosStatementAnswers(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{
		"load.errors":  "set system login idle-timeout => error: syntax error, expecting <class-name>\n",
		"version-gate": "set system ntp threshold\nset system login class eng idle-timeout => check\n",
		"check.errors": "set snmp location => error: snmp location too long\n",
	})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure")
	if got := c.send("set system login idle-timeout 30"); got != "error: syntax error, expecting <class-name>" {
		t.Errorf("load error: %q", got)
	}
	if got := c.send("set system ntp threshold 1"); !strings.Contains(got, "syntax error.") {
		t.Errorf("gate: %q", got)
	}
	if got := c.send("show | compare"); got != "" {
		t.Errorf("a refused statement was applied: %q", got)
	}
	if got := c.send("delete system domain-name"); got != "warning: statement not found" {
		t.Errorf("delete absent: %q", got)
	}
	if got := c.send("show | compare"); got != "" {
		t.Errorf("a delete of an absent node changed the candidate: %q", got)
	}
	c.send("set system login class eng idle-timeout 5")
	if got := c.send("commit check"); !strings.Contains(got, "syntax error.") || !strings.Contains(got, "error: configuration check-out failed") {
		t.Errorf("check gate: %q", got)
	}
	c.send("rollback 0")
	c.send("set snmp location Rack-2")
	got := c.send("commit confirmed 3")
	if got != "error: snmp location too long\nerror: configuration check-out failed" {
		t.Errorf("check.errors: %q", got)
	}
	if _, ok := srv.PendingUntil(); ok || strings.Contains(srv.Committed(), "Rack-2") {
		t.Error("a failed check committed")
	}
}

// A private session refuses 'commit confirmed' always (lab L5; before the
// spike the fake did so only with a knob).
func TestJunosPrivateAndNoConfirmed(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure private")
	c.send("set system login idle-timeout 30")
	if got := c.send("commit confirmed 2"); got != "error: commit confirmed not supported for private configuration" {
		t.Errorf("private confirmed: %q", got)
	}
	if _, ok := srv.PendingUntil(); ok || strings.Contains(srv.Committed(), "idle-timeout") {
		t.Error("a refused confirmed commit committed")
	}
	// private changes are isolated from the shared candidate
	if strings.Contains(srv.Candidate(), "idle-timeout") {
		t.Error("a private change reached the shared candidate")
	}
	if got := c.send("commit"); got != "configuration check succeeds\ncommit complete" {
		t.Errorf("private commit: %q", got)
	}
	if !strings.Contains(srv.Committed(), "idle-timeout 30") {
		t.Error("private commit not applied")
	}
}

func TestJunosUIDAssignedAtCommit(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login user bob class super-user")
	cmp := c.send("show | compare")
	if strings.Contains(cmp, "uid") {
		t.Errorf("the candidate has a uid:\n%s", cmp)
	}
	c.send("commit")
	out, _ := execOut(t, srv, DefaultUser, DefaultPassword, "show configuration | compare rollback 1")
	mustContain(t, "landed compare", out, "uid 2000;")
	// 'show system rollback compare' is not a Junos command (lab L3)
	if out, err := execOut(t, srv, DefaultUser, DefaultPassword, "show system rollback compare 1 0"); err == nil || !strings.Contains(out, "unknown command.") {
		t.Errorf("show system rollback compare: %q %v", out, err)
	}
}

func TestJunosInsertAndOrder(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set firewall family inet filter MGMT term c then accept")
	if got := c.send("insert firewall family inet filter MGMT term c before term a"); got != "" {
		t.Errorf("insert: %q", got)
	}
	got := c.send("show firewall family inet filter MGMT")
	if i, j := strings.Index(got, "term c"), strings.Index(got, "term a"); i < 0 || j < 0 || i > j {
		t.Errorf("order after insert:\n%s", got)
	}
	got = c.send("show | display set | no-more")
	mustContain(t, "display set", got, "set system authentication-order tacplus\nset system authentication-order password\n")
	if got := c.send("show system authentication-order"); got != "authentication-order [ tacplus password ];" {
		t.Errorf("leaf list: %q", got)
	}
}

// A login class's permissions are a list: a second set adds to the first
// (the model once took it for a single-valued leaf and kept the last).
func TestJunosClassPermissionsAccumulate(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login class ZZ-CLASS permissions network")
	c.send("set system login class ZZ-CLASS permissions view")
	c.send("set system login class ZZ-CLASS permissions view-configuration")
	got := c.send("show | display set | no-more")
	for _, p := range []string{"network", "view", "view-configuration"} {
		mustContain(t, "display set", got, "set system login class ZZ-CLASS permissions "+p+"\n")
	}
}

func TestJunosLoginsAndClasses(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{
		"local": "ops-local secret-1 read-only\n",
		"class": "super-user\n" + DefaultUser + " super-user\n",
	})
	c, _ := shell(t, srv, "ops-local", "secret-1")
	got := c.send("show cli authorization")
	mustContain(t, "authorization", got, "class: read-only", "view-configuration")
	if got := c.send("configure"); !strings.Contains(got, "unknown command.") {
		t.Errorf("a read-only class configured: %q", got)
	}
	if _, err := dialJunos(t, srv, "ops-local", "wrong"); err == nil {
		t.Error("a wrong local password was accepted")
	}
	if _, err := dialJunos(t, srv, "root", "x"); err == nil {
		t.Error("root with no root file was accepted")
	}
}

func TestJunosRootCsh(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{"root": "rootpw\n", "banner": "Authorized use only\n"})
	c, first := shell(t, srv, "root", "rootpw")
	if !strings.HasPrefix(first, "Authorized use only\n") || !strings.HasSuffix(first, "root@sw-lab-1% ") {
		t.Errorf("csh login: %q", first)
	}
	if got := c.send("show version"); got != "show: Command not found." {
		t.Errorf("csh: %q", got)
	}
	got := c.send("cli")
	if !strings.HasSuffix(c.lastPrompt(), "root@sw-lab-1> ") {
		t.Errorf("cli prompt %q (%q)", c.lastPrompt(), got)
	}
	c.send("quit")
	if !strings.HasSuffix(c.lastPrompt(), "root@sw-lab-1% ") {
		t.Errorf("back in csh: %q", c.lastPrompt())
	}
	// the exec form starts the CLI at once
	conn, err := dialJunos(t, srv, "root", "rootpw")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	s, err := conn.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := s.StdinPipe()
	var out bytes.Buffer
	s.Stdout = &out
	if err := s.Start(`sh -c 'PATH=/usr/sbin:/usr/bin; exec cli'`); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(in, "show cli authorization\nquit\n")
	if err := s.Wait(); err != nil {
		t.Fatal(err)
	}
	mustContain(t, "exec cli", out.String(), "root@sw-lab-1> ", "class: super-user")
}

func TestJunosVerifyFailRefusesLoginsWhilePending(t *testing.T) {
	srv, _, clk := newJunos(t, map[string]string{"verify.fail": "\n"})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	c.send("commit confirmed 2")
	if _, err := dialJunos(t, srv, DefaultUser, DefaultPassword); err == nil {
		t.Fatal("a login was accepted under verify.fail")
	}
	// the session that holds the lock still works, and confirming ends it
	if got := c.send("commit"); got != "configuration check succeeds\ncommit complete" {
		t.Errorf("confirm: %q", got)
	}
	conn, err := dialJunos(t, srv, DefaultUser, DefaultPassword)
	if err != nil {
		t.Fatalf("after the confirm: %v", err)
	}
	_ = conn.Close()
	_ = clk
}

func TestJunosCommitDropKeepsThePendingCommit(t *testing.T) {
	srv, _, clk := newJunos(t, map[string]string{"commit.drop": ""})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	if _, err := io.WriteString(c.in, "commit confirmed 2\n"); err != nil {
		t.Fatal(err)
	}
	// the connection closes, with no answer
	done := make(chan error, 1)
	go func() { done <- c.sess.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was not dropped")
	}
	if _, ok := srv.PendingUntil(); !ok {
		t.Error("the confirmed commit was not applied")
	}
	if srv.ExclusiveHolder() != "" {
		t.Error("the lock outlived the connection")
	}
	clk.Advance(2 * time.Minute)
	if strings.Contains(srv.Committed(), "idle-timeout") {
		t.Error("not rolled back at expiry")
	}
}

func TestJunosSlowAnswersWaitOnTheClock(t *testing.T) {
	srv, _, clk := newJunos(t, map[string]string{"slow": "show cli authorization => 30\n"})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	if _, err := io.WriteString(c.in, "show cli authorization\n"); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		b := make([]byte, 1)
		var s []byte
		for !promptRE.Match(bytes.ReplaceAll(s, []byte("\r"), nil)) {
			n, err := c.out.Read(b)
			if err != nil {
				break
			}
			s = append(s, b[:n]...)
		}
		got <- string(s)
	}()
	// the answer waits on a timer of the clock until the clock moves
	for i := 0; clk.Timers() == 0; i++ {
		if i > 500 {
			t.Fatal("the slow answer set no timer")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case s := <-got:
		t.Fatalf("answered before the clock moved: %q", s)
	default:
	}
	clk.Advance(30 * time.Second)
	select {
	case s := <-got:
		mustContain(t, "slow answer", s, "class: super-user")
	case <-time.After(5 * time.Second):
		t.Fatal("no answer after the clock moved")
	}
}

func TestJunosDropKnob(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{"drop": "show cli authorization\n"})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	if _, err := io.WriteString(c.in, "show cli authorization\n"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.sess.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("not dropped")
	}
}

func TestJunosReadsServeTheModel(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{})
	out, err := execOut(t, srv, DefaultUser, DefaultPassword,
		"show configuration | display inheritance no-comments | display set | no-more")
	if err != nil {
		t.Fatal(err)
	}
	if out != parseSetText(baseSet).setText() {
		t.Errorf("read:\n%s", out)
	}
	out, _ = execOut(t, srv, DefaultUser, DefaultPassword, "show version")
	mustContain(t, "show version", out, "Hostname: sw-lab-1", "Model: ex4300-48mp", "Junos: 25.4R1.12")
	if _, err := execOut(t, srv, DefaultUser, DefaultPassword, "frobnicate"); err == nil {
		t.Error("an unknown command exits 0")
	}
}

func TestJunosBraceForm(t *testing.T) {
	c := parseSetText(baseSet)
	got := c.braceText(nil)
	want := `system {
    host-name sw-lab-1;
    login {
        class eng {
            permissions view;
        }
        user alice {
            class super-user;
            uid 2001;
        }
    }
    tacplus-server 192.0.2.10 {
        secret "$9$abc"; ## SECRET-DATA
    }
    authentication-order [ tacplus password ];
}
snmp {
    community public {
        authorization read-only;
    }
}
firewall {
    family inet {
        filter MGMT {
            term a {
                from {
                    source-address {
                        192.0.2.0/24;
                    }
                }
                then accept;
            }
            term b {
                then discard;
            }
        }
    }
}
`
	if got != want {
		t.Errorf("brace form:\n%s\nwant:\n%s", got, want)
	}
}

// historyEnds are the entries of 'show system commit' without their time and
// user: "<n> <way and commit text>", and a comment line as it is.
func historyEnds(out string) []string {
	re := regexp.MustCompile(`^(\d+)\s+\S+ \S+ UTC by \S+ via (.*)$`)
	var ends []string
	for _, l := range strings.Split(out, "\n") {
		if m := re.FindStringSubmatch(strings.TrimRight(l, " \r")); m != nil {
			ends = append(ends, m[1]+" "+m[2])
		} else if l = strings.TrimSpace(l); l != "" {
			ends = append(ends, "# "+l)
		}
	}
	return ends
}

// The words typed after 'commit' end the history entry in the order typed,
// and a confirmed commit's label comes before them; the plain commit
// prints nothing, as the device does.
func TestJunosHistoryPrintsTheCommitWords(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	c.send("commit")
	c.send("set system login idle-timeout 31")
	c.send("commit synchronize")
	c.send("set system login idle-timeout 32")
	c.send("commit and-quit synchronize force")
	c.send("configure exclusive")
	c.send("set system login idle-timeout 33")
	c.send("commit confirmed 5 synchronize")
	c.send(`commit comment "confirm"`)
	c.send("exit")
	got := strings.Join(historyEnds(c.send("show system commit")), "|")
	want := "0 cli|# confirm|1 cli commit confirmed, rollback in 5mins synchronize|" +
		"2 cli commit and-quit synchronize force|3 cli commit synchronize|4 cli|5 other"
	if got != want {
		t.Errorf("show system commit:\n got %s\nwant %s", got, want)
	}
	h := srv.History()
	if len(h) != 6 || len(h[0].Options) != 0 || strings.Join(h[1].Options, " ") != "synchronize" || strings.Join(h[3].Options, " ") != "synchronize" {
		t.Errorf("options %+v", h)
	}
}

// The knob 'commit.synchronize' makes a device that commits so: each commit,
// confirmed or not, ends in 'synchronize' (once, also when it was typed),
// and the entry of the device's own expiry does not.
func TestJunosKnobCommitSynchronize(t *testing.T) {
	srv, _, clk := newJunos(t, map[string]string{"commit.synchronize": ""})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	c.send("commit confirmed 1")
	clk.Advance(2 * time.Minute)
	c.send("set system login idle-timeout 31")
	c.send("commit")
	c.send("set system login idle-timeout 32")
	c.send("commit and-quit synchronize")
	c.send("exit")
	got := strings.Join(historyEnds(c.send("show system commit")), "|")
	want := "0 cli commit and-quit synchronize|1 cli commit synchronize|2 other|" +
		"3 cli commit confirmed, rollback in 1mins synchronize|4 other"
	if got != want {
		t.Errorf("show system commit:\n got %s\nwant %s", got, want)
	}
}

const chassisKnob = "fpc0 ex4600-40f 18.1R3-S6.1\nfpc1 ex4600-40f 21.4R3-S1.5\nfpc2 ex4300-48t\nfpc3 ex4300-48t\n"

// The knob 'chassis' makes a device with four members: the blocks of 'show
// version', and a block for each member in the answers of 'commit check' and
// of a commit; without the knob the answers are the single device's.
func TestJunosKnobChassis(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{"chassis": chassisKnob})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	ver := c.send("show version")
	for _, w := range []string{
		"fpc0:\n--------------------------------------------------------------------------\nHostname: ",
		"Model: ex4600-40f\n", "Model: ex4300-48t\n", "JUNOS Host Software [18.1R3-S6.1]\n", "JUNOS Host Software [21.4R3-S1.5]\n", "\nfpc3:\n",
	} {
		if !strings.Contains(ver, w) {
			t.Errorf("show version lacks %q:\n%s", w, ver)
		}
	}
	if strings.Count(ver, "Hostname: ") != 4 {
		t.Errorf("show version:\n%s", ver)
	}
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	const chk = "fpc0: \nconfiguration check succeeds\nfpc1: \nconfiguration check succeeds\nfpc2: \nconfiguration check succeeds\nfpc3: \nconfiguration check succeeds"
	if got := c.send("commit check"); got != chk {
		t.Errorf("commit check: %q", got)
	}
	const done = "fpc0: \ncommit complete\nfpc1: \ncommit complete\nfpc2: \ncommit complete\nfpc3: \ncommit complete"
	if got := c.send("commit confirmed 3"); got != chk+"\ncommit confirmed will be automatically rolled back in 3 minutes unless confirmed\n"+done {
		t.Errorf("commit confirmed: %q", got)
	}
	if got := c.send(`commit comment "confirm"`); got != chk+"\n"+done {
		t.Errorf("commit: %q", got)
	}
}

// 'chassis.master' makes the first member answer without a label, as the
// master of a virtual chassis of three does [C]: its lines come before the
// first label, the other members keep their header, and its 'commit
// complete' is the last line. A failing member is still named, and the
// all-labelled shape is the default.
func TestJunosKnobChassisMasterUnlabelled(t *testing.T) {
	const three = "fpc0 ex4600-40f 18.1R3-S6.1\nfpc1 ex4300-48t\nfpc2 ex4300-48t\n"
	srv, _, _ := newJunos(t, map[string]string{"chassis": three, "chassis.master": ""})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	if ver := c.send("show version"); strings.Count(ver, "Hostname: ") != 3 || !strings.HasPrefix(ver, "fpc0:\n---") {
		t.Errorf("show version:\n%s", ver)
	}
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	const chk = "configuration check succeeds\nfpc1: \nconfiguration check succeeds\nfpc2: \nconfiguration check succeeds"
	if got := c.send("commit check"); got != chk {
		t.Errorf("commit check: %q", got)
	}
	const note = "commit confirmed will be automatically rolled back in 3 minutes unless confirmed"
	want := "configuration check succeeds\n" + note + "\nfpc1: \ncommit complete\n" + note + "\nfpc2: \ncommit complete\n" + note + "\ncommit complete"
	if got := c.send("commit confirmed 3"); got != want {
		t.Errorf("commit confirmed:\n%s\nwant\n%s", got, want)
	}
	const plain = "configuration check succeeds\nfpc1: \ncommit complete\nfpc2: \ncommit complete\ncommit complete"
	if got := c.send(`commit comment "confirm"`); got != plain {
		t.Errorf("commit: %q", got)
	}

	// a failing master is the unlabelled text; the others keep their label
	srv, _, _ = newJunos(t, map[string]string{"chassis": three, "chassis.master": "", "chassis.check": "fpc0 => warning: master is out of sync\n"})
	c, _ = shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	if got := c.send("commit check"); !strings.HasPrefix(got, "warning: master is out of sync\nfpc1: \nconfiguration check succeeds\nfpc2: ") {
		t.Errorf("failing master: %q", got)
	}

	// the knob acts on a device of two or more members: one stays labelled
	srv, _, _ = newJunos(t, map[string]string{"chassis": "fpc0 ex4600-40f\n", "chassis.master": ""})
	c, _ = shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	if got := c.send("commit check"); got != "fpc0: \nconfiguration check succeeds" {
		t.Errorf("one member: %q", got)
	}
}

// 'chassis.master' with the word 'labelled' makes a chassis of two members
// print the master's label in two blocks, as the first capture of a chassis
// of two does [C]: the master's check and the note, the backup's block, the
// master's 'commit complete'. The confirming commit holds the same without
// the note. A failing member is named by its label, and any other count of
// members answers all labelled.
func TestJunosKnobChassisMasterLabelled(t *testing.T) {
	const two = "fpc0 ex4600-40f\nfpc1 ex4600-40f\n"
	srv, _, _ := newJunos(t, map[string]string{"chassis": two, "chassis.master": "labelled"})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	const chk = "fpc0:\nconfiguration check succeeds\nfpc1:\nconfiguration check succeeds"
	if got := c.send("commit check"); got != chk {
		t.Errorf("commit check: %q", got)
	}
	const note = "commit confirmed will be automatically rolled back in 2 minutes unless confirmed"
	want := "fpc0:\nconfiguration check succeeds\n" + note + "\nfpc1:\ncommit complete\n" + note + "\nfpc0:\ncommit complete"
	if got := c.send(`commit confirmed 2 comment "capture"`); got != want {
		t.Errorf("commit confirmed:\n%s\nwant\n%s", got, want)
	}
	const confirm = "fpc0:\nconfiguration check succeeds\nfpc1:\ncommit complete\nfpc0:\ncommit complete"
	if got := c.send(`commit comment "confirm"`); got != confirm {
		t.Errorf("commit: %q", got)
	}

	// a failing member is named by its label
	srv, _, _ = newJunos(t, map[string]string{"chassis": two, "chassis.master": "labelled", "chassis.check": "fpc1 => warning: member is out of sync\n"})
	c, _ = shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	if got := c.send("commit check"); got != "fpc0:\nconfiguration check succeeds\nfpc1:\nwarning: member is out of sync\nerror: configuration check-out failed" {
		t.Errorf("failing member: %q", got)
	}

	// three members answer all labelled, as without the knob
	srv, _, _ = newJunos(t, map[string]string{"chassis": two + "fpc2 ex4600-40f\n", "chassis.master": "labelled"})
	c, _ = shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	if got := c.send("commit check"); !strings.HasPrefix(got, "fpc0: \nconfiguration check succeeds\nfpc1: \n") {
		t.Errorf("three members: %q", got)
	}
}

// Two routing engines that commit with synchronize answer as the router of
// the capture does: the note once before the members when the commit is
// confirmed, the master's check and the note, the backup's 'commit complete'
// and the note, the master's 'commit complete'; the labels carry no space.
// The confirming commit and the check hold the same without the note. Two
// engines with 'chassis.plain' answer as a single device.
func TestJunosKnobTwoRoutingEngines(t *testing.T) {
	const two = "re0 mx480\nre1 mx480\n"
	srv, _, _ := newJunos(t, map[string]string{"chassis": two})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	if got := c.send("commit check"); got != "re0:\nconfiguration check succeeds\nre1:\nconfiguration check succeeds" {
		t.Errorf("commit check: %q", got)
	}
	const note = "commit confirmed will be automatically rolled back in 10 minutes unless confirmed"
	want := note + "\nre0:\nconfiguration check succeeds\n" + note + "\nre1:\ncommit complete\n" + note + "\nre0:\ncommit complete"
	if got := c.send(`commit confirmed 10 comment "capture"`); got != want {
		t.Errorf("commit confirmed:\n%s\nwant\n%s", got, want)
	}
	if got := c.send(`commit comment "confirm"`); got != "re0:\nconfiguration check succeeds\nre1:\ncommit complete\nre0:\ncommit complete" {
		t.Errorf("commit: %q", got)
	}
	srv, _, _ = newJunos(t, map[string]string{"chassis": two, "chassis.plain": ""})
	c, _ = shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	if got := c.send("commit check"); got != "configuration check succeeds" {
		t.Errorf("plain: %q", got)
	}
}

// A chassis of one member with 'chassis.plain' is a virtual chassis of one:
// 'show version' prints the header 'fpc0:', and 'commit check' and the
// commits print no label [C].
func TestJunosKnobChassisOfOne(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{"chassis": "fpc0 ex4600-40f 18.1R3-S6.1\n", "chassis.plain": ""})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	if ver := c.send("show version"); !strings.HasPrefix(ver, "fpc0:\n---") || strings.Count(ver, "Hostname: ") != 1 {
		t.Errorf("show version:\n%s", ver)
	}
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	if got := c.send("commit check"); got != "configuration check succeeds" {
		t.Errorf("commit check: %q", got)
	}
	const note = "commit confirmed will be automatically rolled back in 3 minutes unless confirmed"
	if got := c.send("commit confirmed 3"); got != "configuration check succeeds\n"+note+"\ncommit complete" {
		t.Errorf("commit confirmed: %q", got)
	}
	if got := c.send(`commit comment "confirm"`); got != "configuration check succeeds\ncommit complete" {
		t.Errorf("commit: %q", got)
	}
}

// 'chassis.check' makes one member fail its check: the answer shows it and
// nothing is committed, for 'commit check' and for a commit alike.
func TestJunosKnobChassisCheck(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{"chassis": chassisKnob, "chassis.check": "fpc2 => warning: member is out of sync\n"})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	for _, cmd := range []string{"commit check", "commit"} {
		got := c.send(cmd)
		if !strings.Contains(got, "fpc2: \nwarning: member is out of sync\nfpc3: ") || strings.Count(got, "configuration check succeeds") != 3 ||
			!strings.HasSuffix(got, "error: configuration check-out failed") || strings.Contains(got, "commit complete") {
			t.Errorf("%s: %q", cmd, got)
		}
	}
	if len(srv.History()) != 1 || strings.Contains(srv.Committed(), "idle-timeout 30") {
		t.Errorf("committed with a failing member: %+v", srv.History())
	}
}

// 'chassis.commit' makes one member answer a commit that is made with
// another text: the commit stands.
func TestJunosKnobChassisCommit(t *testing.T) {
	srv, _, _ := newJunos(t, map[string]string{"chassis": chassisKnob, "chassis.commit": "fpc1 => warning: the member is behind\n"})
	c, _ := shell(t, srv, DefaultUser, DefaultPassword)
	c.send("configure exclusive")
	c.send("set system login idle-timeout 30")
	got := c.send("commit")
	if strings.Count(got, "configuration check succeeds") != 4 || !strings.Contains(got, "fpc1: \nwarning: the member is behind\nfpc2: \ncommit complete") ||
		strings.Count(got, "commit complete") != 3 {
		t.Errorf("commit: %q", got)
	}
	if len(srv.History()) != 2 || !strings.Contains(srv.Committed(), "idle-timeout 30") {
		t.Errorf("not committed: %+v", srv.History())
	}
}
