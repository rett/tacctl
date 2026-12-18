package fakedev

// The configure model of the fake Junos device (docs/plans/0.2.9-apply-
// plan.md D142): a committed configuration read from the transcript
// directory's 'config.set', a shared candidate, sessions in shared,
// exclusive and private mode, 'commit confirmed' with a timer and the
// banner of a pending commit before every prompt, the commit history and
// the rollback. It is on when the directory has a 'config.set';
// a directory without one behaves as it always did.
//
// The files, all optional and read when they are needed (config.set once, at
// the first session; dirty.shared once with it):
//
//	config.set          the committed configuration: 'set' lines (a capture's
//	                    '# ' header is dropped)
//	device              'hostname <h>', 'model <m>', 'junos <release>' lines:
//	                    what 'show version' says when it has no file of its own
//	                    (the committed 'system host-name' wins for the prompt)
//	class               the class of a login: '<class>' for everyone or
//	                    '<user> <class>' lines (default super-user)
//	local               '<user> <password> [<class>]': local accounts that log
//	                    in beside the transcript's own login
//	template            '<user> <template> <class>': the login is a TACACS+
//	                    one mapped to a local template user ('show cli
//	                    authorization' prints Junos's quoted form)
//	root                the password of the root login, whose shell is a csh
//	                    ('cli' starts the CLI; an exec of 'sh -c "...; exec
//	                    cli"' starts it at once)
//	switch              the '{master:0}' line before every prompt: absent or
//	                    empty is '{master:0}', 'off' none, '<role>:<n>' that
//	banner              (the transcript's) text before the first prompt
//	echo.plain          the CLI echoes a command without the trailing space
//	                    the device adds
//	load.errors         '<prefix> => <message>' (or a tab): a statement that
//	                    begins with the prefix prints the message and is not
//	                    applied
//	version-gate        '<prefix>' (a syntax error at the statement) or
//	                    '<prefix> => check' (accepted, refused by commit check)
//	check.errors        '<message>' (always) or '<prefix> => <message>' (when
//	                    the candidate adds a statement with that prefix): the
//	                    commit check and the commit fail with them
//	exclusive.held-by   a user holding the exclusive lock (read at each use)
//	dirty.shared        'set' lines staged in the shared candidate by a
//	                    stranger (a first line 'user <name>' names him)
//	verify.fail        while a confirmed commit is pending a new login is
//	                    refused: 'deny' (the default: authentication fails),
//	                    'close' (accepted, then closed) or 'hang'
//	commit.drop         the connection of the session that typed 'commit
//	                    confirmed' closes once it is applied; 'after-output'
//	                    prints the answer first, the default does not
//	drop                '<command prefix>' lines: such a command closes the
//	                    connection unanswered, before it is applied
//	slow                '<command prefix> => <seconds>' lines ('*' matches
//	                    every command): the answer waits on the clock
//	chassis             a device with several members (a virtual chassis, two
//	                    routing engines): one line '<label> <model> [<host
//	                    software>]' for each, 'fpc0 ex4600-40f 18.1R3-S6.1'.
//	                    'show version' prints a block for each member (the
//	                    hostname and release of the 'device' file), 'commit
//	                    check' a block 'fpc0: ' and 'configuration check
//	                    succeeds' for each [C: a virtual chassis of four], a
//	                    commit the same blocks for its check and for 'commit
//	                    complete' [inferred: no capture], and a NETCONF commit
//	                    a <routing-engine> element for each [inferred]
//	                    Two routing engines ('re0', 're1', no 'chassis.master'
//	                    and no 'chassis.plain') answer as they do with commit
//	                    synchronize [C]: the labels carry no space after the
//	                    colon; 'commit check' 're0:' and its line, 're1:' and
//	                    its line; a commit, when it is confirmed the note,
//	                    then 're0:', its check and the note, 're1:', its
//	                    'commit complete' and the note, 're0:' and its
//	                    'commit complete'
//	chassis.plain       present: the members are listed by 'show version' but
//	                    a commit is answered as a single device answers it
//	                    (two routing engines without 'commit synchronize'):
//	                    the plain lines over the command line, one
//	                    <routing-engine> element (re0, or the one member of
//	                    a chassis of one) over NETCONF. One member with this
//	                    knob is a virtual chassis of one [C: 'show version'
//	                    prints 'fpc0:', the commits print no label]
//	chassis.master      present: over the command line the first member (the
//	                    master, 'fpc0') answers without a label and the
//	                    others each get a header, as a virtual chassis of
//	                    three does [C]. 'commit check': the master's success
//	                    line, then 'fpc1: ' and its line, 'fpc2: ' and its
//	                    line. A commit: the master's check and (confirmed)
//	                    the note, then for each other member its header, its
//	                    'commit complete' and the note, and last the master's
//	                    'commit complete', which a label above makes the last
//	                    group's last line. Without the knob every member is
//	                    labelled (the shape of the first capture, a chassis
//	                    of four). A NETCONF reply is unchanged
//	                    'chassis.master' with the word 'labelled' and exactly
//	                    two members: the master prints its own label, in two
//	                    blocks [C: a chassis of two]. 'commit check': 'fpc0:'
//	                    and its success line, 'fpc1:' and its line. A
//	                    commit: 'fpc0:', its check and (confirmed) the note,
//	                    'fpc1:', its 'commit complete' and the note, 'fpc0:'
//	                    and its 'commit complete'. The labels carry no space
//	                    after the colon. Any other count of members answers
//	                    all labelled, as without the knob
//	chassis.check       '<label> => <text>' lines: that member fails its check
//	                    with the text (a NETCONF reply holds an <rpc-error>
//	                    in its element): 'commit check' and 'commit' report it
//	                    and commit nothing
//	chassis.commit      '<label> => <text>' lines: that member answers a
//	                    commit that is made with the text instead of 'commit
//	                    complete' (over NETCONF it sends no success)
//	commit.synchronize  every commit the model records ends its history entry
//	                    in 'synchronize' (a device with two routing engines,
//	                    or a virtual chassis, that commits so): 'commit
//	                    synchronize', 'commit confirmed, rollback in 10mins
//	                    synchronize'; the words typed after 'commit' on the
//	                    command line (and-quit, synchronize, force) are
//	                    printed in any case, in the order typed
//	timer.minute        seconds one minute of 'commit confirmed' lasts on the
//	                    server's clock (default 60; bats sets 1)
//	netconf.private.confirm
//	                    'accept': a NETCONF private session's confirmed
//	                    commit is accepted (absent: refused, as the lab
//	                    switch refuses it); see junos_config_netconf.go,
//	                    which also says how the knobs above act over NETCONF
//	netconf.close.rollback
//	                    'on': a NETCONF session whose close ends a confirmed
//	                    commit it made and did not confirm rolls it back at
//	                    once (absent: it stays pending to the window's end,
//	                    as on the lab switch)
//
// The device writes 'committed.set' (to the state directory, the transcript
// directory unless WithStateDir) at its first use and after every commit, the
// observable configuration of the device.

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Clock is the time the configure model uses: the commit times and the
// timer of 'commit confirmed'. A test injects a FakeClock (WithClock) and
// advances it; a server without one uses the real time.
type Clock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) ClockTimer
}

// ClockTimer is what AfterFunc returns.
type ClockTimer interface{ Stop() bool }

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }
func (realClock) AfterFunc(d time.Duration, f func()) ClockTimer {
	return time.AfterFunc(d, f)
}

// FakeClock is a Clock that only moves when Advance is called.
type FakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	c       *FakeClock
	at      time.Time
	f       func()
	stopped bool
	fired   bool
}

// NewFakeClock is a clock that stands at start.
func NewFakeClock(start time.Time) *FakeClock { return &FakeClock{now: start} }

// Now is the time of the clock.
func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// AfterFunc runs f once the clock has been advanced by d.
func (c *FakeClock) AfterFunc(d time.Duration, f func()) ClockTimer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return t
}

// Stop prevents the function from running; it reports whether it had not
// run yet.
func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := !t.stopped && !t.fired
	t.stopped = true
	return was
}

// Advance moves the clock on by d and runs, in order of their time and on
// this goroutine, every timer that has fallen due; a timer that a callback
// sets is run too when it falls within d.
func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	target := c.now.Add(d)
	c.mu.Unlock()
	for {
		c.mu.Lock()
		var next *fakeTimer
		for _, t := range c.timers {
			if !t.stopped && !t.fired && !t.at.After(target) && (next == nil || t.at.Before(next.at)) {
				next = t
			}
		}
		if next == nil {
			c.now = target
			c.mu.Unlock()
			return
		}
		next.fired = true
		if next.at.After(c.now) {
			c.now = next.at
		}
		c.mu.Unlock()
		next.f()
	}
}

// Timers is how many timers are set and neither run nor stopped.
func (c *FakeClock) Timers() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, t := range c.timers {
		if !t.stopped && !t.fired {
			n++
		}
	}
	return n
}

// WithClock sets the clock of the configure model (the real time when not
// given).
func WithClock(c Clock) Option { return func(s *Server) { s.clock = c } }

// WithStateDir sets the directory the model writes 'committed.set' to (the
// transcript directory when not given): for a test that serves a directory
// of the repository.
func WithStateDir(dir string) Option { return func(s *Server) { s.stateDir = dir } }

// JunosCommit is one entry of the commit history, newest first in
// Server.History.
type JunosCommit struct {
	Time    time.Time
	User    string
	Via     string
	Comment string
	// RollbackIn is the minutes of a confirmed commit's window (0 for a
	// commit that is not confirmed); the entry says it for good, as the
	// device's history does, also after a 'commit check' confirmed it: it
	// is not a pending marker (PendingUntil and the prompt's banner are).
	RollbackIn int
	// Confirmed marks a confirmed commit whose window is under a minute
	// (RollbackIn 0), which the device still labels 'rollback in 0mins'.
	Confirmed bool
	// Options are the words the commit command ended with, as the entry
	// prints them after 'commit' (and after the label of a confirmed
	// commit): 'and-quit', 'synchronize', 'force', in the order typed.
	Options []string
}

type junosPending struct {
	timer  ClockTimer
	until  time.Time
	before *jcfg
	// owner is the NETCONF session that made the commit; its close rolls
	// the commit back only under the knob netconf.close.rollback=on (the
	// device does not: lab, plan N2); nil for a commit of the command line.
	owner *jsession
}

// junosDevice is the state of the configure model, shared by the sessions
// of one Server.
type junosDevice struct {
	s    *Server
	mu   sync.Mutex
	born time.Time

	committed *jcfg
	versions  []*jcfg // newest first; versions[0] is committed
	history   []JunosCommit
	shared    *jcfg // nil: no staged change
	stranger  string
	excl      *jsession
	sessions  map[*jsession]struct{}
	pending   *junosPending
	nextID    int
}

// jsession is one CLI of the model.
type jsession struct {
	id        int
	user      string
	class     string
	since     time.Time
	configure bool
	exclusive bool
	private   bool
	base      *jcfg // private: the committed configuration it started from
	cand      *jcfg // private: its candidate
	edit      []string
	pageLen   int
	junosPage bool
}

const historyMax = 50

// junos is the configure model of the server, or nil when the transcript
// directory has no 'config.set'.
func (s *Server) junos() *junosDevice {
	s.junosMu.Lock()
	defer s.junosMu.Unlock()
	if s.jdev != nil {
		return s.jdev
	}
	text, ok := s.t.read("config.set")
	if !ok {
		return nil
	}
	if s.clock == nil {
		s.clock = realClock{}
	}
	d := &junosDevice{s: s, born: s.clock.Now(), sessions: map[*jsession]struct{}{}}
	d.committed = parseSetText(stripCaptureHeader(text))
	d.versions = []*jcfg{d.committed.clone()}
	d.history = []JunosCommit{{Time: d.born, User: jtExpiryUser, Via: jtExpiryVia}}
	if ds, ok := s.t.read("dirty.shared"); ok {
		d.stranger = "bob"
		var rest []string
		for _, l := range strings.Split(ds, "\n") {
			if u, ok := strings.CutPrefix(strings.TrimSpace(l), "user "); ok && len(strings.Fields(u)) == 1 {
				d.stranger = strings.TrimSpace(u)
				continue
			}
			rest = append(rest, l)
		}
		c := d.committed.clone()
		for _, p := range parseSetText(strings.Join(rest, "\n")).stmts {
			c.set(p)
		}
		d.shared = c
	}
	d.writeCommitted()
	s.jdev = d
	return d
}

// Committed is the device's committed configuration as 'set' lines (what
// 'committed.set' holds), or "" when the model is off.
func (s *Server) Committed() string {
	d := s.junos()
	if d == nil {
		return ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.committed.setText()
}

// Candidate is the shared candidate as 'set' lines: the committed
// configuration when nothing is staged.
func (s *Server) Candidate() string {
	d := s.junos()
	if d == nil {
		return ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sharedOrCommitted().setText()
}

// History is the commit history, newest first.
func (s *Server) History() []JunosCommit {
	d := s.junos()
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.history)
}

// PendingUntil is when the device rolls the confirmed commit back, if one
// is pending.
func (s *Server) PendingUntil() (time.Time, bool) {
	d := s.junos()
	if d == nil {
		return time.Time{}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending == nil {
		return time.Time{}, false
	}
	return d.pending.until, true
}

// ExclusiveHolder is the user that holds the exclusive lock, "" when none
// does (the 'exclusive.held-by' knob counts).
func (s *Server) ExclusiveHolder() string {
	d := s.junos()
	if d == nil {
		return ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.holder()
}

// --- the knob files ------------------------------------------------------------------------

// rules reads a knob file as lines; a blank line and a '#' line are dropped.
func (d *junosDevice) rules(name string) []string {
	text, ok := d.s.t.read(name)
	if !ok {
		return nil
	}
	var out []string
	for _, l := range strings.Split(stripCaptureHeader(text), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// splitRule cuts '<prefix> => <message>' (or at a tab).
func splitRule(l string) (prefix, msg string, ok bool) {
	if i := strings.Index(l, "\t"); i >= 0 {
		return strings.TrimSpace(l[:i]), strings.TrimSpace(l[i+1:]), true
	}
	if i := strings.Index(l, " => "); i >= 0 {
		return strings.TrimSpace(l[:i]), strings.TrimSpace(l[i+4:]), true
	}
	return strings.TrimSpace(l), "", false
}

// hasPrefixWords reports whether text begins with the words of prefix.
func hasPrefixWords(text, prefix string) bool {
	text, prefix = strings.Join(strings.Fields(text), " "), strings.Join(strings.Fields(prefix), " ")
	return text == prefix || strings.HasPrefix(text, prefix+" ")
}

func (d *junosDevice) knobWord(name string) (string, bool) {
	t, ok := d.s.t.read(name)
	if !ok {
		return "", false
	}
	f := strings.Fields(t)
	if len(f) == 0 {
		return "", true
	}
	return f[0], true
}

// holder is the exclusive lock's holder, or "".
func (d *junosDevice) holder() string {
	if d.excl != nil {
		return d.excl.user
	}
	u, _ := d.knobWord("exclusive.held-by")
	return u
}

// minute is how long one minute of 'commit confirmed' lasts.
func (d *junosDevice) minute() time.Duration {
	if w, ok := d.knobWord("timer.minute"); ok {
		if n, err := strconv.ParseFloat(w, 64); err == nil && n > 0 {
			return time.Duration(n * float64(time.Second))
		}
	}
	return time.Minute
}

// switchLine is the '{master:0}' text before a prompt ("" for none).
func (d *junosDevice) switchLine() string {
	w, ok := d.knobWord("switch")
	switch {
	case !ok || w == "":
		return fmt.Sprintf(jtMasterFmt, "master:0")
	case w == "off":
		return ""
	}
	return fmt.Sprintf(jtMasterFmt, w)
}

// hostname is the name the prompt carries.
func (d *junosDevice) hostname() string {
	for _, s := range d.committed.stmts {
		if len(s) == 3 && s[0] == "system" && s[1] == "host-name" {
			return s[2]
		}
	}
	return d.deviceInfo("hostname", "example-sw1")
}

func (d *junosDevice) deviceInfo(key, def string) string {
	for _, l := range d.rules("device") {
		if k, v, ok := strings.Cut(l, " "); ok && k == key && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return def
}

// classOf is the class of a login.
func (d *junosDevice) classOf(user string) string {
	for _, l := range d.rules("local") {
		if f := strings.Fields(l); len(f) == 3 && f[0] == user {
			return f[2]
		}
	}
	class := "super-user"
	for _, l := range d.rules("class") {
		f := strings.Fields(l)
		switch {
		case len(f) == 1:
			class = f[0]
		case len(f) == 2 && f[0] == user:
			return f[1]
		}
	}
	return class
}

// mayConfigure is whether the class may enter configuration mode.
func mayConfigure(class string) bool {
	c, ok := jtClasses[class]
	return !ok || c.configure
}

// --- what the server asks of the model (fakedev.go) -----------------------------------------------

// junosAccept reports whether the model has a local account or a root login
// for this user and password.
func (s *Server) junosAccept(user, pw string) bool {
	if !s.t.exists("config.set") {
		return false
	}
	if user == "root" {
		if p, ok := s.t.read("root"); ok {
			if f := strings.Fields(p); len(f) == 1 && f[0] == pw {
				return true
			}
		}
	}
	if text, ok := s.t.read("local"); ok {
		for _, l := range strings.Split(text, "\n") {
			if f := strings.Fields(l); len(f) >= 2 && !strings.HasPrefix(f[0], "#") && f[0] == user && f[1] == pw {
				return true
			}
		}
	}
	return false
}

// junosLoginMode is how a new connection is treated while the model holds a
// pending confirmed commit and has the 'verify.fail' knob: "" (normally),
// "deny", "close" or "hang".
func (s *Server) junosLoginMode() string {
	if !s.t.exists("verify.fail") {
		return ""
	}
	d := s.junos()
	if d == nil {
		return ""
	}
	d.mu.Lock()
	pending := d.pending != nil
	d.mu.Unlock()
	if !pending {
		return ""
	}
	switch w, _ := d.knobWord("verify.fail"); w {
	case "close", "hang":
		return w
	}
	return "deny"
}

// --- the state operations (callers hold d.mu) -----------------------------------------------------

func (d *junosDevice) sharedOrCommitted() *jcfg {
	if d.shared != nil {
		return d.shared
	}
	return d.committed
}

// modified is whether the shared candidate holds a staged change.
func (d *junosDevice) modified() bool {
	return d.shared != nil && !d.shared.equal(d.committed)
}

func (d *junosDevice) writeCommitted() {
	dir := d.s.stateDir
	if dir == "" {
		dir = d.s.t.dir
	}
	tmp := filepath.Join(dir, ".committed.set.tmp")
	if err := os.WriteFile(tmp, []byte(d.committed.setText()), 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, filepath.Join(dir, "committed.set"))
}

// record makes the committed configuration the next version and adds the
// history entry.
func (d *junosDevice) record(user, via, comment string, rollbackIn int, options ...string) {
	d.versions = slices.Insert(d.versions, 0, d.committed.clone())
	d.history = slices.Insert(d.history, 0, JunosCommit{
		Time: d.s.clock.Now(), User: user, Via: via, Comment: comment, RollbackIn: rollbackIn, Options: options,
	})
	if len(d.versions) > historyMax {
		d.versions = d.versions[:historyMax]
	}
	if len(d.history) > historyMax {
		d.history = d.history[:historyMax]
	}
	d.writeCommitted()
}

// expire is the timer of a confirmed commit: the device commits the
// configuration it had before, as itself.
func (d *junosDevice) expire(p *junosPending) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending != p {
		return
	}
	d.pending = nil
	d.committed = p.before.clone()
	d.record(jtExpiryUser, jtExpiryVia, "", 0)
}

// formatTime is a commit's time in the history.
func formatTime(t time.Time) string { return t.UTC().Format(jtTimeLayout) }

// historyText is 'show system commit'.
func (d *junosDevice) historyText() string {
	var b strings.Builder
	for i, h := range d.history {
		fmt.Fprintf(&b, "%-3d %s by %s via %s", i, formatTime(h.Time), h.User, h.Via)
		switch {
		case h.Confirmed || h.RollbackIn > 0:
			// the label is the window in whole minutes, rounded down: a
			// NETCONF commit's seconds make 'rollback in 0mins' under a
			// minute [lab: 1 and 5 seconds read 0mins, 180 reads 3mins]
			b.WriteString(" " + fmt.Sprintf(jtRollbackInFmt, h.RollbackIn))
		case len(h.Options) > 0:
			b.WriteString(" commit")
		}
		for _, o := range h.Options {
			b.WriteString(" " + o)
		}
		b.WriteString("\n")
		if h.Comment != "" {
			b.WriteString("    " + h.Comment + "\n")
		}
		// the device's own marker under a commit that waits for its confirm
		// (entry 0 only: a later commit or a check confirmed it) [C: plan N5]
		if i == 0 && d.pending != nil {
			b.WriteString("    " + jtRollbackPending + "\n")
		}
	}
	// a saved rescue configuration (the 'rescue' knob): the marker line
	// ends the answer
	if _, ok := d.s.t.read("rescue"); ok {
		fmt.Fprintf(&b, jtRescueFmt+"\n", formatTime(d.born), jtExpiryUser, jtCommitVia)
	}
	return b.String()
}

// authorizationText is 'show cli authorization'.
func (d *junosDevice) authorizationText(user string) string {
	class := d.classOf(user)
	var b strings.Builder
	header := fmt.Sprintf("Current user: %-12s login: %-12s class: %s\n", user, user, class)
	for _, l := range d.rules("template") {
		if f := strings.Fields(l); len(f) == 3 && f[0] == user {
			header = fmt.Sprintf("Current user: '%s' login: '%s' class '%s'\n", f[1], user, f[2])
		}
	}
	b.WriteString(header)
	b.WriteString("Permissions:\n")
	for _, p := range jtClasses[class].perms {
		fmt.Fprintf(&b, "    %s\n", p)
	}
	b.WriteString("Individual command authorization:\nAllow regular expression: none\nDeny regular expression: none\n" +
		"Allow configuration regular expression: none\nDeny configuration regular expression: none\n")
	return b.String()
}

// versionText is 'show version' when the transcript has no file for it.
func (d *junosDevice) versionText() string {
	model := d.deviceInfo("model", "ex4300-48mp")
	rel := d.deviceInfo("junos", "25.4R1.12")
	if ms := d.members(); len(ms) > 0 {
		var blocks []string
		for _, m := range ms {
			b := fmt.Sprintf("%s:\n%s\nHostname: %s\nModel: %s\nJunos: %s\nJUNOS Base OS boot [%s]\n",
				m.label, jtMemberRule, d.hostname(), m.model, rel, rel)
			if m.host != "" {
				b += fmt.Sprintf("JUNOS Host Software [%s]\n", m.host)
			}
			blocks = append(blocks, b)
		}
		return strings.Join(blocks, "\n")
	}
	return fmt.Sprintf("Hostname: %s\nModel: %s\nFamily: junos\nJunos: %s\nJUNOS Base OS boot [%s]\n",
		d.hostname(), model, rel, rel)
}

// show configuration [path] [| display set]: the committed configuration.
func (d *junosDevice) showConfiguration(path []string, displaySet bool) string {
	if displaySet {
		return d.committed.under(path).setText()
	}
	text := d.committed.braceText(path)
	if len(path) == 0 && len(d.history) > 0 {
		h := d.history[0]
		text = fmt.Sprintf(jtLastCommitFmt, formatTime(h.Time), h.User) + "\n" + text
	}
	return text
}

func durationOf(secs float64) time.Duration { return time.Duration(secs * float64(time.Second)) }

// jmember is one member of a device with several (the 'chassis' knob).
type jmember struct{ label, model, host string }

// members are the lines of the 'chassis' knob, none for a single device.
func (d *junosDevice) members() []jmember {
	var ms []jmember
	for _, l := range d.rules("chassis") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		m := jmember{label: f[0], model: f[1]}
		if len(f) > 2 {
			m.host = f[2]
		}
		ms = append(ms, m)
	}
	return ms
}

// perMember is text as a device with members prints it: a block for each,
// the label with the trailing space the device prints, then the text; the
// text alone for a single device. The knob (chassis.check for the check's
// success, chassis.commit for the commit's) can give a member another text.
func (d *junosDevice) perMember(text, knob string) string {
	ms := d.answerMembers()
	if len(ms) == 0 {
		return text + "\n"
	}
	var b strings.Builder
	for _, m := range ms {
		t := text
		if o, ok := d.memberText(knob, m.label); ok {
			t = o
		}
		b.WriteString(m.label + ": \n" + t + "\n")
	}
	return b.String()
}

// memberText is the text a knob ('<label> => <text>' lines) gives a member.
func (d *junosDevice) memberText(knob, label string) (string, bool) {
	for _, l := range d.rules(knob) {
		if k, v, ok := strings.Cut(l, " => "); ok && strings.TrimSpace(k) == label {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// masterAnswers reports whether the device answers a check and a commit as
// the virtual chassis of the capture does: the first member without a label
// (the knob 'chassis.master', two or more members, answering with blocks).
func (d *junosDevice) masterAnswers() bool {
	w, ok := d.knobWord("chassis.master")
	return ok && w != "labelled" && len(d.answerMembers()) > 1
}

// labelledMaster reports whether the device answers as the virtual chassis
// of two members of the capture does, the master with its own label in two
// blocks (the knob 'chassis.master' with the word 'labelled').
func (d *junosDevice) labelledMaster() bool {
	w, ok := d.knobWord("chassis.master")
	return ok && w == "labelled" && len(d.answerMembers()) == 2
}

// labelledReply is the answer of 'commit check' (check), of a commit or of a
// confirmed commit (confirmed, for minutes) on a chassis of two members
// whose master prints its label [C]: the master's check and the note, the
// backup's block ('commit complete' and the note), and the master's 'commit
// complete'. The knobs 'chassis.check' and 'chassis.commit' give a member
// another text.
func (d *junosDevice) labelledReply(check, confirmed bool, minutes int) string {
	ms := d.answerMembers()
	text := func(m jmember, knob, def string) string {
		if o, ok := d.memberText(knob, m.label); ok {
			return o
		}
		return def
	}
	note := ""
	if confirmed {
		note = fmt.Sprintf(jtConfirmedFmt, minutes) + "\n"
	}
	var b strings.Builder
	b.WriteString(ms[0].label + ":\n" + text(ms[0], "chassis.check", jtCheckOK) + "\n")
	if check {
		b.WriteString(ms[1].label + ":\n" + text(ms[1], "chassis.check", jtCheckOK) + "\n")
		return b.String()
	}
	b.WriteString(note)
	b.WriteString(ms[1].label + ":\n" + text(ms[1], "chassis.commit", jtCommitComplete) + "\n" + note)
	b.WriteString(ms[0].label + ":\n" + text(ms[0], "chassis.commit", jtCommitComplete) + "\n")
	return b.String()
}

// synchronizedEngines reports whether the device is two routing engines (the
// labels of 'chassis' are re0 and re1, answering with blocks, no knob
// 'chassis.master') that commit with synchronize: a commit prints the note,
// when it is confirmed, once before the members, as labelledReply prints the
// members' blocks [C].
func (d *junosDevice) synchronizedEngines() bool {
	ms := d.answerMembers()
	return len(ms) == 2 && strings.HasPrefix(ms[0].label, "re") && strings.HasPrefix(ms[1].label, "re") &&
		!d.s.t.exists("chassis.master")
}

// masterReply is the answer of 'commit check' (check), of a commit or of a
// confirmed commit (confirmed, for minutes) on a chassis whose master
// answers without a label [C]. The knobs 'chassis.check' and
// 'chassis.commit' give a member another text; the master's commit text
// is its last line.
func (d *junosDevice) masterReply(check, confirmed bool, minutes int) string {
	ms := d.answerMembers()
	text := func(m jmember, knob, def string) string {
		if o, ok := d.memberText(knob, m.label); ok {
			return o
		}
		return def
	}
	note := ""
	if confirmed {
		note = fmt.Sprintf(jtConfirmedFmt, minutes) + "\n"
	}
	var b strings.Builder
	b.WriteString(text(ms[0], "chassis.check", jtCheckOK) + "\n")
	if check {
		for _, m := range ms[1:] {
			b.WriteString(m.label + ": \n" + text(m, "chassis.check", jtCheckOK) + "\n")
		}
		return b.String()
	}
	b.WriteString(note)
	for _, m := range ms[1:] {
		b.WriteString(m.label + ": \n" + text(m, "chassis.commit", jtCommitComplete) + "\n" + note)
	}
	b.WriteString(text(ms[0], "chassis.commit", jtCommitComplete) + "\n")
	return b.String()
}

// answerMembers are the members a commit's answer names: those of the
// chassis, none when the knob 'chassis.plain' makes the answer a single
// device's.
func (d *junosDevice) answerMembers() []jmember {
	if d.s.t.exists("chassis.plain") {
		return nil
	}
	return d.members()
}

// failingMember reports whether a member fails its check (chassis.check):
// the device then commits nothing, as one whose check fails does.
func (d *junosDevice) failingMember() bool {
	for _, m := range d.members() {
		if _, ok := d.memberText("chassis.check", m.label); ok {
			return true
		}
	}
	return false
}
