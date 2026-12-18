package cli

import (
	"io"
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/rett/tacctl/internal/askpass"
	"github.com/rett/tacctl/internal/assets"
	"github.com/rett/tacctl/internal/console"
	"github.com/rett/tacctl/internal/devconf"
	"github.com/rett/tacctl/internal/devreg"
	"github.com/rett/tacctl/internal/devssh"
)

// hooks are the places where a test of this package replaces something the
// process or the machine provides: a dial, a prompt, a terminal check, a
// look-up of the account database. They are fields of the invocation, never
// package variables, so tests that configure different ones run side by side
// in one process.
//
// The zero value, and a nil *hooks (tacctl itself: Run passes none), mean
// the real thing for every field; each method below answers the real one
// when its field is unset.
type hooks struct {
	// interruptSource is the source of the operator's interrupts instead of
	// the process's signals: the channel each Ctrl-C arrives on, so a test
	// delivers them without a signal that any other code of the process
	// could see.
	interruptSource func() <-chan struct{}
	// batchClock replaces the clock the batch runner stamps its events with
	// (nil: the invocation's), so the timing of a run is deterministic.
	batchClock func() time.Time
	// deviceDial replaces the TCP dial of every device (the in-process fake
	// device); nil dials the device's own address.
	deviceDial devssh.Dialer
	// deviceQuiet replaces devssh's quiet period (the wait for a device's
	// output to stop after each prompt) in every device session (0: the
	// devssh default, which tacctl itself always uses): the in-process fake
	// device has nothing more to say, so the default is dead time.
	deviceQuiet time.Duration
	// devicePasswords is the source of the invocation's device password.
	devicePasswords func(inv *invocation) devicePasswords
	// localPasswords is the source of a local account's password.
	localPasswords func(inv *invocation, account, where string) *terminalPasswords
	// passwordTTY is the terminal a password is typed at (nil file: none).
	passwordTTY func() (*os.File, func())
	// passwordPrompt reads a line from a terminal without echo.
	passwordPrompt func(tty *os.File, prompt string) ([]byte, error)
	// backendStartWait replaces the wait between a backend's start and the
	// question whether it is active (0: startWait, 2 seconds), which a
	// fake backend has no use for.
	backendStartWait time.Duration
	// timeoutSecond is the length of the second a typed --timeout of a pull
	// counts in (0: time.Second): --timeout 10 stays the lowest value the
	// verb accepts, and a test that waits it out sets 100 ms to wait one
	// real second instead of ten.
	timeoutSecond time.Duration
	// factsTimeout bounds the fact commands of a pull (0: 15 seconds).
	factsTimeout time.Duration
	// keyFallback is the host-key read with the built-in client, for a
	// device that ssh-keyscan read nothing from.
	keyFallback func(inv *invocation) devreg.KeyFallback
	// applyHoldWait is how long --hold waits for the word.
	applyHoldWait func(until, now time.Time) time.Duration
	// applyRecordFault is asked before each apply record is written; a
	// non-nil answer is the write's failure.
	applyRecordFault func(device string, a devconf.Applied) error
	// applyRead is asked with the text of each read an apply makes of a
	// device (n is 1 for the read the review is made from, 2 for the
	// convergence read after the commit) and answers the text the planner
	// reads: a test makes the device look as if a statement did not stay.
	applyRead func(device string, n int, raw string) string
	// hostRenameStep is called by 'host rename' after each step that changed
	// something ("registry", "pins"); a test changes the world at that point.
	hostRenameStep func(step string)
	// applyPullDone is called by 'device config apply --pull' and 'device
	// enroll' when the pull has ended and before its outcome is read; a test
	// interrupts the run, or changes the world, at that point.
	applyPullDone func()
	// applyReviewed is called by 'device config apply' when the review has
	// been answered and before Phase B's interrupts are taken; a test
	// interrupts the run at that point.
	applyReviewed func()
	// deviceWriteStep is called by every write of the device registry after
	// it was checked on a copy and before the lock is taken; a test changes
	// the world at that point.
	deviceWriteStep func()
	// snmpReconcileSave is called by snmpReconcile before it saves the
	// credentials file of a device (by name); a test returns an error to
	// make the save fail after the registry was written.
	snmpReconcileSave func(name string) error
	// treeBuilt is called with the command tree of a run, once it is built
	// and before anything is dispatched; a test replaces the commands' run
	// functions there.
	treeBuilt func(root *cobra.Command)
	// isTerminalWriter reports whether a stream is a terminal.
	isTerminalWriter func(w io.Writer) bool
	// editEuid is the identity this process has.
	editEuid func() int
	// pdfToolDirs replaces the directories the PDF tool is looked for in
	// (nil: the fixed ones); pdfTimeout and pdfMaxOutput replace the time
	// and the output limit the tool is held to (0: 120 s, 64 MiB).
	pdfToolDirs  []string
	pdfTimeout   time.Duration
	pdfMaxOutput int64
	// pdfStat reads the owner and the permission bits of a file or directory
	// on the way to the PDF tool (nil: the system's).
	pdfStat func(path string) (uid uint32, perm fs.FileMode, err error)
	// sshAccountOf looks an account up in the local account database.
	sshAccountOf func(name string) (sshAccount, error)
	// asCallerRun replaces asCaller where a test cannot switch the
	// file-system identity (nil: asCaller).
	asCallerRun func(fn func() error) error
	// homeOfUID looks the home directory of an account up by its id in the
	// local account database (nil: the system's).
	homeOfUID func(uid int) (string, error)
	// sshTerminal reports whether stdin is a terminal.
	sshTerminal func(r io.Reader) bool
	// sshConfigServer names this machine in the client-config fragment.
	sshConfigServer func() string
	// hostname is this machine's short host name, the default name 'host
	// enroll --local' registers it by (nil: shortHostname).
	hostname func() string
	// newAskpassAgent makes the password cache's agent.
	newAskpassAgent func(askpass.Options) (*askpass.Agent, error)
	// setNotDumpable marks the process not dumpable.
	setNotDumpable func() error
	// consolePolicy adjusts the policy a console session got.
	consolePolicy func(*console.Remote)
	// terminalLine names the terminal this command runs on ("pts/3").
	terminalLine func() string
	// probeDial is the dialer of every port probe.
	probeDial devreg.Dialer
	// utmpFile is the login-records file ("": the system's).
	utmpFile string
	// manPage is the page 'tacctl man' shows (nil: the one the binary carries).
	manPage func() []byte
	// manLookPath finds a program of 'tacctl man' (nil: in the directories of
	// console.ConsolePath).
	manLookPath func(name string) (string, bool)
	// askpassFromApp makes the password cache's value the app's
	// environment alone: nothing is read from or removed from the process's
	// own (a test runs beside others in one process).
	askpassFromApp bool
}

// builtInManPage is the page the binary carries, or the test's.
func (h *hooks) builtInManPage() []byte {
	if h != nil && h.manPage != nil {
		return h.manPage()
	}
	return assets.ManPage()
}

// lookManTool finds a program of 'tacctl man'.
func (h *hooks) lookManTool(name string) (string, bool) {
	if h != nil && h.manLookPath != nil {
		return h.manLookPath(name)
	}
	return lookInDirs(name, strings.Split(console.ConsolePath, ":"))
}

// interrupts is the test's source of interrupts, or nil.
func (h *hooks) interrupts() func() <-chan struct{} {
	if h == nil {
		return nil
	}
	return h.interruptSource
}

// pullDone is the test's call at the end of the pull of 'apply --pull'.
func (h *hooks) pullDone() {
	if h != nil && h.applyPullDone != nil {
		h.applyPullDone()
	}
}

// reviewed is the test's call after the review of 'apply'.
func (h *hooks) reviewed() {
	if h != nil && h.applyReviewed != nil {
		h.applyReviewed()
	}
}

// dialer is the test's device dial, or nil.
func (h *hooks) dialer() devssh.Dialer {
	if h == nil {
		return nil
	}
	return h.deviceDial
}

// newDevicePasswords is the source of the invocation's device password: the
// terminal and the session's cache, unless a test replaced it. The process is
// marked not dumpable first (a password it prompted for will live in its
// memory) and the session's password cache variable is read, once, and taken
// out of the environment (password_cache.go).
func (h *hooks) newDevicePasswords(inv *invocation) devicePasswords {
	if h != nil && h.devicePasswords != nil {
		return h.devicePasswords(inv)
	}
	_ = h.markNotDumpable()
	return &terminalPasswords{inv: inv, client: inv.takeAskpass()}
}

// newLocalPasswords is the source of a local account's password ('--login',
// 'device onboard', D136): the terminal only, with no password cache client,
// so nothing is ever asked of the cache, stored in it or forgotten by it.
// account is the device's local account and where the device it is asked
// for.
func (h *hooks) newLocalPasswords(inv *invocation, account, where string) *terminalPasswords {
	if h != nil && h.localPasswords != nil {
		return h.localPasswords(inv, account, where)
	}
	_ = h.markNotDumpable()
	return &terminalPasswords{inv: inv, local: account, where: where}
}

// markNotDumpable marks the process not dumpable.
func (h *hooks) markNotDumpable() error {
	if h != nil && h.setNotDumpable != nil {
		return h.setNotDumpable()
	}
	return askpass.MarkNotDumpable()
}

// prompt reads a line from a terminal without echo.
func (h *hooks) prompt(tty *os.File, prompt string) ([]byte, error) {
	if h != nil && h.passwordPrompt != nil {
		return h.passwordPrompt(tty, prompt)
	}
	return askpass.Prompt(tty, prompt)
}

// startWait is the wait between a backend's start and the question whether
// it came up.
func (h *hooks) startWait() time.Duration {
	if h != nil && h.backendStartWait > 0 {
		return h.backendStartWait
	}
	return startWait
}

// typedTimeout is a --timeout of n seconds.
func (h *hooks) typedTimeout(n int) time.Duration {
	if h != nil && h.timeoutSecond > 0 {
		return time.Duration(n) * h.timeoutSecond
	}
	return time.Duration(n) * time.Second
}

// factsLimit bounds the fact commands of a pull (all of them together): a
// device that stalls on one costs the pull this much more, never the rest of
// its timeout, and the pull is recorded with the facts it has.
func (h *hooks) factsLimit() time.Duration {
	if h != nil && h.factsTimeout > 0 {
		return h.factsTimeout
	}
	return 15 * time.Second
}

// scanFallback is the host-key fallback the verbs use.
func (h *hooks) scanFallback(inv *invocation) devreg.KeyFallback {
	if h != nil && h.keyFallback != nil {
		return h.keyFallback(inv)
	}
	return realKeyFallback(inv)
}

// holdWait is how long --hold waits for the word: until a minute of the
// window is left (DefaultMinWindow), and at least a second.
func (h *hooks) holdWait(until, now time.Time) time.Duration {
	if h != nil && h.applyHoldWait != nil {
		return h.applyHoldWait(until, now)
	}
	return realHoldWait(until, now)
}

// recordFault is the failure a test asks for before an apply record is
// written, or nil.
func (h *hooks) recordFault(device string, a devconf.Applied) error {
	if h != nil && h.applyRecordFault != nil {
		return h.applyRecordFault(device, a)
	}
	return nil
}

// readText is the text of a read the planner of an apply is given: the
// device's own, unless a test changes it.
func (h *hooks) readText(device string, n int, raw string) string {
	if h != nil && h.applyRead != nil {
		return h.applyRead(device, n, raw)
	}
	return raw
}

// renameStep tells the test that 'host rename' has finished a step.
func (h *hooks) renameStep(step string) {
	if h != nil && h.hostRenameStep != nil {
		h.hostRenameStep(step)
	}
}

// deviceStep tells the test that a write of the device registry is about
// to take its lock.
func (h *hooks) deviceStep() {
	if h != nil && h.deviceWriteStep != nil {
		h.deviceWriteStep()
	}
}

// reconcileSave is the error a test makes the save of a device's credentials
// file fail with, nil otherwise.
func (h *hooks) reconcileSave(name string) error {
	if h != nil && h.snmpReconcileSave != nil {
		return h.snmpReconcileSave(name)
	}
	return nil
}

// builtTree lets a test see (and change) the command tree of a run.
func (h *hooks) builtTree(root *cobra.Command) {
	if h != nil && h.treeBuilt != nil {
		h.treeBuilt(root)
	}
}

// terminalWriter reports whether w is a terminal; a stream with its colour
// taken out (app.New) is the terminal it wraps.
func (h *hooks) terminalWriter(w io.Writer) bool {
	if h != nil && h.isTerminalWriter != nil {
		return h.isTerminalWriter(w)
	}
	return realTerminalWriter(w)
}

// euid is the identity this process has.
func (h *hooks) euid() int {
	if h != nil && h.editEuid != nil {
		return h.editEuid()
	}
	return os.Geteuid()
}

// account looks the caller up in the local account database, with the
// supplementary groups.
func (h *hooks) account(name string) (sshAccount, error) {
	if h != nil && h.sshAccountOf != nil {
		return h.sshAccountOf(name)
	}
	return lookupAccount(name)
}

// homeOf is the home directory of the account with the id uid.
func (h *hooks) homeOf(uid int) (string, error) {
	if h != nil && h.homeOfUID != nil {
		return h.homeOfUID(uid)
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

// terminalIn reports whether stdin is a terminal.
func (h *hooks) terminalIn(r io.Reader) bool {
	if h != nil && h.sshTerminal != nil {
		return h.sshTerminal(r)
	}
	return realTerminalIn(r)
}

// serverName names this machine in the client-config fragment's header line.
func (h *hooks) serverName() string {
	if h != nil && h.sshConfigServer != nil {
		return h.sshConfigServer()
	}
	if name, err := os.Hostname(); err == nil && name != "" {
		return name
	}
	return "this server"
}

// shortName is this machine's short host name.
func (h *hooks) shortName() string {
	if h != nil && h.hostname != nil {
		return h.hostname()
	}
	return shortHostname()
}

// agent makes the password cache's agent.
func (h *hooks) agent(o askpass.Options) (*askpass.Agent, error) {
	if h != nil && h.newAskpassAgent != nil {
		return h.newAskpassAgent(o)
	}
	return askpass.New(o)
}

// adjustConsolePolicy lets a test adjust the policy a session got.
func (h *hooks) adjustConsolePolicy(p *console.Remote) {
	if h != nil && h.consolePolicy != nil {
		h.consolePolicy(p)
	}
}

// line is the name of the terminal this command runs on, as the login record
// names it ("pts/3"), or "" without one.
func (h *hooks) line() string {
	if h != nil && h.terminalLine != nil {
		return h.terminalLine()
	}
	return realTerminalLine()
}

// probe is the dialer of the port probes (nil: a net.Dialer).
func (h *hooks) probe() devreg.Dialer {
	if h == nil {
		return nil
	}
	return h.probeDial
}

// loginRecords is the login-records file ("": the system's).
func (h *hooks) loginRecords() string {
	if h == nil {
		return ""
	}
	return h.utmpFile
}
