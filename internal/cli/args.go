package cli

import (
	"fmt"
	"slices"
	"strings"
)

// The leaf commands parse their own arguments (cobra's flag parsing is off
// everywhere, docs/plans/go-rewrite.md 3.2) so that every message and exit
// code stays the bash implementation's. This is the skeleton the cut-over
// packages build on: a Spec lists the flags and positionals of a verb, Parse
// returns typed errors, and the verb turns them into its own bash message.
// The same Spec is meant to drive completion.

// Flag is one flag of a verb.
type Flag struct {
	// Names are the spellings, e.g. {"--force", "--yes"}; the first is the key
	// in Parsed.
	Names []string
	// Value: the flag takes a value, given as "--name value" or
	// "--name=value". Otherwise it is a switch, and "--name=x" is an error.
	Value bool
	// Optional: the value may be left out. It is then given as "--name=value"
	// only (the next word is never taken as the value, as a device name may
	// follow); a bare "--name" has the value "". Only with Value.
	Optional bool
	// Repeat: the flag may be given more than once (each value is kept).
	Repeat bool
	// Only: completion offers the flag only after this positional word
	// ('remove --all'), or after one of several joined with '|' ('set|check
	// --file'). Alone: no positional is offered once the flag is on the
	// line. Neither changes how the verb parses its arguments.
	Only  string
	Alone bool
	// Kind is what the value is, for completion: a _completion-names kind
	// (KindUsers, ...), KindList for a comma list of one, or "" for free
	// text.
	Kind string
	// Secret: the value is a secret or a password hash. The audit lines
	// write it as <redacted> (audit.go).
	Secret bool
	// Arg, Desc and Long describe the flag for the lists and the man page,
	// in place of the text recovered from the verb's usage block (flagHelp):
	// Arg is the value as the lists show it ('<scope>', '[<name>]',
	// 'cisco|juniper|wti'); Desc the one line of the flag (an imperative
	// phrase of at most 72 characters, with no list of the verbs it
	// applies to: each verb has its own Flag); Long the man page's fuller
	// text, where Desc is not enough. All three are empty until the flag is
	// described here; the usage block is then the fallback.
	Arg, Desc, Long string
}

// The value kinds of Flag.Kind and Spec.Args: completion offers the live
// names of a _completion-names kind (completionKinds).
const (
	KindUsers  = "users"
	KindGroups = "groups"
	KindScopes = "scopes"
	// KindHosts are the enrolled hosts' names (the host registry);
	// KindDevices are every name 'ssh' and 'device' accept: the hosts' and
	// the device registry's (registerDeviceNames).
	KindHosts   = "hosts"
	KindDevices = "devices"
	// KindCiscoDevices and KindJuniperDevices are the registry devices of
	// one vendor (no host): 'device ios-syntax' and 'device netconf'.
	KindCiscoDevices   = KindDevices + ".cisco"
	KindJuniperDevices = KindDevices + ".juniper"
	// KindBreakGlass are the break-glass users recorded for the scope typed
	// before (the first positional of 'scope breakglass').
	KindBreakGlass = "breakglass-users"
	// KindDeviceBlocks are the configuration blocks of the vendor of the
	// device typed first ('device block <name> show <block>'): policy-options
	// is a Junos block, and completion does not offer it for an IOS device.
	KindDeviceBlocks = "device-blocks"
	// KindShapes are the shapes 'device config apply' has seen (the hashes
	// of the shape store), for 'device config shapes --show'.
	KindShapes = "shapes"
	// KindReports are the caller's own device reports ('device reports show').
	KindReports = "reports"
	// KindVendors is the fixed list of device vendors.
	KindVendors = "cisco|juniper|wti|other"
	// KindFile is a file or directory name: the shell completes paths.
	KindFile = "file"
	// KindList marks a comma list: "<kind>,list" completes after each comma.
	KindList = ",list"
	// KindLine is a tacctl command line ('shell -c'): completion offers the
	// commands, for its first word.
	KindLine = "line"
)

// After is the kind of a positional that completion offers only when the
// word is among the positionals typed before it ('set <ip> <vendor>').
func After(word, kind string) string { return "@" + word + ":" + kind }

// Cond is the kind of a positional that completion takes from kind a when
// the word is among the positionals typed before it, and from kind b when it
// is not ('scope block <scope> juniper adopt <device> <block>' names a device
// where the other verbs name a block).
func Cond(word, a, b string) string { return "?" + word + ":" + a + ":" + b }

// Both is the kind of a positional that completion takes from kind a when
// both words are among the positionals typed before it, and from kind b
// when they are not ('console file-transfer quota user <name>' names a user
// where 'quota <tier>' names a value).
func Both(w1, w2, a, b string) string { return "&" + w1 + ":" + w2 + ":" + a + ":" + b }

// Either is the kind of a positional that completion takes from each of
// kinds, in order ('notice list|<device>' offers the word and the names).
func Either(kinds ...string) string { return strings.Join(kinds, "+") }

// resolveKind is the kind a positional has, given the positional words typed
// before it: After, Cond and Both are decided by them, and may nest in their
// last place ('console system-shell': a file after path, a user after user, else
// enable|disable).
func resolveKind(kind string, words []string) string {
	for {
		if rest, ok := strings.CutPrefix(kind, "@"); ok {
			word, k, _ := strings.Cut(rest, ":")
			kind = ""
			if slices.Contains(words, word) {
				kind = k
			}
			continue
		}
		if rest, ok := strings.CutPrefix(kind, "&"); ok {
			parts := strings.SplitN(rest, ":", 4)
			kind = ""
			if len(parts) == 4 {
				kind = parts[3]
				if slices.Contains(words, parts[0]) && slices.Contains(words, parts[1]) {
					kind = parts[2]
				}
			}
			continue
		}
		if rest, ok := strings.CutPrefix(kind, "?"); ok {
			parts := strings.SplitN(rest, ":", 3)
			kind = ""
			if len(parts) == 3 {
				kind = parts[2]
				if slices.Contains(words, parts[0]) {
					kind = parts[1]
				}
			}
			continue
		}
		return kind
	}
}

// offeredAfter reports whether completion offers the flag, given the
// positional words typed so far.
func (f Flag) offeredAfter(words []string) bool {
	if f.Only == "" {
		return true
	}
	for _, w := range strings.Split(f.Only, "|") {
		if slices.Contains(words, w) {
			return true
		}
	}
	return false
}

// Spec describes a verb's arguments.
type Spec struct {
	Flags []Flag
	// MinArgs and MaxArgs bound the positional count; MaxArgs < 0 is no
	// upper bound.
	MinArgs, MaxArgs int
	// Args are the kinds of the positionals, in order, for completion (""
	// for free text; a word list such as "list|add|remove" for a fixed
	// set).
	Args []string
}

// Parsed is the result of Parse.
type Parsed struct {
	Args  []string            // positionals, in order
	flags map[string][]string // by Flag.Names[0]; a switch has one "" per use
}

// Has reports whether flag (any spelling) was given.
func (p Parsed) Has(name string) bool { return len(p.flags[name]) > 0 }

// Value is the last value of flag name, or "".
func (p Parsed) Value(name string) string {
	v := p.flags[name]
	if len(v) == 0 {
		return ""
	}
	return v[len(v)-1]
}

// Values are all values of flag name, in order.
func (p Parsed) Values(name string) []string { return append([]string(nil), p.flags[name]...) }

// UnknownFlagError: an argument that starts with '-' is no flag of the verb.
type UnknownFlagError struct{ Flag string }

func (e *UnknownFlagError) Error() string { return fmt.Sprintf("Unknown flag: '%s'", e.Flag) }

// MissingValueError: a value flag ends the arguments.
type MissingValueError struct{ Flag string }

func (e *MissingValueError) Error() string { return fmt.Sprintf("%s requires a value", e.Flag) }

// UnexpectedValueError: a switch given as --name=value.
type UnexpectedValueError struct{ Flag string }

func (e *UnexpectedValueError) Error() string { return fmt.Sprintf("%s takes no value", e.Flag) }

// RepeatedFlagError: a flag without Repeat given twice.
type RepeatedFlagError struct{ Flag string }

func (e *RepeatedFlagError) Error() string { return fmt.Sprintf("%s given more than once", e.Flag) }

// ArgCountError: too few or too many positionals.
type ArgCountError struct {
	Got      int
	Min, Max int
	// Extra is the first positional over Max ("" when there are too few).
	Extra string
}

func (e *ArgCountError) Error() string {
	if e.Extra != "" {
		return fmt.Sprintf("Unknown argument: '%s'", e.Extra)
	}
	return fmt.Sprintf("expected at least %d argument(s), got %d", e.Min, e.Got)
}

// Parse splits argv by spec. Flags and positionals may be mixed; "--" ends
// the flags; a lone "-" is a positional. The first error wins, so a caller
// can report it the way the bash parser of the verb does.
func Parse(spec Spec, argv []string) (Parsed, error) {
	p := Parsed{flags: map[string][]string{}}
	byName := map[string]*Flag{}
	for i := range spec.Flags {
		for _, n := range spec.Flags[i].Names {
			byName[n] = &spec.Flags[i]
		}
	}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			p.Args = append(p.Args, argv[i+1:]...)
			break
		}
		if len(a) < 2 || a[0] != '-' {
			p.Args = append(p.Args, a)
			continue
		}
		name, val, hasVal := strings.Cut(a, "=")
		f, ok := byName[name]
		if !ok {
			return p, &UnknownFlagError{Flag: a}
		}
		key := f.Names[0]
		if len(p.flags[key]) > 0 && !f.Repeat {
			return p, &RepeatedFlagError{Flag: name}
		}
		switch {
		case !f.Value && hasVal:
			return p, &UnexpectedValueError{Flag: name}
		case !f.Value:
			val = ""
		case !hasVal && f.Optional:
			val = ""
		case !hasVal:
			if i+1 >= len(argv) {
				return p, &MissingValueError{Flag: name}
			}
			i++
			val = argv[i]
		}
		p.flags[key] = append(p.flags[key], val)
	}
	if n := len(p.Args); n < spec.MinArgs {
		return p, &ArgCountError{Got: n, Min: spec.MinArgs, Max: spec.MaxArgs}
	} else if spec.MaxArgs >= 0 && n > spec.MaxArgs {
		return p, &ArgCountError{Got: n, Min: spec.MinArgs, Max: spec.MaxArgs, Extra: p.Args[spec.MaxArgs]}
	}
	return p, nil
}
