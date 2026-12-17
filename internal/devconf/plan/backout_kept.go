package plan

// What a kept back-out undoes, compared with a plan's own (device config
// plan, D111 point 3): a back-out kept from an earlier plan of the same pull
// stands in for the back-out of a later plan only when it holds every line of
// that plan's back-out. The lines are compared, never the names of the
// sections: a block edited between two plans changes the lines of a section
// that keeps its name.
//
// The comparison reads the text that was stored (a secret is never in it, and
// nothing derived from one is kept: nothing but the text is compared, in
// memory).

import (
	"regexp"
	"slices"
	"strings"

	"github.com/rett/tacctl/internal/devconf"
)

// reMarked is a word of a statement that stands for a name tacctl does not
// hold: a community, a trap group, the login message. Two plans can give the
// same mark to different objects (the labels count the rendering's strings),
// so a line that holds one is never taken for the same line of another plan.
var reMarked = regexp.MustCompile(`<(secret|other|group|message)[:> ]`)

// reWTINumber is the number a checklist row of a WTI back-out starts with.
var reWTINumber = regexp.MustCompile(`^#\s*[0-9]+\.\s*`)

// backoutWrapper reports a line around the statements of a region: it is the
// same for every plan, but for the commit's stamp.
func backoutWrapper(l string) bool {
	switch l {
	case "configure exclusive", "configure terminal", "end", "show | compare | no-more", "commit check":
		return true
	}
	return strings.HasPrefix(l, "commit confirmed ")
}

// backoutNotePrefix starts the comment that heads a Junos back-out region; a
// plan of the blocks only adds its words to it, and the comment is no
// statement of what the back-out undoes.
const backoutNotePrefix = "# back-out: the statements as the pull showed them"

// backoutKeys are the lines of a back-out that say what it undoes: every line
// of its region but the wrapper's, comments included (a note that a value is
// to be typed by hand is a step), an IOS leaf under the header it belongs to.
func backoutKeys(vendor string, lines []string) []string {
	var out []string
	ctx := ""
	for _, l := range lines {
		l = strings.TrimRight(l, " \t")
		if l == "" || backoutWrapper(l) || strings.HasPrefix(l, backoutNotePrefix) {
			continue
		}
		switch vendor {
		case devconf.FamilyIOS:
			if !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "!") {
				ctx = l
			} else if strings.HasPrefix(l, " ") {
				l = ctx + "\x00" + l
			}
		case devconf.FamilyWTI:
			l = reWTINumber.ReplaceAllString(l, "#")
		}
		out = append(out, l)
	}
	return out
}

// storedRegion are the lines of a stored back-out's region: between the two
// banners of a Junos or IOS text, the whole text of a WTI unit's (which has
// no such banners, and whose region lines are all in it).
func storedRegion(vendor, text string) []string {
	lines := strings.Split(text, "\n")
	if vendor == devconf.FamilyWTI {
		return lines
	}
	var out []string
	in := false
	for _, l := range lines {
		switch {
		case strings.Contains(l, "BACK-OUT FROM HERE:"):
			in = true
		case strings.Contains(l, "BACK-OUT TO HERE:"):
			in = false
		case in:
			out = append(out, l)
		}
	}
	return out
}

// KeptBackout is how a kept back-out (the text StoredBackout made of an
// earlier plan) and the back-out of the plan d stand to each other.
type KeptBackout struct {
	// Undoes: the kept back-out holds every line of the plan's own, so it
	// undoes the plan too and may stand for it. False for a plan whose
	// back-out holds a line that stands for a name tacctl does not hold (the
	// lines cannot be told from another plan's), and for a plan whose own
	// back-out is not kept.
	Undoes bool
	// Loses: the kept back-out holds a line the plan's own lacks, so replacing
	// it with the plan's own takes away the undo of that line.
	Loses bool
}

// CompareKeptBackout compares the back-out text kept from an earlier plan with
// the back-out of d, line by line.
func CompareKeptBackout(kept string, d Delta, h Header, w Wrapper) KeptBackout {
	if d.Empty() || !d.backoutKept() {
		return KeptBackout{}
	}
	var own []string
	for _, l := range BackoutLines(d.kept(), h, w) {
		own = append(own, l.Text)
	}
	ownKeys := backoutKeys(d.Vendor, own)
	keptKeys := backoutKeys(d.Vendor, storedRegion(d.Vendor, kept))
	if len(ownKeys) == 0 || len(keptKeys) == 0 {
		return KeptBackout{}
	}
	in := slices.Contains[[]string]
	var r KeptBackout
	r.Undoes = true
	for _, k := range ownKeys {
		if reMarked.MatchString(k) || !in(keptKeys, k) {
			r.Undoes = false
			break
		}
	}
	for _, k := range keptKeys {
		if !in(ownKeys, k) {
			r.Loses = true
			break
		}
	}
	return r
}
