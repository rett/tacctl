package lifecycle

// What the step "leave every other file untouched" says about the blocks: a
// target older than 0.2.31 converts the Junos blocks 0.2.31 added (the pages
// of the upgrading guide and the manual page say so), so the step names "the
// other blocks" as formats the target reads when the plan converts a block
// file, and "the blocks" when there is none to convert.

import (
	"strings"
	"testing"
)

func untouchedLine(t *testing.T, p *RollbackPlan) string {
	t.Helper()
	for _, st := range p.Steps {
		if st.Title == "leave every other file untouched" && len(st.Lines) > 0 {
			return st.Lines[0]
		}
	}
	t.Fatalf("no step 'leave every other file untouched':\n%s", planText(p))
	return ""
}

func TestRollbackUntouchedStepNamesTheOtherBlocksWhenBlocksAreConverted(t *testing.T) {
	for _, target := range []string{RollbackTarget0230, RollbackTarget0229, RollbackTarget0228} {
		s := newRBSandbox(t)
		s.blocksState()
		s.in.Target = target
		p, err := PlanRollback(s.in)
		if err != nil {
			t.Fatal(err)
		}
		if line := untouchedLine(t, p); !strings.Contains(line, "the reports in the users' homes, the other blocks, the apply state directory") {
			t.Errorf("%s with converted blocks: %q", target, line)
		}

		s = newRBSandbox(t)
		s.in.Target = target
		p, err = PlanRollback(s.in)
		if err != nil {
			t.Fatal(err)
		}
		if line := untouchedLine(t, p); !strings.Contains(line, "the reports in the users' homes, the blocks, the apply state directory") {
			t.Errorf("%s with no block to convert: %q", target, line)
		}
	}
}
