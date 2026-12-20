package pamstack

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// PAMDir is the directory Linux-PAM reads service files from.
const PAMDir = "/etc/pam.d"

// MaxIncludeDepth bounds include and substack nesting. Linux-PAM allows
// deeper nesting; a stack nested deeper than this is reported as one this
// package cannot evaluate, which fails the check rather than passing it.
const MaxIncludeDepth = 4

// ErrNotFound signals a confirmed missing PAM file. A read failure
// remains an error, so it cannot be mistaken for a missing service.
var ErrNotFound = errors.New("pamstack: file not found")

// Reader returns the exact bytes of the file at path.
type Reader func(ctx context.Context, path string) (string, error)

// ServicePath is the file Linux-PAM reads for a service or an include name.
func ServicePath(name string) string {
	if strings.HasPrefix(name, "/") {
		return name
	}
	return PAMDir + "/" + name
}

// Handler is one entry of a flattened stack. Level is the substack depth.
// A Substack entry marks where a substack starts; Linux-PAM keeps such an
// entry in the chain but never runs it.
type Handler struct {
	Level    int
	Substack bool
	Line     *Line
}

// Stack is one type's flattened module chain, as Linux-PAM builds it.
type Stack struct {
	Type     string
	Handlers []Handler
}

// Unevaluable describes why a stack cannot be evaluated. Missing is set when
// the service file itself does not exist.
type Unevaluable struct {
	Missing bool
	Reason  string
}

func (u *Unevaluable) Error() string { return u.Reason }

// Build reads the service file and every file it includes, and returns the
// flattened chain of the given type. It returns an *Unevaluable error when
// the stack cannot be evaluated, and any other error when the reader failed.
func Build(ctx context.Context, read Reader, service, typ string) (*Stack, error) {
	b := &builder{ctx: ctx, read: read, typ: typ, stack: &Stack{Type: typ}}
	if err := b.load(ServicePath(service), 0, 0, nil, true); err != nil {
		return nil, err
	}
	if err := b.stack.checkJumps(); err != nil {
		return nil, err
	}
	return b.stack, nil
}

type builder struct {
	ctx   context.Context
	read  Reader
	typ   string
	stack *Stack
}

func (b *builder) load(path string, level, depth int, chain []string, top bool) error {
	if err := b.ctx.Err(); err != nil {
		return err
	}
	for _, p := range chain {
		if p == path {
			return &Unevaluable{Reason: fmt.Sprintf("include cycle through %s", path)}
		}
	}
	if depth > MaxIncludeDepth {
		return &Unevaluable{Reason: fmt.Sprintf("includes nest deeper than %d at %s", MaxIncludeDepth, path)}
	}
	content, err := b.read(b.ctx, path)
	switch {
	case errors.Is(err, ErrNotFound):
		if top {
			return &Unevaluable{Missing: true, Reason: fmt.Sprintf("cannot read %s", path)}
		}
		return &Unevaluable{Reason: fmt.Sprintf("cannot read included file %s", path)}
	case err != nil:
		return err
	}
	if strings.IndexByte(content, 0) >= 0 {
		return &Unevaluable{Reason: fmt.Sprintf("cannot evaluate %s: NUL byte", path)}
	}
	chain = append(append([]string(nil), chain...), path)
	for _, l := range ParseFile(path, content) {
		if l.Err != "" && (l.Type == "" || l.Type == b.typ) {
			return &Unevaluable{Reason: fmt.Sprintf("cannot evaluate %s: %s", l.Where(), l.Err)}
		}
		if l.Kind != kindAtInclude && l.Type != b.typ {
			continue
		}
		switch l.Kind {
		case kindAtInclude:
			// Debian's libpam reads @include; stock Linux-PAM does not, and
			// fails every request to a service whose file has one.
			return &Unevaluable{Reason: fmt.Sprintf("cannot evaluate %s: stock Linux-PAM does not read @include and fails the whole service", l.Where())}
		case kindInclude:
			if err := b.load(ServicePath(l.Module), level, depth+1, chain, false); err != nil {
				return err
			}
		case kindSubstack:
			b.stack.Handlers = append(b.stack.Handlers, Handler{Level: level, Substack: true, Line: l})
			if err := b.load(ServicePath(l.Module), level+1, depth+1, chain, false); err != nil {
				return err
			}
		default:
			b.stack.Handlers = append(b.stack.Handlers, Handler{Level: level, Line: l})
		}
	}
	return nil
}

// checkJumps reports a jump that would run past the end of its stack or
// substack. Linux-PAM logs "bad jump in stack" and fails such a stack when
// the jump is taken; this package refuses to evaluate it at all.
func (s *Stack) checkJumps() error {
	for i, h := range s.Handlers {
		if h.Substack {
			continue
		}
		for _, a := range h.Line.acts {
			if a > 0 {
				if _, left := s.jump(i, int(a)); left > 0 {
					return &Unevaluable{Reason: fmt.Sprintf("cannot evaluate %s: a jump of %d runs past the end of the stack", h.Line.Where(), a)}
				}
			}
		}
	}
	return nil
}

// jump skips n modules after handler i, counting a substack and everything
// in it as one module. It returns the index of the last handler skipped (i
// when none) and how many skips could not be made.
func (s *Stack) jump(i, n int) (last, left int) {
	level := s.Handlers[i].Level
	last = i
	for last+1 < len(s.Handlers) && s.Handlers[last+1].Level >= level && n > 0 {
		for {
			last++
			if !(last+1 < len(s.Handlers) && s.Handlers[last+1].Level > level) {
				break
			}
		}
		n--
	}
	return last, n
}

// endOfLevel returns the index after the last handler of handler i's stack
// or substack: where "done" and "die" resume.
func (s *Stack) endOfLevel(i int) int {
	level := s.Handlers[i].Level
	j := i
	for j+1 < len(s.Handlers) && s.Handlers[j+1].Level >= level {
		j++
	}
	return j + 1
}
