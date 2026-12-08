// Package prestatecheck refuses captured pre-state that the transaction log
// cannot keep byte for byte.
//
// The log stores [api.PreState.Data] as JSON, and Go's encoding/json writes
// every byte sequence that is not valid UTF-8 as U+FFFD. A captured file
// holding such bytes would be stored altered, and a later rollback from the
// log would write the altered bytes back while reporting success. The agent
// wire format (protobuf) cannot carry such a string at all.
//
// A pre-state is therefore refused, whole, when a string it reaches in Data
// is not valid UTF-8. The walk follows map values and string map keys,
// slices, arrays, pointers, interfaces and exported struct fields. It does
// not see the fields encoding/json promotes from an embedded unexported
// struct, nor what a json.Marshaler emits; no handler stores either. Data
// deeper than maxDepth walk steps is refused too. The refusal names the step,
// the mechanism and the Data key path. It never includes the offending bytes.
package prestatecheck

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"unicode/utf8"

	"github.com/Hanalyx/kensa/api"
)

// ErrNotUTF8 is the sentinel every refusal from this package wraps.
var ErrNotUTF8 = errors.New("captured pre-state holds text that is not valid UTF-8")

// maxDepth bounds the walk, so a cyclic value cannot recurse without end.
// It counts walk steps: each map value, element, struct field, pointer and
// interface is one, so a tree of map[string]interface{} reaches it at about
// 500 map levels. encoding/json could store a deep value that is not cyclic,
// but no handler nests Data more than a few levels, so such a value is
// refused rather than walked.
const maxDepth = 1000

// NotUTF8Error names where a pre-state holds text that is not valid UTF-8.
type NotUTF8Error struct {
	// StepIndex and Mechanism identify the pre-state.
	StepIndex int
	Mechanism string
	// Path is the Data key path of the offending string, for example
	// `content` or `files_content["/etc/pam.d/su"]`. A map key that is
	// itself not valid UTF-8 is shown as a placeholder, never as bytes.
	Path string
	// TooDeep reports that the walk stopped at its depth bound.
	TooDeep bool
}

func (e *NotUTF8Error) Error() string {
	if e.TooDeep {
		return fmt.Sprintf("pre-state of step %d (%s) is nested deeper than the check walks (%d steps, each map value, element, field, pointer and interface counting as one) at %s, so it was not checked and is refused", e.StepIndex, e.Mechanism, maxDepth, e.Path)
	}
	return fmt.Sprintf("pre-state of step %d (%s) holds text that is not valid UTF-8 at %s, so it cannot be stored byte for byte and rollback could not restore it", e.StepIndex, e.Mechanism, e.Path)
}

// Unwrap returns [ErrNotUTF8].
func (e *NotUTF8Error) Unwrap() error { return ErrNotUTF8 }

// PreStates returns a *NotUTF8Error for the first pre-state, in bundle
// order, whose Data holds a string that is not valid UTF-8, or nil.
func PreStates(pre []api.PreState) error {
	for _, p := range pre {
		if path, deep, bad := Data(p.Data); bad {
			return &NotUTF8Error{StepIndex: p.StepIndex, Mechanism: p.Mechanism, Path: path, TooDeep: deep}
		}
	}
	return nil
}

// Data reports whether data holds a string that is not valid UTF-8, and
// where. Map keys are visited in sorted order, so the path is stable.
func Data(data map[string]interface{}) (path string, tooDeep, bad bool) {
	if data == nil {
		return "", false, false
	}
	return walk(reflect.ValueOf(data), "", 0)
}

func walk(v reflect.Value, path string, depth int) (string, bool, bool) {
	if depth > maxDepth {
		return orRoot(path), true, true
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return "", false, false
		}
		return walk(v.Elem(), path, depth+1)
	case reflect.String:
		if !utf8.ValidString(v.String()) {
			return orRoot(path), false, true
		}
	case reflect.Map:
		keys := v.MapKeys()
		sortKeys(keys)
		for _, k := range keys {
			kp := keyPath(path, k)
			if k.Kind() == reflect.String && !utf8.ValidString(k.String()) {
				return kp, false, true
			}
			if p, deep, bad := walk(v.MapIndex(k), kp, depth+1); bad {
				return p, deep, true
			}
		}
	case reflect.Slice, reflect.Array:
		// A byte slice is encoded as base64, which keeps every byte.
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return "", false, false
		}
		for i := 0; i < v.Len(); i++ {
			if p, deep, bad := walk(v.Index(i), path+"["+strconv.Itoa(i)+"]", depth+1); bad {
				return p, deep, true
			}
		}
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			if !t.Field(i).IsExported() {
				continue
			}
			if p, deep, bad := walk(v.Field(i), join(path, t.Field(i).Name), depth+1); bad {
				return p, deep, true
			}
		}
	}
	return "", false, false
}

// keyPath renders a map key: bare at the top level when it is a plain
// identifier, quoted in brackets otherwise.
func keyPath(parent string, k reflect.Value) string {
	if k.Kind() != reflect.String {
		return parent + "[" + fmt.Sprint(k.Interface()) + "]"
	}
	s := k.String()
	if !utf8.ValidString(s) {
		return parent + "[<key not valid UTF-8>]"
	}
	if plain(s) {
		return join(parent, s)
	}
	return parent + "[" + strconv.Quote(s) + "]"
}

func join(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "." + name
}

func orRoot(path string) string {
	if path == "" {
		return "the pre-state root"
	}
	return path
}

func plain(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r == '_' || r == '-' || ('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') || ('0' <= r && r <= '9')) {
			return false
		}
	}
	return true
}

// sortKeys orders string keys bytewise and other keys by their printed form.
func sortKeys(keys []reflect.Value) {
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.Kind() == reflect.String && b.Kind() == reflect.String {
			return a.String() < b.String()
		}
		return fmt.Sprint(a.Interface()) < fmt.Sprint(b.Interface())
	})
}
