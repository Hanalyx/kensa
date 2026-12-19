package filepermissions

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// removedMarker introduces, in a find-based rollback's Detail, the JSON list
// of captured members the rollback found no longer existing, and so did not
// restore.
const removedMarker = "removed since capture: "

// Equivalent is file_permissions' restoration equivalence (see
// [handler.RestorationEquivalence]), and it applies only to a find-based
// pre-state. Its rollback restores exactly the files it captured, so the
// read-back's "files" is compared over those members only:
//
//   - a file the find matches now that was not captured is not one the step
//     changed, and is left out;
//   - a captured member missing from the read-back is left out only when the
//     step's own rollback reported it removed since capture (rollbackDetail,
//     read strictly by RemovedMembers, and naming only captured members):
//     no attribute is left to restore, and file_permissions never deletes a
//     file. A member missing for any other reason, such as one the rollback
//     left outside the find's filter, still differs;
//   - a captured member that reads back different still differs.
//
// Both lists are compared in path order. Every other key, and every
// pre-state that is not find-based or whose "files" cannot be read as
// captured, is returned unchanged.
func Equivalent(pre, post map[string]interface{}, rollbackDetail string) (preForm, postForm map[string]interface{}) {
	if findBased, _ := pre["find_based"].(bool); !findBased {
		return pre, post
	}
	preFiles, ok := pre["files"].([]interface{})
	if !ok {
		return pre, post
	}
	postFiles, ok := post["files"].([]interface{})
	if !ok {
		return pre, post
	}
	members := make(map[string]bool, len(preFiles))
	for _, f := range preFiles {
		path, ok := memberPath(f)
		if !ok {
			return pre, post
		}
		members[path] = true
	}
	present := make(map[string]bool, len(postFiles))
	kept := make([]interface{}, 0, len(preFiles))
	for _, f := range postFiles {
		path, ok := memberPath(f)
		if !ok {
			return pre, post
		}
		present[path] = true
		if members[path] {
			kept = append(kept, f)
		}
	}
	// Only this step's rollback can excuse a missing member, and only with a
	// list of its own captured members: a list naming any other path is
	// not this rollback's, and excuses nothing.
	removed := RemovedMembers(rollbackDetail)
	for p := range removed {
		if !members[p] {
			removed = nil
			break
		}
	}
	compared := make([]interface{}, 0, len(preFiles))
	for _, f := range preFiles {
		path, _ := memberPath(f)
		if !present[path] && removed[path] {
			continue
		}
		compared = append(compared, f)
	}
	return withFiles(pre, compared), withFiles(post, kept)
}

// removedPrefix is the text a find-based rollback's Detail must hold before
// removedMarker: the sentence restoredDetail writes, with its two counts.
var removedPrefix = regexp.MustCompile(`^file_permissions: restored ([0-9]+) file\(s\) to captured pre-state; ([1-9][0-9]*) captured file\(s\) no longer exist and had nothing to restore, $`)

// RemovedMembers reads the members a find-based rollback reported removed
// since capture from its Detail, strictly: removedMarker must occur exactly
// once, after exactly the sentence restoredDetail writes; the JSON list
// after it must decode to as many distinct, non-empty paths as that sentence
// counts; and only an engine annotation (text starting "; " or " [") may
// follow it. Anything else reports none, so a malformed Detail excuses no
// missing member.
func RemovedMembers(detail string) map[string]bool {
	if strings.Count(detail, removedMarker) != 1 {
		return nil
	}
	head, list, _ := strings.Cut(detail, removedMarker)
	m := removedPrefix.FindStringSubmatch(head)
	if m == nil {
		return nil
	}
	want, err := strconv.Atoi(m[2])
	if err != nil {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(list))
	var paths []string
	if err := dec.Decode(&paths); err != nil || len(paths) != want {
		return nil
	}
	if rest := list[dec.InputOffset():]; rest != "" && !strings.HasPrefix(rest, "; ") && !strings.HasPrefix(rest, " [") {
		return nil
	}
	removed := make(map[string]bool, len(paths))
	for _, p := range paths {
		if p == "" || removed[p] {
			return nil
		}
		removed[p] = true
	}
	return removed
}

// memberPath is the path of one captured member record.
func memberPath(f interface{}) (string, bool) {
	record, ok := f.(map[string]interface{})
	if !ok {
		return "", false
	}
	path, ok := record["path"].(string)
	return path, ok
}

// withFiles returns a copy of data whose "files" is files in path order.
func withFiles(data map[string]interface{}, files []interface{}) map[string]interface{} {
	sorted := make([]interface{}, len(files))
	copy(sorted, files)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, _ := memberPath(sorted[i])
		b, _ := memberPath(sorted[j])
		return a < b
	})
	form := make(map[string]interface{}, len(data))
	for k, v := range data {
		form[k] = v
	}
	form["files"] = sorted
	return form
}
