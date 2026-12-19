package filepermissions

import "sort"

// Equivalent is file_permissions' restoration equivalence (see
// [handler.RestorationEquivalence]), and it applies only to a find-based
// pre-state. Its rollback restores exactly the files it captured, so the
// read-back's "files" is compared over those members only: a file the find
// matches now that was not captured is not one the step changed, and is
// left out. A captured member that is missing from the read-back, or reads
// back different, still differs. Both lists are compared in path order.
// Every other key, and every pre-state that is not find-based or whose
// "files" cannot be read as captured, is returned unchanged.
func Equivalent(pre, post map[string]interface{}) (preForm, postForm map[string]interface{}) {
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
	kept := make([]interface{}, 0, len(preFiles))
	for _, f := range postFiles {
		path, ok := memberPath(f)
		if !ok {
			return pre, post
		}
		if members[path] {
			kept = append(kept, f)
		}
	}
	return withFiles(pre, preFiles), withFiles(post, kept)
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
