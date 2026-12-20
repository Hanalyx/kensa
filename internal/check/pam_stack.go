package check

import (
	"context"
	"fmt"
	"strings"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/pamstack"
	"github.com/Hanalyx/kensa/internal/shellcapture"
)

// checkPAMStack passes when the module line the params describe sits where
// Linux-PAM runs it, with its required arguments and control, as decided by
// internal/pamstack. A missing service or an unevaluable stack fails the
// check. An invalid definition or a failed read returns an error.
//
// Params: service, type, module (required); match, args, allow_args,
// control, role, failure_of, bypass, before (optional).
// Spec: specs/check/pam-stack.spec.yaml.
func checkPAMStack(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	spec, err := pamstack.DecodeSpec(params)
	if err != nil {
		return false, "", fmt.Errorf("check pam_stack: %w", err)
	}
	v, err := pamstack.Evaluate(ctx, pamReader(transport), spec)
	if err != nil {
		return false, "", fmt.Errorf("check pam_stack: %w", err)
	}
	return v.Pass, "pam_stack: " + v.Reason, nil
}

// pamReader distinguishes confirmed absence from a denied lookup. Encode
// the file so the transport cannot trim its final newline. Only a complete
// read earns the end marker, which cannot appear in the base64 alphabet.
func pamReader(transport api.Transport) pamstack.Reader {
	return func(ctx context.Context, path string) (string, error) {
		q := shellQuote(path)
		cmd := cLocale + absentProbe + `case "$(kensa_absent ` + q + `)" in ` +
			"absent) echo kensa:pam-missing;; " +
			"present) [ -f " + q + " ] && base64 -- " + q + " && echo kensa:pam-end;; " +
			"*) exit 1;; esac"
		res, err := transport.Run(ctx, cmd)
		if err != nil {
			return "", err
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if !res.OK() {
			return "", fmt.Errorf("cannot read %s (exit %d): %s", path, res.ExitCode, brief(res.Stderr))
		}
		out := strings.TrimSuffix(res.Stdout, "\n")
		if out == "kensa:pam-missing" {
			return "", fmt.Errorf("%w: %s", pamstack.ErrNotFound, path)
		}
		data, ok := strings.CutSuffix(out, "kensa:pam-end")
		if !ok {
			return "", fmt.Errorf("incomplete read of %s", path)
		}
		content, err := shellcapture.DecodeContent(data)
		if err != nil {
			return "", fmt.Errorf("cannot decode %s: %w", path, err)
		}
		return content, nil
	}
}
