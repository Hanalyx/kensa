# Reviewing Kensa changes

This guide is for whoever reviews a pull request to Kensa, human or agent.
CI is the gate for everything a check can decide. Review covers what CI
cannot. Review the diff once; on a re-review, look only at what changed.

## What counts as a defect

Report these, most severe first.

1. **False PASS.** A check reports compliant when the host is not. This
   includes a check that reads a file, command or database that failed, was
   denied or was cut short, and treats the missing answer as compliance. A
   read that did not complete must give ERROR.
2. **False success after a change.** A remediation or rollback reports
   success, or reports the host unchanged, while the host differs from what
   was captured.
3. **Unrestorable change.** A change that mutates the host without capturing
   enough state to restore it, and does not refuse before mutating.
4. **Injection.** A rule parameter, file name or other host-controlled string
   that reaches a shell without quoting or an allowlist, or host output that
   can forge the lines a parser reads back.
5. **Unverified privilege.** Anything run as root that was not verified
   first, or a path where a non-root user can change what root runs.
6. **Untested platform.** Behavior that differs on a supported platform
   (RHEL, Rocky, Alma and Oracle Linux 8, 9 and 10; Ubuntu 22.04, 24.04 and
   26.04) with no test or measured evidence for that platform.
7. **Public contract change without its record.** A change to exit codes,
   JSON output, the `api/` package or rule schema that has no spec update or
   CHANGELOG entry.
8. **A test that cannot fail.** A new test that would still pass if the
   change it guards were reverted.

## What a finding needs

- The file and line.
- A concrete failure: the input or host state, and the wrong result.
- Why the existing tests and CI do not catch it.

A finding without a concrete failure is a question, not a defect.

## What to skip

- Anything CI already checks: formatting, lint, spec coverage, static
  linking, portability builds.
- Generated files such as `*.pb.go`, and `go.sum`.
- Style and naming. Report at most five such items, labeled **Nit**. A nit
  never blocks a merge and never starts another review round.

## Outcome

Each finding is either fixed, or closed with a stated reason. One review
round per change: after fixes, check only that each accepted finding is
fixed and nothing else changed.
