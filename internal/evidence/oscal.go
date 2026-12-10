package evidence

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// OSCALAssessmentResults is the top-level wrapper for an OSCAL
// Assessment Results document (OSCAL 1.0.6).
type OSCALAssessmentResults struct {
	AssessmentResults oscalAssessmentResultsBody `json:"assessment-results"`
}

type oscalAssessmentResultsBody struct {
	UUID       string           `json:"uuid"`
	Metadata   oscalMetadata    `json:"metadata"`
	ImportAP   oscalImportAP    `json:"import-ap"`
	Results    []oscalResult    `json:"results"`
	BackMatter *oscalBackMatter `json:"back-matter,omitempty"`
}

// oscalBackMatter holds embedded resources — raw check output, base64-encoded —
// referenced from relevant-evidence by href. The OSCAL-sanctioned home for
// arbitrary/large blobs.
type oscalBackMatter struct {
	Resources []oscalResource `json:"resources"`
}

type oscalResource struct {
	UUID   string       `json:"uuid"`
	Title  string       `json:"title,omitempty"`
	Base64 *oscalBase64 `json:"base64,omitempty"`
}

type oscalBase64 struct {
	MediaType string `json:"media-type,omitempty"`
	Value     string `json:"value"`
}

type oscalMetadata struct {
	Title        string `json:"title"`
	LastModified string `json:"last-modified"`
	Version      string `json:"version"`
	OSCALVersion string `json:"oscal-version"`
}

type oscalImportAP struct {
	Href string `json:"href"`
}

type oscalResult struct {
	UUID             string                `json:"uuid"`
	Title            string                `json:"title"`
	Description      string                `json:"description"`
	Start            string                `json:"start"`
	End              string                `json:"end"`
	ReviewedControls oscalReviewedControls `json:"reviewed-controls"`
	Findings         []oscalFinding        `json:"findings"`
	Observations     []oscalObservation    `json:"observations"`
}

type oscalReviewedControls struct {
	ControlSelections []oscalControlSelection `json:"control-selections"`
}

type oscalControlSelection struct {
	IncludeAll      *oscalIncludeAll  `json:"include-all,omitempty"`
	IncludeControls []oscalControlRef `json:"include-controls,omitempty"`
}

// oscalIncludeAll is OSCAL's "all controls" selector — serialized as an empty
// object. See [controlSelection] for when it is emitted.
type oscalIncludeAll struct{}

// controlSelection builds the one reviewed-controls control-selection for a
// result. With mapped controls it emits include-controls; with none it emits
// include-all. The fallback is mandatory, not cosmetic: `reviewed-controls` is
// required on every OSCAL result and a control-selection MUST select either
// include-all or a non-empty include-controls (minItems 1) — an empty
// include-controls is schema-invalid. A whole-host scan always has some mapped
// rule so it never hits this, but a single-rule OSCAL document (the per-rule UI
// expansion) of a rule with no FrameworkRefs would otherwise emit invalid
// OSCAL. include-all is the conventional "no specific control subset enumerated"
// signal; a consumer reads it as "this result reviewed no framework-mapped
// control", with the rule's own objective carried on the finding target-id.
func controlSelection(refs []oscalControlRef) oscalControlSelection {
	if len(refs) == 0 {
		return oscalControlSelection{IncludeAll: &oscalIncludeAll{}}
	}
	return oscalControlSelection{IncludeControls: refs}
}

type oscalControlRef struct {
	ControlID string `json:"control-id"`
}

type oscalFinding struct {
	UUID                string                    `json:"uuid"`
	Title               string                    `json:"title"`
	Description         string                    `json:"description"`
	Target              oscalFindingTarget        `json:"target"`
	RelatedObservations []oscalRelatedObservation `json:"related-observations"`
}

type oscalFindingTarget struct {
	Type     string            `json:"type"`
	TargetID string            `json:"target-id"`
	Status   oscalTargetStatus `json:"status"`
}

type oscalTargetStatus struct {
	State   string `json:"state"`
	Reason  string `json:"reason,omitempty"`
	Remarks string `json:"remarks,omitempty"`
}

type oscalRelatedObservation struct {
	ObservationUUID string `json:"observation-uuid"`
}

type oscalObservation struct {
	UUID             string                  `json:"uuid"`
	Description      string                  `json:"description"`
	Methods          []string                `json:"methods"`
	Subjects         []oscalSubject          `json:"subjects,omitempty"`
	Collected        string                  `json:"collected"`
	RelevantEvidence []oscalRelevantEvidence `json:"relevant-evidence"`
}

// oscalSubject identifies what an observation assessed — here, the host, as an
// inventory item.
type oscalSubject struct {
	SubjectUUID string `json:"subject-uuid"`
	Type        string `json:"type"`
}

type oscalRelevantEvidence struct {
	Description string      `json:"description"`
	Href        string      `json:"href,omitempty"`
	Props       []oscalProp `json:"props,omitempty"`
	// Remarks is OSCAL markup-multiline (no value pattern), so it is the
	// conformant home for verbatim multi-line content — e.g. a check's command,
	// which is frequently a multi-line shell script and therefore CANNOT go in a
	// prop value (those are single-line StringDatatype tokens, pattern
	// ^\S(.*\S)?$).
	Remarks string `json:"remarks,omitempty"`
}

// oscalValidToken reports whether v is a legal OSCAL StringDatatype value —
// the constraint on every prop value (pattern ^\S(.*\S)?$): non-empty, no
// leading/trailing whitespace, and no interior line terminator (`.` does not
// match \n/\r in ECMA-262 regex, so a multi-line value can never satisfy the
// pattern). Props that fail this are dropped rather than emitted as
// schema-invalid OSCAL; the content still survives in remarks/description.
func oscalValidToken(v string) bool {
	if v == "" || v != strings.TrimSpace(v) {
		return false
	}
	return !strings.ContainsAny(v, "\n\r\u2028\u2029")
}

type oscalProp struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	// NS qualifies a non-OSCAL-standard prop name with the owning vocabulary's
	// namespace, per the OSCAL prop model. Kensa's custom props carry
	// [kensaOSCALNamespace]; omitted for OSCAL-standard names.
	NS string `json:"ns,omitempty"`
}

// kensaOSCALNamespace is the namespace URI Kensa stamps on every non-standard
// OSCAL prop (signing-key-id, transaction-id, …) so it does not squat in the
// OSCAL default namespace. Part of the public OSCAL artifact contract.
const kensaOSCALNamespace = "https://hanalyx.com/kensa/ns/oscal/v1/"

// oscalControlID renders a framework reference as a valid OSCAL control-id
// token. OSCAL control-id must match `^(\p{L}|_)(\p{L}|\p{N}|[.\-_])*$` — it
// must start with a letter/underscore and may otherwise contain only letters,
// digits, '.', '-', '_'. Two corpus realities violate this raw:
//   - native ids like CIS "3.3.1" or PCI "2.2.6" start with a digit — fixed by
//     prefixing the framework id (which starts with a letter), which also
//     disambiguates which framework a control belongs to in one
//     include-controls list;
//   - NIST 800-53 enhancement notation like "AU-5(2)" / "AC-11(1)" carries
//     PARENTHESES, which the token charset forbids — fixed by sanitizeOSCALToken
//     mapping '(' to the OSCAL enhancement dot-separator ("AU-5.2") and dropping
//     ')'.
func oscalControlID(ref api.FrameworkRef) string {
	raw := ref.ControlID
	if ref.FrameworkID != "" {
		raw = ref.FrameworkID + "-" + ref.ControlID
	}
	return sanitizeOSCALToken(raw)
}

// sanitizeOSCALToken coerces s into a valid OSCAL token (pattern above). Legal
// runes pass through; '(' becomes '.' and ')' is dropped (so the NIST
// enhancement "AU-5(2)" reads as the OSCAL-idiomatic "AU-5.2"); any other
// illegal rune becomes '_'. If the result is empty or does not start with a
// letter/underscore, it is prefixed with '_' so the first-char constraint holds.
func sanitizeOSCALToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' || r == '_':
			b.WriteRune(r)
		case r == '(':
			b.WriteRune('.')
		case r == ')':
			// dropped — the '(' already became the dot separator
		default:
			b.WriteRune('_')
		}
	}
	out := b.String()
	if out == "" {
		return "_"
	}
	if first := []rune(out)[0]; !unicode.IsLetter(first) && first != '_' {
		out = "_" + out
	}
	return out
}

// hostSubjectUUID derives a stable subject UUID for a host id. A v5 (SHA-1)
// UUID is deterministic per host (so re-emitting an assessment for the same
// host yields the same subject) and satisfies the OSCAL uuid pattern (version
// nibble 5 ∈ [45]; RFC4122 variant).
func hostSubjectUUID(hostID string) string {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("kensa-host:"+hostID)).String()
}

// targetStatus maps an envelope to the OSCAL finding status. Only a
// committed transaction whose post-apply re-check ran and passed is
// "satisfied": that signed re-check result is what shows the control is
// met. A commit the re-check did not verify is "not-satisfied" with reason
// "other", because the change was applied but nothing showed it took
// effect. Every other decision is "not-satisfied".
func targetStatus(envelope *api.EvidenceEnvelope) oscalTargetStatus {
	switch {
	case RecheckVerified(envelope):
		return oscalTargetStatus{State: "satisfied"}
	case envelope.Decision == api.StatusCommitted:
		return oscalTargetStatus{State: "not-satisfied", Reason: "other",
			Remarks: "The change was applied, but the rule's check did not verify it after the apply."}
	}
	return oscalTargetStatus{State: "not-satisfied"}
}

// outcomeStatus is the finding status for an envelope written beside the
// rule's outcome from the run that produced it. That run re-checks a pass
// after a later rule may have changed the host, after the envelope was
// signed, so the outcome can say the rule no longer passes while the signed
// record shows a passing re-check. Such a record is never exported
// satisfied. A record the envelope already shows not satisfied keeps its
// own status.
func outcomeStatus(envelope *api.EvidenceEnvelope, outcome *api.RuleOutcome) oscalTargetStatus {
	status := targetStatus(envelope)
	if outcome == nil || outcome.Status == api.CompliancePass || status.State != "satisfied" {
		return status
	}
	reason := "other"
	if outcome.Status == api.ComplianceFail {
		reason = "fail"
	}
	remarks := "The signed record shows the rule's check passed after the apply, but this run reports the rule " + string(outcome.Status)
	if outcome.Detail != "" {
		remarks += ": " + outcome.Detail
	}
	return oscalTargetStatus{State: "not-satisfied", Reason: reason, Remarks: remarks}
}

// ExportOSCAL converts envelope to an OSCAL Assessment Results document.
// The returned bytes are valid JSON. The finding status comes from the
// envelope alone: a stored envelope carries no record of a revision the
// run that produced it made after signing (see [WriteOSCALForOutcome]).
func ExportOSCAL(envelope *api.EvidenceEnvelope) ([]byte, error) {
	if envelope == nil {
		return nil, fmt.Errorf("evidence: ExportOSCAL: nil envelope")
	}
	return exportOSCAL(envelope, targetStatus(envelope))
}

func exportOSCAL(envelope *api.EvidenceEnvelope, status oscalTargetStatus) ([]byte, error) {

	docUUID := uuid.New().String()
	findingUUID := uuid.New().String()
	observationUUID := uuid.New().String()
	now := time.Now().UTC().Format(time.RFC3339)

	startStr := envelope.StartedAt.UTC().Format(time.RFC3339)
	endStr := envelope.FinishedAt.UTC().Format(time.RFC3339)
	txnIDStr := envelope.TransactionID.String()

	// Build control selections from FrameworkRefs. control-id is the
	// framework-prefixed token (see oscalControlID) so digit-leading native
	// ids (CIS "3.3.1", PCI "2.2.6") are valid OSCAL tokens.
	var controlRefs []oscalControlRef
	for _, ref := range envelope.FrameworkRefs {
		controlRefs = append(controlRefs, oscalControlRef{ControlID: oscalControlID(ref)})
	}

	observation := oscalObservation{
		UUID:        observationUUID,
		Description: fmt.Sprintf("Pre-state captured: %d steps", len(envelope.PreStateBundle)),
		// TEST: the remediation was applied and validated by exercising the
		// host, not merely examining static documentation.
		Methods: []string{"TEST"},
		Subjects: []oscalSubject{
			{SubjectUUID: hostSubjectUUID(envelope.HostID), Type: "inventory-item"},
		},
		Collected: startStr,
		RelevantEvidence: []oscalRelevantEvidence{
			{
				Description: fmt.Sprintf("Evidence envelope signed by key %s", envelope.SigningKeyID),
				Props: []oscalProp{
					{Name: "signing-key-id", Value: envelope.SigningKeyID, NS: kensaOSCALNamespace},
					{Name: "transaction-id", Value: txnIDStr, NS: kensaOSCALNamespace},
				},
			},
		},
	}

	finding := oscalFinding{
		UUID:        findingUUID,
		Title:       envelope.RuleID,
		Description: fmt.Sprintf("Transaction decision: %s", envelope.Decision),
		Target: oscalFindingTarget{
			Type:     "objective-id",
			TargetID: envelope.RuleID,
			Status:   status,
		},
		RelatedObservations: []oscalRelatedObservation{
			{ObservationUUID: observationUUID},
		},
	}

	result := oscalResult{
		UUID:        txnIDStr,
		Title:       fmt.Sprintf("%s on %s", envelope.RuleID, envelope.HostID),
		Description: "Automated remediation result from Kensa",
		Start:       startStr,
		End:         endStr,
		ReviewedControls: oscalReviewedControls{
			ControlSelections: []oscalControlSelection{
				controlSelection(controlRefs),
			},
		},
		Findings:     []oscalFinding{finding},
		Observations: []oscalObservation{observation},
	}

	doc := OSCALAssessmentResults{
		AssessmentResults: oscalAssessmentResultsBody{
			UUID: docUUID,
			Metadata: oscalMetadata{
				Title:        "Kensa Assessment Results",
				LastModified: now,
				Version:      "1.0.0",
				OSCALVersion: "1.0.6",
			},
			ImportAP: oscalImportAP{Href: "#"},
			Results:  []oscalResult{result},
		},
	}

	b, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("evidence: ExportOSCAL: marshal: %w", err)
	}
	return b, nil
}

// WriteOSCAL encodes envelope as an OSCAL Assessment Results document
// and writes it to w.
func WriteOSCAL(w io.Writer, envelope *api.EvidenceEnvelope) error {
	b, err := ExportOSCAL(envelope)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// WriteOSCALForOutcome writes envelope as WriteOSCAL does, but with the
// finding status also bounded by outcome, the rule's outcome from the run
// that produced the envelope: when outcome is not a pass, the finding is
// not satisfied, with a remark naming the outcome and its detail. A nil
// outcome leaves the envelope's own status.
func WriteOSCALForOutcome(w io.Writer, envelope *api.EvidenceEnvelope, outcome *api.RuleOutcome) error {
	if envelope == nil {
		return fmt.Errorf("evidence: WriteOSCALForOutcome: nil envelope")
	}
	b, err := exportOSCAL(envelope, outcomeStatus(envelope, outcome))
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
