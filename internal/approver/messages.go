// Typed bodies for the Go-helper protocol (S6, R11). wire.go carries the frame
// and both sides' kinds; this file gives each kind one strict body, so a member
// the protocol does not define, a duplicate, a case variant and a non-canonical
// byte string are refused before any value is trusted.

package approver

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// HelloBody is the hello message: the peer's security epoch (S6).
type HelloBody struct {
	Epoch int `json:"epoch"`
}

// ApproveBody is the approve message: the sealed plan, whether the explainer
// modelled the change, and the minimum assurance the plan's tier requires
// (SEC-001). Sealed is standard base64 with padding on the wire.
type ApproveBody struct {
	Epoch             int    `json:"epoch"`
	ExplainerModelled bool   `json:"explainer_modelled"`
	MinAssurance      string `json:"min_assurance"`
	Sealed            []byte `json:"sealed"` // standard base64 with padding on the wire
}

// ResultBody is the result message: what the helper did, which key answered,
// whether the opt-in let a password count as presence, a refusal name, the retry
// delay, the signature and the HTTP status.
type ResultBody struct {
	KeyClass           *KeyClass `json:"key_class"`
	Outcome            string    `json:"outcome"`
	PasswordAsPresence bool      `json:"password_as_presence"`
	Refusal            string    `json:"refusal"`
	RetryAfterSeconds  int       `json:"retry_after_seconds"`
	Signature          []byte    `json:"signature"` // null when absent
	Status             int       `json:"status"`
}

// PublicKeyBody is one key in the public_keys message: its class and its 65-byte
// X9.63 uncompressed P-256 point, base64-encoded on the wire.
type PublicKeyBody struct {
	Class KeyClass `json:"class"`
	X963  []byte   `json:"x963"`
}

// SetupBody is the setup message (B6): the peer's epoch, the tags tailkeeper
// may manage and the tailnet the write client belongs to. Go sends it and the
// helper parses it; each tag is "tag:" and 1 to 64 of a-z, 0-9 or -, the list is
// sorted and unique, and the tailnet ID is 1 to 64 printable characters without
// a space.
type SetupBody struct {
	Epoch     int      `json:"epoch"`
	Tags      []string `json:"tags"`
	TailnetID string   `json:"tailnet_id"`
}

// Outcomes is the closed set of result outcomes (S6).
var Outcomes = []string{"applied", "precondition_failed", "failed", "outcome_unknown", "not_run", "denied", "refused"}

// Refusals is the closed set of refusal names: the Swift Refusal cases in
// snake_case, presence_unavailable for a presence tier on a Mac without usable
// biometry and without the opt-in (R7), and the fourteen setup refusals that
// travel under their own names (ruling C9). not_configured stays in the set:
// an older helper build still folds a failed setup into it.
var Refusals = []string{
	"unsupported_tool", "lifetime_too_long", "expired", "precondition_drift",
	"kill_switch_on", "rate_limited", "suppressed_after_deny", "daily_cap",
	"busy", "already_used", "epoch_too_old", "not_configured",
	"wrong_key_class", "state_unsaved", "presence_unavailable",
	"bad_paste", "not_authenticated", "over_scoped", "scope_missing",
	"wrong_scope", "token_failed", "store_failed", "keys_failed",
	"test_denied", "proof_failed", "already_configured", "in_progress",
	"cancelled", "undo_incomplete",
}

// signatureOutcomes is the closed set of outcomes whose result may carry a
// signature (M-3): a run that reached the write. denied and refused approve
// nothing, so a signature on them is a malformed result, not an approval.
var signatureOutcomes = []string{"applied", "precondition_failed", "failed", "outcome_unknown", "not_run"}

// MaxRetryAfterSeconds caps the retry delay a result may name (M-3): a day is
// longer than any limit the helper keeps, and a huge value would hold a caller.
const MaxRetryAfterSeconds = 86400

// MinStatus and MaxStatus bound the HTTP status a result may name (n-8): 0 means
// no request was made, and every other status is one a response can carry. A
// value outside the two is a helper reporting something no response could have
// said.
const (
	MinStatus = 100
	MaxStatus = 599
)

// maxSetupTags, maxSetupTagLength and maxTailnetIDLength bound the setup body
// (B6): one to sixteen tags, each "tag:" and 1 to 64 of a-z, 0-9 or -, and a
// tailnet ID of 1 to 64 printable characters without a space.
const (
	maxSetupTags       = 16
	maxSetupTagLength  = 64
	maxTailnetIDLength = 64
)

// protocolError is a message this side cannot read. A body that does not follow
// the protocol is not a plan, so it is internal_error rather than plan_invalid.
func protocolError(message string) error {
	return tkerr.New(tkerr.Internal, "approver protocol: "+message, helperProtocolHint)
}

// NewHello builds the hello frame at this binary's security epoch.
func NewHello() (Frame, error) {
	body, err := plan.Canonical(HelloBody{Epoch: SecurityEpoch})
	if err != nil {
		return Frame{}, tkerr.Wrap(tkerr.Internal, err, "approver protocol: the hello body cannot be encoded", helperProtocolHint)
	}
	return Frame{Kind: KindHello, Body: body}, nil
}

// NewApprove builds the approve frame: this binary's epoch, the explainer flag,
// the tier's minimum assurance and the sealed plan bytes. A minimum assurance
// the gate cannot produce and a body over MaxFrame are refused.
func NewApprove(sealed []byte, minAssurance string, explainerModelled bool) (Frame, error) {
	if minAssurance != "presence" && minAssurance != "session" {
		return Frame{}, protocolError("min_assurance names " + minAssurance + ", and it is presence or session")
	}
	if len(sealed) == 0 {
		return Frame{}, protocolError("the approve body's sealed plan is empty")
	}
	body, err := plan.Canonical(ApproveBody{
		Epoch:             SecurityEpoch,
		ExplainerModelled: explainerModelled,
		MinAssurance:      minAssurance,
		Sealed:            sealed,
	})
	if err != nil {
		return Frame{}, tkerr.Wrap(tkerr.Internal, err, "approver protocol: the approve body cannot be encoded", helperProtocolHint)
	}
	if len(body) > MaxFrame {
		return Frame{}, sizeError(uint64(len(body)))
	}
	return Frame{Kind: KindApprove, Body: body}, nil
}

// NewCancel builds the cancel frame, whose body is null (S6).
func NewCancel() (Frame, error) {
	return Frame{Kind: KindCancel, Body: json.RawMessage("null")}, nil
}

// decodeBody decodes one frame body into T. The frame must carry the expected
// kind; the body must hold one JSON value, no member T does not name, and be
// exactly the canonical encoding of what it decodes to. The last check catches a
// duplicate member, a case variant and a non-canonical base64 string, all of
// which encoding/json would otherwise accept as a different spelling of the
// same value.
func decodeBody[T any](f Frame, kind Kind) (T, error) {
	var body T
	if f.Kind != kind {
		return body, protocolError("a " + string(kind) + " body was expected, and the frame carries a " + string(f.Kind))
	}
	decoder := json.NewDecoder(bytes.NewReader(f.Body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		return body, protocolError("the " + string(kind) + " body is not valid: " + err.Error())
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return body, protocolError("the " + string(kind) + " body holds more than one JSON value")
	}
	canonical, err := plan.Canonical(body)
	if err != nil {
		return body, protocolError("the " + string(kind) + " body cannot be encoded: " + err.Error())
	}
	if !bytes.Equal(canonical, f.Body) {
		return body, protocolError("the " + string(kind) + " body is not its canonical encoding")
	}
	return body, nil
}

// DecodeHello reads the hello body and requires an epoch of at least 1.
func DecodeHello(f Frame) (HelloBody, error) {
	body, err := decodeBody[HelloBody](f, KindHello)
	if err != nil {
		return HelloBody{}, err
	}
	if body.Epoch < 1 {
		return HelloBody{}, protocolError("the hello body names epoch " + strconv.Itoa(body.Epoch) + ", and an epoch is at least 1")
	}
	return body, nil
}

// DecodeApprove reads the approve body: an epoch of at least 1, a minimum
// assurance of presence or session, and a sealed plan that is not empty.
func DecodeApprove(f Frame) (ApproveBody, error) {
	body, err := decodeBody[ApproveBody](f, KindApprove)
	if err != nil {
		return ApproveBody{}, err
	}
	if body.Epoch < 1 {
		return ApproveBody{}, protocolError("the approve body names epoch " + strconv.Itoa(body.Epoch) + ", and an epoch is at least 1")
	}
	if body.MinAssurance != "presence" && body.MinAssurance != "session" {
		return ApproveBody{}, protocolError("min_assurance names " + body.MinAssurance + ", and it is presence or session")
	}
	if len(body.Sealed) == 0 {
		return ApproveBody{}, protocolError("the approve body's sealed plan is empty")
	}
	return body, nil
}

// validSetupTag reports whether tag is "tag:" and 1 to maxSetupTagLength
// characters of a-z, 0-9 or -.
func validSetupTag(tag string) bool {
	if !strings.HasPrefix(tag, "tag:") {
		return false
	}
	name := tag[len("tag:"):]
	if len(name) < 1 || len(name) > maxSetupTagLength {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// validTailnetID reports whether id is 1 to maxTailnetIDLength printable ASCII
// bytes without a space.
func validTailnetID(id string) bool {
	if len(id) < 1 || len(id) > maxTailnetIDLength {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

// checkSetup refuses a body that breaks B6: an epoch below 1, no tags or more
// than maxSetupTags, a tag outside tag:[a-z0-9-]{1,64}, a tag list that is not
// sorted and unique, or a tailnet ID that is not printable ASCII without a
// space.
func checkSetup(body SetupBody) error {
	if body.Epoch < 1 {
		return protocolError("the setup body names epoch " + strconv.Itoa(body.Epoch) + ", and an epoch is at least 1")
	}
	if len(body.Tags) == 0 || len(body.Tags) > maxSetupTags {
		return protocolError("the setup body names " + strconv.Itoa(len(body.Tags)) + " tags, and a setup names 1 to " + strconv.Itoa(maxSetupTags))
	}
	for i, tag := range body.Tags {
		if !validSetupTag(tag) {
			return protocolError("the setup body's tag " + tag + " is not tag: and 1 to " + strconv.Itoa(maxSetupTagLength) + " of a-z, 0-9 or -")
		}
		if i > 0 && body.Tags[i-1] >= tag {
			return protocolError("the setup body's tags are not sorted and unique")
		}
	}
	if !validTailnetID(body.TailnetID) {
		return protocolError("the setup body's tailnet ID is not 1 to " + strconv.Itoa(maxTailnetIDLength) + " printable characters without a space")
	}
	return nil
}

// MarshalSetup builds the setup frame Go sends (B6): the body is checked against
// B6 first, so the writer never builds a frame its own parser refuses.
func MarshalSetup(body SetupBody) ([]byte, error) {
	if err := checkSetup(body); err != nil {
		return nil, err
	}
	raw, err := plan.Canonical(body)
	if err != nil {
		return nil, tkerr.Wrap(tkerr.Internal, err, "approver protocol: the setup body cannot be encoded", helperProtocolHint)
	}
	return Encode(Frame{Kind: KindSetup, Body: raw})
}

// DecodeSetup reads the setup body: an epoch of at least 1, one to sixteen
// sorted unique tags and a printable tailnet ID (B6).
func DecodeSetup(f Frame) (SetupBody, error) {
	body, err := decodeBody[SetupBody](f, KindSetup)
	if err != nil {
		return SetupBody{}, err
	}
	if err := checkSetup(body); err != nil {
		return SetupBody{}, err
	}
	return body, nil
}

// ParseSetup reads one setup frame and checks its body against B6.
func ParseSetup(frame []byte) (SetupBody, error) {
	f, err := Decode(frame)
	if err != nil {
		return SetupBody{}, err
	}
	return DecodeSetup(f)
}

// checkStatus refuses a status a response cannot carry (n-8): 0 when no request
// was made, otherwise 100 to 599.
func checkStatus(status int) error {
	if status == 0 || (status >= MinStatus && status <= MaxStatus) {
		return nil
	}
	return protocolError("the result body's status is " + strconv.Itoa(status) +
		", and a status is 0 or " + strconv.Itoa(MinStatus) + " to " + strconv.Itoa(MaxStatus))
}

// DecodeResult reads the result body: an outcome and, when it is refused, a
// refusal from the closed sets; a status that is 0 or an HTTP status and a
// non-negative retry delay; and a null key class or one of the two classes.
func DecodeResult(f Frame) (ResultBody, error) {
	body, err := decodeBody[ResultBody](f, KindResult)
	if err != nil {
		return ResultBody{}, err
	}
	if !slices.Contains(Outcomes, body.Outcome) {
		return ResultBody{}, protocolError("the result body names the outcome " + body.Outcome + ", and that is not an outcome")
	}
	if body.Outcome == "refused" {
		if !slices.Contains(Refusals, body.Refusal) {
			return ResultBody{}, protocolError("the result body names the refusal " + body.Refusal + " for a refused outcome, and that is not a refusal")
		}
	} else if body.Refusal != "" {
		return ResultBody{}, protocolError("the result body names the refusal " + body.Refusal + " with the outcome " + body.Outcome + ", and only a refused outcome carries one")
	}
	if len(body.Signature) != 0 && !slices.Contains(signatureOutcomes, body.Outcome) {
		return ResultBody{}, protocolError("the result body carries a signature with the outcome " + body.Outcome + ", and only a run carries one")
	}
	if err := checkStatus(body.Status); err != nil {
		return ResultBody{}, err
	}
	if body.RetryAfterSeconds < 0 {
		return ResultBody{}, protocolError("the result body's retry_after_seconds is " + strconv.Itoa(body.RetryAfterSeconds) + ", and a delay is not negative")
	}
	if body.RetryAfterSeconds > MaxRetryAfterSeconds {
		return ResultBody{}, protocolError("the result body's retry_after_seconds is " + strconv.Itoa(body.RetryAfterSeconds) + ", and a delay is at most " + strconv.Itoa(MaxRetryAfterSeconds))
	}
	if body.KeyClass != nil && *body.KeyClass != Biometric && *body.KeyClass != Passcode {
		return ResultBody{}, protocolError("key_class names " + string(*body.KeyClass) + ", and a class is biometric or passcode")
	}
	return body, nil
}

// DecodePublicKeys reads the public_keys body: each entry's class is one of the
// two, and its x963 is exactly the 65-byte uncompressed P-256 point. The key set
// is then checked the way Verify checks it: every point must be on the curve and
// no point may be pinned twice.
func DecodePublicKeys(f Frame) ([]PinnedKey, error) {
	bodies, err := decodeBody[[]PublicKeyBody](f, KindPublicKeys)
	if err != nil {
		return nil, err
	}
	keys := make([]PinnedKey, len(bodies))
	for i, body := range bodies {
		if body.Class != Biometric && body.Class != Passcode {
			return nil, protocolError("a public key names the class " + string(body.Class) + ", and a class is biometric or passcode")
		}
		if len(body.X963) != 65 || body.X963[0] != 4 {
			return nil, protocolError("a public key's x963 is not a 65-byte uncompressed P-256 point")
		}
		keys[i] = PinnedKey(body)
	}
	if _, err := checkKeySet(keys); err != nil {
		return nil, protocolError("a public key is not usable: " + tkerr.From(err).Message)
	}
	return keys, nil
}

// CheckResult turns a result body into the approval its signature carries. No
// signature is no approval and no error, and an outcome that cannot carry one
// (denied, refused) approves nothing even if bytes are present (M-3). With a
// signature, verify checks it over the message the reported passwordAsPresence
// selects, and the key class the helper reported must be the class of the key
// that actually signed; a mismatch is signature_invalid, because either the
// helper's report or its signature is wrong, and the two decide the assurance
// together.
func CheckResult(keys []PinnedKey, id string, sealed []byte, r ResultBody, now time.Time) (plan.Approval, error) {
	if len(r.Signature) == 0 || !slices.Contains(signatureOutcomes, r.Outcome) {
		return plan.Approval{}, nil
	}
	approval, index, err := verify(keys, id, sealed, r.Signature, r.PasswordAsPresence, now)
	if err != nil {
		return plan.Approval{}, err
	}
	if r.KeyClass == nil {
		return plan.Approval{}, tkerr.New(tkerr.SignatureInvalid,
			"the helper reported a signature without a key class", "approve the plan again")
	}
	if keys[index].Class != *r.KeyClass {
		return plan.Approval{}, tkerr.New(tkerr.SignatureInvalid,
			"the helper reported the key class "+string(*r.KeyClass)+", and the signature verifies under "+string(keys[index].Class),
			"approve the plan again")
	}
	return approval, nil
}
