// Package plan defines the plans tailkeeper makes before a write: their types,
// their canonical JSON form, their digest and the store that holds them (design
// §9). A plan is sealed before it is shown to an approver, and the digest covers
// every field that decides what the write does.
package plan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// Version is the plan format this binary writes and reads.
const Version = 2

// Requester says who asked for the plan (design §8.6).
type Requester struct {
	Kind     string `json:"kind"`
	Client   string `json:"client"`
	Session  string `json:"session"`
	Verified bool   `json:"verified"`
}

// Step is one write in a plan. Args is canonical JSON: the arguments exactly as
// the tool validated them. Operations are the exact requests the step may send,
// so the child's guard can allow them and nothing else (design §4, step 7).
type Step struct {
	Tool         string          `json:"tool"`
	Effects      []string        `json:"effects"`
	Tier         string          `json:"tier"`
	Credential   string          `json:"credential"`
	Scopes       []string        `json:"scopes"`
	Args         json.RawMessage `json:"args"`
	Precondition Precondition    `json:"precondition"`
	PreImage     json.RawMessage `json:"pre_image"`
	Undo         string          `json:"undo"`
	Summary      string          `json:"summary"`
	Operations   []string        `json:"operations"`
}

// Precondition is what the child re-reads and checks before it writes (design
// §9.2): a projection hash, an ETag, an absence, or nothing.
type Precondition struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// Plan is one write, or a bundle of them, approved as a whole (design §9.1).
type Plan struct {
	Version           int       `json:"version"`
	ID                string    `json:"id"`
	Context           string    `json:"context"`
	TailnetID         string    `json:"tailnet_id"`
	Requester         Requester `json:"requester"`
	Created           time.Time `json:"created"`
	Expires           time.Time `json:"expires"`
	EffectiveTier     string    `json:"effective_tier"`
	Flags             []string  `json:"flags"`
	RequiresSignature bool      `json:"requires_signature"`
	Steps             []Step    `json:"steps"`
	Digest            string    `json:"digest"`
	Approval          *Approval `json:"approval,omitempty"`
	Results           []Result  `json:"results,omitempty"`
}

// Approval records who approved the plan and at what assurance (design §8.2).
// PasswordAsPresence records that the helper's opt-in let a key-P approval
// satisfy a presence tier (R7). It is written after the plan is sealed, so the
// digest does not cover it, and a plan file that carries one is refused on
// disk: the approval is the signature file beside the plan, checked again by
// every process that runs it.
type Approval struct {
	Approver           string    `json:"approver"`
	Principal          string    `json:"principal"`
	Assurance          string    `json:"assurance"`
	At                 time.Time `json:"at"`
	PasswordAsPresence bool      `json:"passwordAsPresence,omitempty"`
}

// passwordAsPresenceField is the JSON member and audit key that records the
// opt-in on an approval (R7). The struct tag repeats it because a tag cannot
// name a constant; AuditFields and the tests share this name so the spelling is
// pinned in one place.
const passwordAsPresenceField = "passwordAsPresence"

// Result records what one step did (design §9.5). It is written after the plan
// is sealed, so the digest does not cover it, and a plan file that carries one is
// refused on disk: results are written beside the plan, once, after it ran.
type Result struct {
	Step       int    `json:"step"`
	Status     string `json:"status"`
	HTTPStatus int    `json:"http_status"`
	Detail     string `json:"detail"`
}

// The statuses a result may carry (design §9.5), and the states the files beside
// a plan report. StatusNotRun and StatusDenied are audit statuses and plan states,
// never results: an approval that ended with no write is audited not_run, and a
// person's deny is the plan's state denied (ruling C14). NormaliseStatus maps both to
// outcome_unknown, so neither can be saved as a result and read back as one.
const (
	StatusApplied        = "applied"
	StatusFailed         = "failed"
	StatusOutcomeUnknown = "outcome_unknown"
	StatusPartially      = "partially_applied"
	StatusPending        = "pending"
	StatusUsed           = "used"
	StatusExpired        = "expired"
	StatusNotRun         = "not_run"
	StatusDenied         = "denied"
)

// NormaliseStatus maps a status a child reported to one an apply may report. A
// status this format does not know is outcome_unknown: the write may have landed
// and only a read of the target can say, so nothing claims it applied.
func NormaliseStatus(status string) string {
	switch status {
	case StatusApplied, StatusFailed, StatusOutcomeUnknown:
		return status
	}
	return StatusOutcomeUnknown
}

// AppliedStatus is the status of a plan that was run: the last result's, or
// outcome_unknown when the run recorded none. An empty result is never applied.
func AppliedStatus(p Plan) string {
	if len(p.Results) == 0 {
		return StatusOutcomeUnknown
	}
	return NormaliseStatus(p.Results[len(p.Results)-1].Status)
}

// idPattern is the only plan ID tailkeeper accepts: the 12 lowercase hexadecimal
// digits NewID makes, anchored at both ends so no dot, slash or line break can
// make an ID name another path in the plans directory.
var idPattern = regexp.MustCompile(`^[0-9a-f]{12}$`)

// Canonical returns v as canonical JSON: object keys sorted, no insignificant
// space, numbers in the spelling they were decoded from, and no HTML escaping.
// v is encoded once with encoding/json, so a struct's tags decide its keys, then
// decoded with UseNumber and written again, so that every object in it is
// ordered the same way. A duplicate object key or text that is not valid UTF-8 is
// refused with plan_invalid: silently keeping the last value, or replacing a byte
// with U+FFFD, would make two different plans encode the same way.
func Canonical(v any) ([]byte, error) {
	if !validText(reflect.ValueOf(v), 0) {
		return nil, planInvalid("the value holds text that is not valid UTF-8")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(raw) {
		return nil, planInvalid("the value holds text that is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	value, err := decodeCanonical(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, planInvalid("more than one JSON value was encoded")
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decodeCanonical reads one JSON value, refusing a duplicate object key at any
// depth. encoding/json keeps the last value of a duplicate, which would make a
// hand-written plan mean something other than it says.
func decodeCanonical(dec *json.Decoder) (any, error) {
	token, err := dec.Token()
	if err != nil {
		return nil, err
	}
	return decodeValue(dec, token)
}

func decodeValue(dec *json.Decoder, token json.Token) (any, error) {
	delim, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}
	switch delim {
	case '{':
		object := map[string]any{}
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, planInvalid("an object key is not a string")
			}
			if _, duplicate := object[key]; duplicate {
				return nil, planInvalid("the object key " + key + " appears twice")
			}
			value, err := decodeCanonical(dec)
			if err != nil {
				return nil, err
			}
			object[key] = value
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return nil, planInvalid("an object does not end")
		}
		return object, nil
	case '[':
		var items []any
		for dec.More() {
			item, err := decodeCanonical(dec)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return nil, planInvalid("an array does not end")
		}
		return items, nil
	}
	return nil, planInvalid("unexpected JSON delimiter")
}

// validText reports whether every string and raw JSON value reachable from v is
// valid UTF-8. encoding/json would otherwise replace a bad byte with U+FFFD, and
// Canonical would publish a plan nobody wrote. Unexported struct fields are
// skipped: encoding/json does not encode them either.
func validText(v reflect.Value, depth int) bool {
	if !v.IsValid() || depth > 64 {
		return true
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		return v.IsNil() || validText(v.Elem(), depth+1)
	case reflect.String:
		return !v.CanInterface() || utf8.ValidString(v.String())
	case reflect.Slice:
		return validSliceText(v, depth)
	case reflect.Array:
		return validElementText(v, depth)
	case reflect.Map:
		return validMapText(v, depth)
	case reflect.Struct:
		return validStructText(v, depth)
	}
	return true
}

func validSliceText(v reflect.Value, depth int) bool {
	if v.Type() == reflect.TypeFor[json.RawMessage]() {
		return utf8.Valid(v.Bytes())
	}
	if v.Type().Elem().Kind() == reflect.Uint8 {
		return true
	}
	return validElementText(v, depth)
}

func validElementText(v reflect.Value, depth int) bool {
	for i := 0; i < v.Len(); i++ {
		if !validText(v.Index(i), depth+1) {
			return false
		}
	}
	return true
}

func validMapText(v reflect.Value, depth int) bool {
	iter := v.MapRange()
	for iter.Next() {
		if !validText(iter.Key(), depth+1) || !validText(iter.Value(), depth+1) {
			return false
		}
	}
	return true
}

func validStructText(v reflect.Value, depth int) bool {
	for i := 0; i < v.NumField(); i++ {
		if v.Type().Field(i).IsExported() && !validText(v.Field(i), depth+1) {
			return false
		}
	}
	return true
}

func planInvalid(message string) error {
	return tkerr.New(tkerr.PlanInvalid, "plan: "+message, "make a new plan")
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		writeBool(buf, x)
		return nil
	case string:
		return writeString(buf, x)
	case json.Number:
		if !validNumber(string(x)) {
			return fmt.Errorf("plan: %q is not a JSON number", string(x))
		}
		buf.WriteString(string(x))
		return nil
	case []any:
		return writeArray(buf, x)
	case map[string]any:
		return writeObject(buf, x)
	default:
		return fmt.Errorf("plan: %T is not a JSON value", v)
	}
}

func writeBool(buf *bytes.Buffer, b bool) {
	if b {
		buf.WriteString("true")
		return
	}
	buf.WriteString("false")
}

func writeArray(buf *bytes.Buffer, items []any) error {
	buf.WriteByte('[')
	for i, item := range items {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := writeCanonical(buf, item); err != nil {
			return err
		}
	}
	buf.WriteByte(']')
	return nil
}

func writeObject(buf *bytes.Buffer, object map[string]any) error {
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	buf.WriteByte('{')
	for i, key := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := writeString(buf, key); err != nil {
			return err
		}
		buf.WriteByte(':')
		if err := writeCanonical(buf, object[key]); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

// writeString writes s as a JSON string without HTML escaping, so that a plan
// holding policy text reads the same after a round trip.
func writeString(buf *bytes.Buffer, s string) error {
	var scratch bytes.Buffer
	enc := json.NewEncoder(&scratch)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return err
	}
	encoded := scratch.Bytes()
	if len(encoded) == 0 || encoded[len(encoded)-1] != '\n' {
		return errors.New("plan: the JSON encoder did not terminate a string")
	}
	buf.Write(encoded[:len(encoded)-1])
	return nil
}

// validNumber reports whether s is one JSON number literal.
func validNumber(s string) bool {
	if s == "" || !json.Valid([]byte(s)) {
		return false
	}
	return s[0] == '-' || s[0] >= '0' && s[0] <= '9'
}

// Body returns the canonical bytes the digest covers: the plan with its digest,
// approval and results left out, because none of them exists when the plan is
// sealed.
func Body(p Plan) ([]byte, error) {
	p.Digest = ""
	p.Approval = nil
	p.Results = nil
	return Canonical(p)
}

// Digest returns the digest of p's body: "sha256:" and the lowercase hexadecimal
// SHA-256 of Body(p).
func Digest(p Plan) (string, error) {
	body, err := Body(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Seal sets p.Digest from its body.
func Seal(p *Plan) error {
	digest, err := Digest(*p)
	if err != nil {
		return err
	}
	p.Digest = digest
	return nil
}

// NewID returns the plan ID for a request: the first 12 hexadecimal digits of the
// SHA-256 of the canonical tuple (tool, arguments, context, requester kind,
// requester client, creation time). The same request in the same second gets the
// same ID whatever order its object keys were written in -- an array's order is
// part of the request, as it is of any JSON -- so a retried call finds the plan it
// already made (design §8.5). The creation time is part of the tuple at
// whole-second precision in UTC, so a request repeated in a later second makes a
// new plan rather than colliding with one that expired, ran or failed.
func NewID(tool string, args json.RawMessage, context, requesterKind, requesterClient string, created time.Time) string {
	var decoded any
	if len(args) > 0 {
		dec := json.NewDecoder(bytes.NewReader(args))
		dec.UseNumber()
		if err := dec.Decode(&decoded); err != nil {
			// Arguments that are not valid JSON cannot have come through a tool's
			// schema; hash them as they are so the ID stays deterministic.
			decoded = string(args)
		}
	}
	stamp := created.UTC().Format(time.RFC3339)
	canonical, err := Canonical([]any{tool, decoded, context, requesterKind, requesterClient, stamp})
	if err != nil {
		// Unreachable for strings and decoded JSON, but an ID must always exist.
		canonical = []byte(tool + "\x00" + string(args) + "\x00" + context + "\x00" + requesterKind + "\x00" + requesterClient + "\x00" + stamp)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])[:12]
}

// AuditFields is the closed metadata of a plan's write_intent and write_result
// lines (design §14): identifiers, the verified approval and the decision, never
// an argument, a summary or a result detail. The approval is the one the signer
// verified; p's own Approval field is never read. The context and tailnet are the
// plan's, because the change is made there whatever context the process selected.
func AuditFields(p Plan, a Approval) map[string]any {
	f := map[string]any{
		"context": p.Context, "tailnet": p.TailnetID,
		"plan": p.ID, "digest": p.Digest, "tier": p.EffectiveTier,
	}
	if len(p.Steps) > 0 && p.Steps[0].Tool != "" {
		f["tool"] = p.Steps[0].Tool
	}
	if a.Approver != "" {
		f["approver"], f["principal"], f["assurance"] = a.Approver, a.Principal, a.Assurance
		// R7: the owner can find every weaker approval afterwards.
		if a.PasswordAsPresence {
			f[passwordAsPresenceField] = true
		}
	}
	return f
}
