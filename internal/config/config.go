// Package config loads tailkeeper's gate configuration (spec §15).
//
// In M1 the configuration holds contexts (tailnet ID plus read credential), local CLI
// settings, the MCP profile and audit settings. Unknown keys are rejected: a typo must
// never be silently ignored.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/tailscale/hujson"

	"github.com/abm9111/tailkeeper/internal/guard"
	"github.com/abm9111/tailkeeper/internal/tkerr"
)

// FileName is the configuration file inside a configuration directory.
const FileName = "config.hujson"

// Config is the decoded config.hujson.
type Config struct {
	Contexts       map[string]Context `json:"contexts"`
	DefaultContext string             `json:"defaultContext,omitempty"`
	Local          Local              `json:"local,omitzero"`
	MCP            MCP                `json:"mcp,omitzero"`
	Audit          Audit              `json:"audit,omitzero"`
	ACL            ACL                `json:"acl,omitzero"`
	Gate           Gate               `json:"gate,omitzero"`
	// PersonalData is "mask" (the default) or "show": whether tool results carry
	// login names, display names, email addresses and public IP addresses whole
	// (spec Appendix C).
	PersonalData string `json:"personalData,omitempty"`
}

// Values of Config.PersonalData.
const (
	PersonalDataMask = "mask"
	PersonalDataShow = "show"
)

// Context binds one tailnet to its credentials. It never carries gate settings.
type Context struct {
	TailnetID   string      `json:"tailnetId"`
	Credentials Credentials `json:"credentials"`
}

// Credentials per class. The read class is resident; the write class is resolved
// only in the child that performs a plan's steps (spec §7.1).
type Credentials struct {
	Read  Provider  `json:"read"`
	Write *Provider `json:"write,omitempty"`
}

// Gate holds the settings of the approval gate (spec §8, §9).
type Gate struct {
	AllowedSigners string            `json:"allowedSigners,omitempty"` // absolute; the signer file
	MinAssurance   map[string]string `json:"minAssurance,omitempty"`   // tier -> presence|session
	SSHKeygen      string            `json:"sshKeygen,omitempty"`      // absolute; /usr/bin/ssh-keygen when empty
	PlansDir       string            `json:"plansDir,omitempty"`       // absolute; <state>/plans when empty
	// Approver names the Touch ID helper that approves a plan, and the pins the executor
	// checks it against. Nil means the SSH-signature approver only.
	Approver *Approver `json:"approver,omitempty"`
}

// KindTouchID is the one approver kind the gate.approver block may name.
const KindTouchID = "touchid"

// DefaultHelperPath is where the Touch ID helper is installed when helperPath is not set.
const DefaultHelperPath = "/Applications/tailkeeper Approver.app"

// Approver is the gate.approver block (spec Revision 3, R8): where the Touch ID helper
// is, and the two facts setup pinned about it. A block with only a kind is a route that
// is not set up yet; the executor and doctor refuse it until both pins are there.
type Approver struct {
	Kind       string `json:"kind"`
	HelperPath string `json:"helperPath,omitempty"` // absolute, ends in ".app"
	TeamID     string `json:"teamId,omitempty"`     // ^[A-Z0-9]{10}$, read from the bundle at first setup
	KeySetHash string `json:"keySetHash,omitempty"` // "sha256:" and 64 lowercase hex digits
}

// The assurance levels gate.minAssurance may name in this slice. Lower levels
// (identity, host, automation) are refused at load: no approver that gives them
// exists yet.
const (
	AssurancePresence = "presence"
	AssuranceSession  = "session"
)

// Provider says where a credential comes from (spec §7.3).
type Provider struct {
	Provider  string   `json:"provider"`            // "env", "file", "exec" or "oidc"
	Command   []string `json:"command,omitempty"`   // exec: absolute wrapper argv, e.g. ["/path/to/wrapper","--env-file=/etc/tailkeeper/read.env","--"]
	Path      string   `json:"path,omitempty"`      // file: absolute path to a 0600 NAME=value file
	ClientID  string   `json:"clientId,omitempty"`  // oidc: federated identity client ID (not a secret)
	Audience  string   `json:"audience,omitempty"`  // oidc: defaults to api.tailscale.com/<clientId>
	TokenFile string   `json:"tokenFile,omitempty"` // oidc: file holding a platform identity token
}

// Local configures the local tailscale CLI tools.
type Local struct {
	TailscaleBinary   string   `json:"tailscaleBinary,omitempty"`
	Socket            string   `json:"socket,omitempty"`
	DNSQueryAllowlist []string `json:"dnsQueryAllowlist,omitempty"`
}

// MCP configures the stdio MCP server.
type MCP struct {
	Profile     string   `json:"profile,omitempty"` // "reads" (default), "core", "full"
	EnableAlpha bool     `json:"enableAlpha,omitempty"`
	Areas       []string `json:"areas,omitempty"` // strictly literal tool areas to advertise; omitted means all
}

// Audit configures tailkeeper's own audit log.
type Audit struct {
	Reads string `json:"reads,omitempty"` // "metadata" (default) or "none"
	// File names the audit log explicitly. It is unset by default, when the log is
	// audit.jsonl in the platform's log directory (design §14). Naming a path keeps
	// an existing log where it is, including one left at an old default.
	File string `json:"file,omitempty"`
}

// ACL configures the policy checks (acl validate, acl diff). The keys are read by
// 0.6.0 and later: a 0.5.0 binary refuses them as unknown (config_invalid), so
// they belong in a context only 0.6.0 uses.
type ACL struct {
	// InvariantsFile is the absolute path of the invariants file: tests every
	// validation must also pass (a HuJSON object with optional "tests" and
	// "sshTests"). Unset means no invariants. A set path that is missing or
	// unreadable fails every call that uses it; it is never taken for none.
	InvariantsFile string `json:"invariantsFile,omitempty"`
	// ValidatePerMinute is the process's own limit on the policy validation requests
	// tailkeeper decides to send, 1 to 120; a retry of a request takes no token. Unset
	// means DefaultValidatePerMinute.
	ValidatePerMinute *int `json:"validatePerMinute,omitempty"`
}

// The bounds of ACL.ValidatePerMinute.
const (
	DefaultValidatePerMinute = 30
	MinValidatePerMinute     = 1
	MaxValidatePerMinute     = 120
)

// ValidateRate is the validation requests per minute this process decides to send.
func (a ACL) ValidateRate() int {
	if a.ValidatePerMinute == nil {
		return DefaultValidatePerMinute
	}
	return *a.ValidatePerMinute
}

var (
	contextNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	tailnetIDRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{0,252}$`)
	mcpAreaRE     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

const (
	// MaxMCPAreas bounds the number of entries in mcp.areas and --areas.
	MaxMCPAreas = 64
)

// ValidMCPAreaName reports whether s matches the syntax allowed for an MCP area name.
func ValidMCPAreaName(s string) bool {
	return mcpAreaRE.MatchString(s)
}

// Parse decodes HuJSON configuration bytes strictly and validates them.
func Parse(data []byte) (Config, error) {
	// HuJSON's parser recurses once for each level of nesting and has no bound, and a Go stack
	// overflow ends the process: text nested deeper than any configuration is refused unread.
	if guard.NestsDeeperThan(data, guard.MaxDepth) {
		return Config{}, tkerr.New(tkerr.ConfigInvalid, fmt.Sprintf("configuration is nested more than %d levels deep", guard.MaxDepth), configHint)
	}
	std, err := hujson.Standardize(data)
	if err != nil {
		return Config{}, tkerr.Wrap(tkerr.ConfigInvalid, err, "configuration is not valid HuJSON: "+err.Error(), "")
	}
	if err := strictKeys(std); err != nil {
		return Config{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(std))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return Config{}, tkerr.Wrap(tkerr.ConfigInvalid, err, "configuration does not match the schema: "+err.Error(), configHint)
	}
	// Belt and braces: hujson.Standardize already refuses trailing data, so no input
	// reaches this check today. It stays so that a change to the parser cannot let a
	// second document through unnoticed.
	if dec.More() {
		return Config{}, tkerr.New(tkerr.ConfigInvalid, "configuration has trailing data after the top-level object", "")
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Validate checks every field that can be checked without touching the system.
func (c Config) Validate() error {
	names, err := c.contextNames()
	if err != nil {
		return err
	}
	for _, name := range names {
		ctx := c.Contexts[name]
		if !contextNameRE.MatchString(name) {
			return invalid(fmt.Sprintf("context name %q must match %s", name, contextNameRE))
		}
		if ctx.TailnetID == "-" || !tailnetIDRE.MatchString(ctx.TailnetID) {
			return invalid(fmt.Sprintf("context %q: tailnetId must be the explicit tailnet ID (never \"-\")", name))
		}
		if err := ctx.Credentials.validate(name + ".credentials"); err != nil {
			return err
		}
	}
	if c.DefaultContext != "" {
		if _, ok := c.Contexts[c.DefaultContext]; !ok {
			return invalid(fmt.Sprintf("defaultContext %q is not a defined context", c.DefaultContext))
		}
	}
	if err := validateMCP(c.MCP); err != nil {
		return err
	}
	switch c.PersonalData {
	case "", PersonalDataMask, PersonalDataShow:
	default:
		return invalid(fmt.Sprintf("personalData %q must be mask or show", c.PersonalData))
	}
	switch c.Audit.Reads {
	case "", "metadata", "none":
	default:
		return invalid(fmt.Sprintf("audit.reads %q must be metadata or none", c.Audit.Reads))
	}
	if f := c.ACL.InvariantsFile; f != "" && !filepath.IsAbs(f) {
		return invalid("acl.invariantsFile must be an absolute path")
	}
	if n := c.ACL.ValidatePerMinute; n != nil && (*n < MinValidatePerMinute || *n > MaxValidatePerMinute) {
		return invalid(fmt.Sprintf("acl.validatePerMinute must be a whole number from %d to %d", MinValidatePerMinute, MaxValidatePerMinute))
	}
	if err := c.validateGate(); err != nil {
		return err
	}
	if c.Local.TailscaleBinary != "" && !filepath.IsAbs(c.Local.TailscaleBinary) {
		return invalid("local.tailscaleBinary must be an absolute path")
	}
	if c.Local.Socket != "" && !filepath.IsAbs(c.Local.Socket) {
		return invalid("local.socket must be an absolute path")
	}
	return nil
}

// validateMCP checks the mcp section of the configuration.
func validateMCP(m MCP) error {
	switch m.Profile {
	case "", "reads", "core", "full":
	default:
		return invalid(fmt.Sprintf("mcp.profile %q must be reads, core or full", m.Profile))
	}
	if m.Areas != nil {
		return validateMCPAreas(m.Areas)
	}
	return nil
}

// validateMCPAreas checks syntax, uniqueness and bounds for mcp.areas without
// importing internal/registry; registry and doctor check names against live tools.
func validateMCPAreas(areas []string) error {
	if len(areas) == 0 {
		return invalid("mcp.areas must not be empty; omit it to advertise all areas")
	}
	if len(areas) > MaxMCPAreas {
		return invalid(fmt.Sprintf("mcp.areas lists more than %d areas", MaxMCPAreas))
	}
	seen := make(map[string]bool, len(areas))
	for _, a := range areas {
		if a == "all" {
			return invalid(`mcp.areas must not contain "all"; omit mcp.areas to advertise all areas`)
		}
		if !mcpAreaRE.MatchString(a) {
			return invalid(fmt.Sprintf("mcp.areas entry %q must match %s", a, mcpAreaRE))
		}
		if seen[a] {
			return invalid(fmt.Sprintf("mcp.areas lists %q more than once", a))
		}
		seen[a] = true
	}
	return nil
}

// contextNames returns the configured context names in sorted order, refusing a
// configuration with none.
func (c Config) contextNames() ([]string, error) {
	if len(c.Contexts) == 0 {
		return nil, invalid("at least one context is required under \"contexts\"")
	}
	names := make([]string, 0, len(c.Contexts))
	for name := range c.Contexts {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// validate checks every class of the context's credentials.
func (c Credentials) validate(where string) error {
	if err := c.Read.validate(where + ".read"); err != nil {
		return err
	}
	if c.Write != nil {
		return c.Write.validateWrite(where + ".write")
	}
	return nil
}

// validate checks what each provider needs and, for env, that nothing else is set. For
// file, exec and oidc it does not refuse a field the provider never reads (a command
// beside a file path, a path beside an exec command): such a field is ignored and no
// command runs because of it. Only the fields a provider uses count; a reader of the
// configuration must not take an ignored command for one that runs. The exec program
// is checked to be absolute but is not cleaned, so /usr/bin/../bin/x and //usr//bin//x
// are accepted and run as written. Refusing either would break a configuration that
// works today, and is the owner's decision.
func (p Provider) validate(where string) error {
	switch p.Provider {
	case "env":
		if len(p.Command) > 0 || p.Path != "" || p.ClientID != "" || p.TokenFile != "" {
			return invalid(where + ": the env provider takes no other fields")
		}
	case "file":
		if !filepath.IsAbs(p.Path) {
			return invalid(where + ": the file provider needs an absolute \"path\"")
		}
	case "exec":
		if len(p.Command) == 0 || !filepath.IsAbs(p.Command[0]) {
			return invalid(where + ": the exec provider needs \"command\" with an absolute program path")
		}
	case "oidc":
		if p.ClientID == "" {
			return invalid(where + ": the oidc provider needs \"clientId\"")
		}
		if p.TokenFile != "" && !filepath.IsAbs(p.TokenFile) {
			return invalid(where + ": oidc \"tokenFile\" must be an absolute path")
		}
	default:
		return invalid(fmt.Sprintf("%s: provider %q must be env, file, exec or oidc", where, p.Provider))
	}
	return nil
}

// validateGate checks the paths and assurance levels of the gate block.
func (c Config) validateGate() error {
	for _, p := range []struct{ key, path string }{
		{"audit.file", c.Audit.File},
		{"gate.allowedSigners", c.Gate.AllowedSigners},
		{"gate.sshKeygen", c.Gate.SSHKeygen},
		{"gate.plansDir", c.Gate.PlansDir},
	} {
		if p.path != "" && !filepath.IsAbs(p.path) {
			return invalid(p.key + " must be an absolute path")
		}
	}
	if a := c.Gate.Approver; a != nil {
		if err := a.validate(); err != nil {
			return err
		}
	}
	tiers := make([]string, 0, len(c.Gate.MinAssurance))
	for tier := range c.Gate.MinAssurance {
		tiers = append(tiers, tier)
	}
	sort.Strings(tiers)
	for _, tier := range tiers {
		switch tier {
		case "reversible", "escalation", "irreversible", "privileged_read":
		default:
			return invalid(fmt.Sprintf("gate.minAssurance.%s names no tier that needs an assurance", tier))
		}
		switch level := c.Gate.MinAssurance[tier]; level {
		case AssurancePresence, AssuranceSession:
		default:
			return invalid(fmt.Sprintf("gate.minAssurance.%s %q must be presence or session", tier, level))
		}
	}
	return nil
}

// validateWrite checks a write provider. Only exec and oidc keep the secret out of
// the resident process in this slice: an environment variable or a file the parent
// reads would put the write credential where every read is already served from.
func (p Provider) validateWrite(where string) error {
	switch p.Provider {
	case "exec", "oidc":
		return p.validate(where)
	case "env", "file":
		return invalid(where + ": the write provider must be exec or oidc: a write secret never sits in the environment or in a file the parent reads")
	default:
		return invalid(fmt.Sprintf("%s: provider %q must be exec or oidc", where, p.Provider))
	}
}

func invalid(msg string) error {
	return tkerr.New(tkerr.ConfigInvalid, msg, configHint)
}

const configHint = "see the Configure section of README.md"

// strictKeys rejects what encoding/json would accept silently: an object key
// that appears twice (the last value would win) and a struct key whose case
// differs from the field's name (encoding/json matches names case-insensitively).
// A reviewer reading the file must see exactly what tailkeeper uses.
func strictKeys(std []byte) error {
	dec := json.NewDecoder(bytes.NewReader(std))
	if err := walkKeys(dec, reflect.TypeFor[Config](), ""); err != nil {
		if _, ok := tkerr.As(err); ok {
			return err
		}
		return tkerr.Wrap(tkerr.ConfigInvalid, err, "configuration is not valid JSON: "+err.Error(), configHint)
	}
	return nil
}

func walkKeys(dec *json.Decoder, t reflect.Type, path string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil // a scalar: the decoder checks its type
	}
	switch delim {
	case '[':
		elem := t
		if t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
			elem = t.Elem()
		}
		for i := 0; dec.More(); i++ {
			if err := walkKeys(dec, elem, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	case '{':
		fields := jsonFields(t)
		seen := map[string]bool{}
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := ktok.(string)
			at := key
			if path != "" {
				at = path + "." + key
			}
			if seen[key] {
				return invalid(at + " appears twice; tailkeeper would silently use the last value")
			}
			seen[key] = true
			next := t
			switch t.Kind() {
			case reflect.Struct:
				ft, ok := fields[key]
				if !ok {
					return invalid(at + " is not a configuration key (keys are case-sensitive)")
				}
				next = ft
			case reflect.Map:
				next = t.Elem()
			}
			if err := walkKeys(dec, next, at); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // the closing ] or }
	return err
}

// jsonFields maps a struct's JSON field names to their types.
func jsonFields(t reflect.Type) map[string]reflect.Type {
	if t.Kind() != reflect.Struct {
		return nil
	}
	out := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = f.Type
	}
	return out
}
