package workflows

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abm9111/tailkeeper/internal/acl"
	"github.com/abm9111/tailkeeper/internal/app"
	"github.com/abm9111/tailkeeper/internal/cli"
	"github.com/abm9111/tailkeeper/internal/platform"
	"github.com/abm9111/tailkeeper/internal/privacy"
	"github.com/abm9111/tailkeeper/internal/tools"
	"github.com/tailscale/hujson"
	"gopkg.in/yaml.v3"
)

const cliSkillPath = "skills/tailkeeper/SKILL.md"

var newWorkflowRecipes = []string{
	"docs/recipes/lockdown-audit.md",
	"docs/recipes/isolate-ai-agent.md",
	"docs/recipes/share-one-service.md",
}

func TestCLISkillAndWorkflowRecipesExist(t *testing.T) {
	skill := string(mustReadWorkflowFile(t, "../../"+cliSkillPath))
	name, desc, err := parseSkillFrontmatter(skill)
	if err != nil {
		t.Fatalf("%s frontmatter invalid: %v", cliSkillPath, err)
	}
	if name != "tailkeeper" {
		t.Errorf("%s frontmatter name = %q, want %q", cliSkillPath, name, "tailkeeper")
	}
	if strings.TrimSpace(desc) == "" {
		t.Errorf("%s frontmatter description is empty", cliSkillPath)
	}

	for _, rel := range newWorkflowRecipes {
		if strings.TrimSpace(string(mustReadWorkflowFile(t, "../../"+rel))) == "" {
			t.Errorf("%s is empty", rel)
		}
	}

	readmeText := string(mustReadWorkflowFile(t, "../../README.md"))
	for _, want := range append([]string{cliSkillPath}, newWorkflowRecipes...) {
		if !strings.Contains(readmeText, want) {
			t.Errorf("README.md does not reference %s", want)
		}
	}
	if !strings.Contains(readmeText, "Headscale is not supported") || !strings.Contains(readmeText, "api.tailscale.com") {
		t.Error("README.md does not state 'Headscale is not supported' (api.tailscale.com only)")
	}

	recipesIndex := string(mustReadWorkflowFile(t, "../../docs/recipes/README.md"))
	for _, rel := range newWorkflowRecipes {
		base := strings.TrimPrefix(rel, "docs/recipes/")
		if !strings.Contains(recipesIndex, base) {
			t.Errorf("docs/recipes/README.md does not list %s", base)
		}
	}
}

func mustReadWorkflowFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func parseSkillFrontmatter(doc string) (name, description string, err error) {
	if !strings.HasPrefix(doc, "---\n") {
		return "", "", fmt.Errorf("missing opening --- delimiter")
	}
	rest := strings.TrimPrefix(doc, "---\n")
	end := strings.Index(rest, "\n---\n")
	if end < 0 {
		return "", "", fmt.Errorf("missing closing --- delimiter")
	}
	var fm struct {
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
	}
	if err := yaml.Unmarshal([]byte(rest[:end]), &fm); err != nil {
		return "", "", err
	}
	return fm.Name, fm.Description, nil
}

var (
	inlineCmdRE    = regexp.MustCompile("`(tailkeeper [^`\n]+)`")
	shellAssignRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*="\$\((tailkeeper [^)]*)\)"$`)
	placeholderMap = map[string]string{
		"<planId>":    "0123456789ab",
		"<id>":        "0123456789ab",
		"<pseudonym>": "p:k7x2m5qd4a",
		"<src>":       "tag:agent",
		"<dst:port>":  "tag:prod:22",
	}
)

func extractTailkeeperCommands(doc string) []string {
	var cmds []string
	fenced := false
	fenceChar := byte(0)
	fenceTicks := 0
	fenceTag := ""

	for _, line := range strings.Split(strings.ReplaceAll(doc, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if !fenced {
			if len(trimmed) >= 3 && (trimmed[0] == '`' || trimmed[0] == '~') {
				ch := trimmed[0]
				n := 0
				for n < len(trimmed) && trimmed[n] == ch {
					n++
				}
				if n >= 3 {
					fenced = true
					fenceChar = ch
					fenceTicks = n
					fields := strings.Fields(trimmed[n:])
					if len(fields) > 0 {
						fenceTag = fields[0]
					} else {
						fenceTag = ""
					}
					continue
				}
			}
			for _, m := range inlineCmdRE.FindAllStringSubmatch(line, -1) {
				cmds = append(cmds, m[1])
			}
			continue
		}
		if len(trimmed) >= fenceTicks {
			allMatch := true
			for i := 0; i < len(trimmed); i++ {
				if trimmed[i] != fenceChar {
					allMatch = false
					break
				}
			}
			if allMatch {
				fenced = false
				fenceTag = ""
				continue
			}
		}
		if fenceTag == "hujson" || fenceTag == "json" || fenceTag == "yaml" {
			continue
		}
		if m := shellAssignRE.FindStringSubmatch(trimmed); m != nil {
			cmds = append(cmds, m[1])
			continue
		}
		if strings.HasPrefix(trimmed, "tailkeeper ") || trimmed == "tailkeeper" {
			cmds = append(cmds, trimmed)
		}
	}
	return cmds
}

func extractHuJSONBlocks(doc string) []string {
	var blocks []string
	inFence := false
	var buf []string
	for _, line := range strings.Split(strings.ReplaceAll(doc, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if !inFence {
			if trimmed == "```hujson" {
				inFence = true
				buf = nil
			}
			continue
		}
		if trimmed == "```" {
			blocks = append(blocks, strings.Join(buf, "\n"))
			inFence = false
			continue
		}
		buf = append(buf, line)
	}
	return blocks
}

func extractMarkdownSection(doc, heading string) string {
	idx := strings.Index(doc, heading+"\n")
	if idx < 0 {
		return ""
	}
	rest := doc[idx+len(heading)+1:]
	if next := strings.Index(rest, "\n## "); next >= 0 {
		return rest[:next]
	}
	return rest
}

type dryParseStop struct{}

func validatePlanArgsOnNoPlans(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("plan needs a subcommand")
	}
	sub := args[0]
	rest := args[1:]
	var needID bool
	switch sub {
	case "show", "verify", "apply", "status":
		needID = true
	case "sign":
		needID = true
	case "prune":
		needID = false
	default:
		return fmt.Errorf("unknown plan subcommand %q", sub)
	}
	var pos []string
	sawKey := false
	wantVal := ""
	for _, tok := range rest {
		if wantVal != "" {
			if strings.TrimSpace(tok) == "" {
				return fmt.Errorf("%s needs a non-empty value", wantVal)
			}
			wantVal = ""
			continue
		}
		switch {
		case tok == "--json" || tok == "-json":
		case tok == "--key" && sub == "sign":
			sawKey = true
			wantVal = "--key"
		case strings.HasPrefix(tok, "--key=") && sub == "sign":
			if strings.TrimSpace(strings.TrimPrefix(tok, "--key=")) == "" {
				return fmt.Errorf("--key needs a non-empty value")
			}
			sawKey = true
		case tok == "--older-than" && sub == "prune":
			wantVal = "--older-than"
		case strings.HasPrefix(tok, "--older-than=") && sub == "prune":
			if strings.TrimSpace(strings.TrimPrefix(tok, "--older-than=")) == "" {
				return fmt.Errorf("--older-than needs a non-empty value")
			}
		case strings.HasPrefix(tok, "-"):
			return fmt.Errorf("unknown plan %s flag %q", sub, tok)
		default:
			pos = append(pos, tok)
		}
	}
	if wantVal != "" {
		return fmt.Errorf("%s needs a non-empty value", wantVal)
	}
	if sub == "sign" && !sawKey {
		return fmt.Errorf("plan sign needs --key")
	}
	if needID && len(pos) != 1 {
		return fmt.Errorf("plan %s expects 1 plan ID, got %d", sub, len(pos))
	}
	if !needID && len(pos) != 0 {
		return fmt.Errorf("plan %s takes no positional args, got %v", sub, pos)
	}
	return nil
}

func validateTailkeeperCommand(cmd, fixtureDir string) error {
	if idx := strings.Index(cmd, "#"); idx >= 0 {
		cmd = cmd[:idx]
	}
	if idx := strings.Index(cmd, "|"); idx >= 0 {
		cmd = cmd[:idx]
	}
	fields := strings.Fields(cmd)
	if len(fields) == 0 || fields[0] != "tailkeeper" {
		return nil
	}
	args := make([]string, 0, len(fields)-1)
	for i := 1; i < len(fields); i++ {
		f := fields[i]
		if rep, ok := placeholderMap[f]; ok {
			f = rep
		} else if i > 1 && (fields[i-1] == "--from" || fields[i-1] == "--invariants") && (f == "policy.hujson" || f == "invariants.hujson") {
			f = filepath.Join(fixtureDir, f)
		} else if i > 1 && fields[i-1] == "--out" && f == "invariants.hujson" {
			f = filepath.Join(fixtureDir, "new-invariants.hujson")
		}
		args = append(args, f)
	}
	if !platform.Plans {
		// Skip leading globals to see if this invokes `plan`.
		j := 0
		for j < len(args) {
			if args[j] == "--json" || args[j] == "-json" {
				j++
				continue
			}
			if (args[j] == "--context" || args[j] == "-context") && j+1 < len(args) {
				j += 2
				continue
			}
			if strings.HasPrefix(args[j], "--context=") || strings.HasPrefix(args[j], "-context=") {
				j++
				continue
			}
			break
		}
		if j < len(args) && args[j] == "plan" {
			return validatePlanArgsOnNoPlans(args[j+1:])
		}
	}

	var out, errBuf bytes.Buffer
	reachedBuild := false
	stop := func(context.Context, string) (*app.App, error) {
		reachedBuild = true
		panic(dryParseStop{})
	}
	r := cli.Runner{
		Stdout:            &out,
		Stderr:            &errBuf,
		Build:             stop,
		BuildNoCredential: stop,
	}
	var code int
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				if _, ok := rec.(dryParseStop); !ok {
					panic(rec)
				}
			}
		}()
		code = r.Run(context.Background(), args)
	}()
	if reachedBuild || code == 0 {
		return nil
	}
	return fmt.Errorf("command %q failed CLI validation (exit %d): %s", cmd, code, strings.TrimSpace(errBuf.String()))
}

func TestSkillAndRecipesCommandsExistAndAreClean(t *testing.T) {
	fixtureDir := t.TempDir()
	// Isolate the dry-parse CLI harness from the developer's environment.
	t.Setenv("HOME", fixtureDir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(fixtureDir, "xdg-config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(fixtureDir, "xdg-state"))
	for _, kv := range os.Environ() {
		if k, _, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(k, "TAILKEEPER_") {
			t.Setenv(k, "")
			if err := os.Unsetenv(k); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, name := range []string{"policy.hujson", "invariants.hujson"} {
		if err := os.WriteFile(filepath.Join(fixtureDir, name), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := validatePlanArgsOnNoPlans([]string{"sign", "--key=", "0123456789ab"}); err == nil {
		t.Error("validatePlanArgsOnNoPlans accepted empty --key=")
	}
	if err := validatePlanArgsOnNoPlans([]string{"prune", "--older-than="}); err == nil {
		t.Error("validatePlanArgsOnNoPlans accepted empty --older-than=")
	}

	// Negative controls: all defect classes must be rejected by the real CLI parser.
	negatives := []struct {
		name string
		cmd  string
	}{
		{"unknown verb", "tailkeeper devices frobnicate"},
		{"unknown area", "tailkeeper bogus list"},
		{"wrong area for logs audit", "tailkeeper audit log"},
		{"missing verb", "tailkeeper devices --stale-days 30"},
		{"unknown flag", "tailkeeper devices list --bogus-flag"},
		{"out without policy", "tailkeeper doctor --out invariants.hujson"},
		{"invalid enum flag value", "tailkeeper acl get --view compact"},
		{"invalid node id shape", "tailkeeper devices set-tags not-a-node-id --tags tag:agent"},
	}
	for _, tc := range negatives {
		if err := validateTailkeeperCommand(tc.cmd, fixtureDir); err == nil {
			t.Errorf("negative control %q failed: accepted %q", tc.name, tc.cmd)
		}
	}
	if err := validateTailkeeperCommand("tailkeeper --json devices set-tags nAAAA11CNTRL --tags tag:agent", fixtureDir); err != nil {
		t.Fatalf("positive control failed: %v", err)
	}

	allowedIDs := map[string]bool{
		"nAAAA11CNTRL": true,
		"nBBBB11CNTRL": true,
	}
	idRE := regexp.MustCompile(`\b(?:[A-Z0-9]{10,}|[A-Za-z0-9]+CNTRL)\b`)
	ipv4RE := regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	emailRE := regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	pseudonymRE := regexp.MustCompile(`\bp:[A-Za-z0-9]+\b`)
	homeRE := regexp.MustCompile(`~/[^` + "`" + `)\n,;:"']+`)
	allowedHomePrefixes := []string{
		"~/.local/bin",
		"~/.config/tailkeeper",
		"~/Library/Application Support/tailkeeper",
		"~/Library/Logs/tailkeeper",
		"~/.local/state/tailkeeper",
		"~/.claude/skills",
		"~/.agents/skills",
		"~/.codex/skills",
		"~/.ssh/",
	}

	checkHygiene := func(label, text string) {
		t.Helper()
		for _, id := range idRE.FindAllString(text, -1) {
			if !allowedIDs[id] {
				t.Errorf("%s contains non-synthetic identifier-shaped value %q", label, id)
			}
		}
		if strings.Contains(strings.ToLower(text), ".ts.net") {
			t.Errorf("%s contains a .ts.net hostname", label)
		}
		for _, ip := range ipv4RE.FindAllString(text, -1) {
			t.Errorf("%s contains IPv4 literal %q", label, ip)
		}
		for _, email := range emailRE.FindAllString(text, -1) {
			if !strings.HasSuffix(strings.ToLower(email), "@example.com") {
				t.Errorf("%s contains non-example.com email %q", label, email)
			}
		}
		for _, tok := range pseudonymRE.FindAllString(text, -1) {
			if _, ok := privacy.Ref(tok); !ok {
				t.Errorf("%s contains invalid base32 pseudonym %q", label, tok)
			}
		}
		for _, home := range homeRE.FindAllString(text, -1) {
			ok := false
			for _, prefix := range allowedHomePrefixes {
				if strings.HasPrefix(home, prefix) {
					ok = true
					break
				}
			}
			if !ok {
				t.Errorf("%s contains unexpected home path %q", label, home)
			}
		}
	}

	// Verify README Common workflows commands and hygiene on both new README sections.
	readmeText := string(mustReadWorkflowFile(t, "../../README.md"))
	commonSection := extractMarkdownSection(readmeText, "## Common workflows")
	trustSection := extractMarkdownSection(readmeText, "## Trust and scope")
	checkHygiene("README.md ## Common workflows", commonSection)
	checkHygiene("README.md ## Trust and scope", trustSection)
	commonCmds := extractTailkeeperCommands(commonSection)
	if len(commonCmds) == 0 {
		t.Error("README.md ## Common workflows yielded zero tailkeeper commands")
	}
	for _, cmd := range commonCmds {
		if err := validateTailkeeperCommand(cmd, fixtureDir); err != nil {
			t.Errorf("README.md ## Common workflows: %v", err)
		}
	}

	// Pin lockdown-audit.md jq field names against the real devices list output structs.
	lockdownText := string(mustReadWorkflowFile(t, "../../docs/recipes/lockdown-audit.md"))
	for _, topField := range []string{"devices", "truncated"} {
		if !structHasJSONField(reflect.TypeFor[tools.DevicesListOutput](), topField) {
			t.Errorf("tools.DevicesListOutput no longer exposes json field %q", topField)
		}
		if !strings.Contains(lockdownText, "."+topField) {
			t.Errorf("docs/recipes/lockdown-audit.md no longer references .%s", topField)
		}
	}
	for _, field := range []string{"nodeId", "os", "clientVersion", "updateAvailable", "tags"} {
		if !structHasJSONField(reflect.TypeFor[tools.Device](), field) {
			t.Errorf("tools.Device no longer exposes json field %q", field)
		}
		if !strings.Contains(lockdownText, "."+field) {
			t.Errorf("docs/recipes/lockdown-audit.md no longer references .%s", field)
		}
	}

	docs := append([]string{cliSkillPath}, newWorkflowRecipes...)
	for _, rel := range docs {
		text := string(mustReadWorkflowFile(t, "../../"+rel))
		cmds := extractTailkeeperCommands(text)
		if len(cmds) == 0 {
			t.Errorf("%s yielded zero tailkeeper commands", rel)
		}
		for _, cmd := range cmds {
			if err := validateTailkeeperCommand(cmd, fixtureDir); err != nil {
				t.Errorf("%s: %v", rel, err)
			}
		}
		for i, block := range extractHuJSONBlocks(text) {
			if _, err := acl.Parse(context.Background(), []byte(block)); err != nil {
				t.Errorf("%s hujson block %d failed acl.Parse: %v", rel, i+1, err)
			}
			std, err := hujson.Standardize([]byte(block))
			if err != nil {
				t.Errorf("%s hujson block %d failed hujson.Standardize: %v", rel, i+1, err)
				continue
			}
			var pol struct {
				TagOwners map[string][]string `json:"tagOwners"`
			}
			if err := json.Unmarshal(std, &pol); err != nil {
				t.Errorf("%s hujson block %d failed json.Unmarshal: %v", rel, i+1, err)
				continue
			}
			if len(pol.TagOwners) > 0 {
				refsTK := false
				for _, owners := range pol.TagOwners {
					if slices.Contains(owners, "tag:tailkeeper") {
						refsTK = true
						break
					}
				}
				if refsTK {
					if _, ok := pol.TagOwners["tag:tailkeeper"]; !ok {
						t.Errorf("%s hujson block %d references tag:tailkeeper in tagOwners without defining it", rel, i+1)
					}
				}
			}
		}
		checkHygiene(rel, text)
	}
}

func structHasJSONField(typ reflect.Type, name string) bool {
	for i := 0; i < typ.NumField(); i++ {
		tag := typ.Field(i).Tag.Get("json")
		key, _, _ := strings.Cut(tag, ",")
		if key == name {
			return true
		}
	}
	return false
}
