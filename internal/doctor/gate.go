package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/abm9111/tailkeeper/internal/app"
	"github.com/abm9111/tailkeeper/internal/config"
	"github.com/abm9111/tailkeeper/internal/gate"
	"github.com/abm9111/tailkeeper/internal/plan"
	"github.com/abm9111/tailkeeper/internal/registry"
	"github.com/abm9111/tailkeeper/internal/safefile"
	"github.com/abm9111/tailkeeper/internal/signer"
	"github.com/abm9111/tailkeeper/internal/tkerr"
	"github.com/abm9111/tailkeeper/internal/tools"
)

// gateRowNames are the checks gateChecks reports.
var gateRowNames = []string{"ssh-keygen", "allowed_signers", "write credential", "write scopes", "kill switch", "plans directory", "approver", "approver opt-in"}

// writeClientScope is the one write scope this slice's tools need (design §7.2):
// a write client that holds more can do more than the plans tailkeeper builds.
const writeClientScope = "devices:core"

// writeClientTag is the documented tag of tailkeeper's clients (design §7.2). The
// devices:core scope cannot apply a tag the client does not carry.
const writeClientTag = "tag:tailkeeper"

// sshVersionFn is the read of the OpenSSH version; tests replace it so that no
// test depends on the host's binaries.
var sshVersionFn = sshVersion

// sshVersion reads the version of the OpenSSH suite ssh-keygen belongs to. No
// ssh-keygen build has a version flag, and the ssh beside it does, with a fixed
// argv; its first line is the version line.
func sshVersion(ctx context.Context, keygen string) (string, error) {
	ssh := filepath.Join(filepath.Dir(keygen), "ssh")
	out, err := exec.CommandContext(ctx, ssh, "-V").CombinedOutput() //nolint:gosec // G204: the path is gate.sshKeygen's directory and the argument list is fixed
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	if !strings.HasPrefix(line, "OpenSSH_") {
		return "", fmt.Errorf("ssh -V wrote %q", line)
	}
	return line, nil
}

// gateChecks reports the write gate's state (design §7.5, §8): the signer binary,
// the signer list, the write credential and the scopes it should hold, the kill
// switch, the plans directory and the Touch ID approver. It never resolves the write
// credential and never runs the helper, so it cannot print a value from the one or
// start the other.
func gateChecks(ctx context.Context, r *Report, a *app.App) {
	if a == nil || a.Loaded == nil {
		return
	}
	cfg := a.Loaded.Config.Gate
	provider, write := a.WriteProvider()
	_, touchID := cfg.TouchID()
	if !write && !touchID && cfg.AllowedSigners == "" {
		r.skipped("no write credential, no allowed_signers and no Touch ID approver; writes are off, and docs/recipes/write-setup.md sets one up", gateRowNames...)
		return
	}
	if touchID && cfg.AllowedSigners == "" {
		// No SSH-signed plan can be approved without a signer list, so OpenSSH is not needed.
		r.add("ssh-keygen", NA, "not used: the Touch ID approver signs the plans", "")
		r.add("allowed_signers", NA, "not used: the Touch ID approver signs the plans", "")
	} else {
		keygenCheck(ctx, r, cfg.SSHKeygen)
		allowedSignersCheck(r, cfg.AllowedSigners, write, cfg)
	}
	writeClassCheck(r, provider, write, cfg)
	writeScopesCheck(ctx, r, a, provider, write, touchID)
	killSwitchCheck(r, a.Loaded.Dirs.State)
	plansDirCheck(r, a, cfg)
	approverCheck(ctx, r, cfg)
	optInCheck(r, a, cfg)
}

// keygenCheck reports whether ssh-keygen is there and which OpenSSH version it
// belongs to.
func keygenCheck(ctx context.Context, r *Report, configured string) {
	path := signer.Path(configured)
	fi, err := os.Stat(path)
	switch {
	case err != nil:
		r.add("ssh-keygen", Fail, "not found at "+maskRow(path),
			"install OpenSSH, or set gate.sshKeygen to the absolute path of ssh-keygen")
		return
	case fi.IsDir():
		r.add("ssh-keygen", Fail, "the path is a directory, not the ssh-keygen binary: "+maskRow(path),
			"set gate.sshKeygen to the absolute path of ssh-keygen")
		return
	}
	version, err := sshVersionFn(ctx, path)
	if err != nil {
		r.add("ssh-keygen", Warn, "found at "+maskRow(path)+"; the version could not be read: "+maskRow(err.Error()),
			"check that the OpenSSH client is installed beside ssh-keygen")
		return
	}
	r.add("ssh-keygen", OK, maskRow(version)+" at "+maskRow(path), "")
}

// allowedSignersCheck loads allowed_signers. Every line must name its namespaces:
// the parser refuses one that does not, so a key listed for plans cannot sign
// something else by accident (design §8.2). A list with no security key still
// approves plans, at session assurance instead of presence, and says so.
func allowedSignersCheck(r *Report, path string, writeConfigured bool, cfg config.Gate) {
	if path == "" {
		s, detail := NA, "not configured; no plan can be approved"
		if writeConfigured {
			s, detail = Fail, "not configured, so a write credential in this context can never be used: no plan can be approved"
		}
		r.add("allowed_signers", s, detail,
			`set gate.allowedSigners to the absolute path of an allowed_signers file, with namespaces="`+signer.NamespacePlan+`" on every line`)
		return
	}
	// The signer list decides who may approve a write, so it is read through the
	// checked private-file reader: a regular file the owner owns that group and
	// others cannot write. A list another account can edit is no gate at all.
	data, err := safefile.Read(path, safefile.Options{Code: tkerr.ConfigUnsafe, Verify: config.OwnedBy(os.Getuid())})
	if err != nil {
		r.addErr("allowed_signers", Fail, err)
		return
	}
	signers, err := signer.ParseAllowed(data)
	if err != nil {
		r.addErr("allowed_signers", Fail, err)
		return
	}
	if len(signers) == 0 {
		r.add("allowed_signers", Fail, "the file lists no keys, so no plan can be approved",
			"add a line with a public key and namespaces=\""+signer.NamespacePlan+"\"")
		return
	}
	hardware := 0
	for _, s := range signers {
		if s.SK {
			hardware++
		}
	}
	switch hardware {
	case 0:
		detail := fmt.Sprintf("%d key(s), none hardware-backed: every approval carries session assurance, not presence", len(signers))
		// The prompt is not the barrier; the key is. With a session minimum, code
		// running as the owner and able to read the key can sign a plan itself.
		if tiers := sessionMinimum(cfg); len(tiers) > 0 {
			detail += fmt.Sprintf("; %s needs only session, so an agent with a shell and access to the signing key can sign a plan as you: use an sk- key with verify-required, or a passphrase key never added to ssh-agent, and raise gate.minAssurance to presence",
				strings.Join(tiers, " and "))
		}
		r.add("allowed_signers", Warn, detail,
			"add a security key with `ssh-keygen -t ed25519-sk -O verify-required`, then list its public key with namespaces=\""+signer.NamespacePlan+"\"")
	default:
		r.add("allowed_signers", OK, fmt.Sprintf("%d key(s), %d hardware-backed; a signature from one earns presence assurance", len(signers), hardware), "")
	}
}

// sessionMinimum lists the write tiers whose minimum assurance is session: the
// default, and the level a software key earns (design §8.3).
func sessionMinimum(cfg config.Gate) []string {
	var out []string
	for _, tier := range []string{string(registry.TierEscalation), string(registry.TierIrreversible)} {
		if gate.MinAssurance(cfg, tier) == config.AssuranceSession {
			out = append(out, tier)
		}
	}
	return out
}

// writeClassCheck reports the selected context's write credential. The provider
// was validated at load; a value never leaves it, because this process resolves
// none. With no provider and a Touch ID approver, the helper holds the credential, but only
// where it can run and setup has pinned it: otherwise the row is n/a with the approver
// row's reason, never OK (R2-3).
func writeClassCheck(r *Report, p config.Provider, ok bool, cfg config.Gate) {
	if ap, touchID := cfg.TouchID(); !ok && touchID {
		if why := approverBlock(ap); why != "" {
			r.add("write credential", NA, why+", so the helper holds no write credential here", "run setup_writes in Claude on a Mac")
			return
		}
		r.add("write credential", OK, "held by the Touch ID helper; it never reaches tailkeeper", "")
		return
	}
	if !ok {
		r.add("write credential", Info, "not configured: write tools are hidden and no plan can run",
			"set credentials.write to exec or oidc; docs/recipes/write-setup.md has the owner steps")
		return
	}
	switch p.Provider {
	case "exec", "oidc":
		r.add("write credential", OK, p.Provider+" provider; only the __exec-plan child resolves it", "")
	default:
		r.add("write credential", Fail, "the provider "+maskRow(p.Provider)+" is not one this slice allows",
			"set the write provider to exec or oidc")
	}
}

// writeScopesCheck reads the write client's key record when it names a client ID.
// An exec provider keeps the client identity out of this process, so its scopes
// cannot be read here, and the row says what the client should hold instead. The Touch
// ID helper's client is checked by setup, which refuses an over-scoped one.
func writeScopesCheck(ctx context.Context, r *Report, a *app.App, p config.Provider, ok, touchID bool) {
	const name = "write scopes"
	if !ok && touchID {
		r.add(name, Info, "checked by setup: the helper refuses a write client that holds more than "+writeClientScope+"; it is not read again here", "")
		return
	}
	if !ok {
		r.add(name, NA, "no write credential is configured", "")
		return
	}
	if p.Provider != "oidc" {
		r.add(name, Info, "not checked: the exec provider keeps the client ID out of the parent process; the write client should hold "+writeClientScope+" and carry "+writeClientTag+", and nothing else",
			"")
		return
	}
	if p.ClientID == "" {
		r.add(name, Fail, "the oidc write provider names no client ID", "set credentials.write.clientId")
		return
	}
	var key tools.Key
	args, err := json.Marshal(map[string]string{"id": p.ClientID})
	if err != nil {
		r.add(name, Warn, "cannot encode the write client's ID", "")
		return
	}
	if err := call(ctx, a, "key_get", string(args), &key); err != nil {
		r.addReadErr(name, err)
		return
	}
	var extra []string
	for _, s := range key.Scopes {
		if s != writeClientScope {
			extra = append(extra, s)
		}
	}
	var problems []string
	if len(key.Scopes) == 0 {
		problems = append(problems, "the key record lists no scopes")
	}
	if len(extra) > 0 {
		problems = append(problems, "it holds more than it needs: "+strings.Join(extra, ", "))
	}
	if !containsString(key.Tags, writeClientTag) {
		problems = append(problems, "it carries no "+writeClientTag+" tag")
	}
	if len(problems) > 0 {
		r.add(name, Warn, strings.Join(problems, "; ")+"; the write client should hold "+writeClientScope+" with "+writeClientTag+" and nothing else",
			"create the write client with "+writeClientScope+" and "+writeClientTag+" only (docs/recipes/write-setup.md)")
		return
	}
	r.add(name, OK, writeClientScope+" and "+writeClientTag+" only; the oidc token is unscoped until the exchange endpoint accepts narrower scopes, so this identity must serve no other credential class", "")
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// killSwitchCheck reports the marker that stops every write (design §8.1). A
// marker that cannot be read stops writes too, as gate.Check treats it.
func killSwitchCheck(r *Report, stateDir string) {
	if stateDir == "" {
		r.add("kill switch", NA, "not checked: no state directory is configured", "")
		return
	}
	path := gate.KillSwitchPath(stateDir)
	// Lstat, as the gate uses: a dangling or any DISABLED entry stops writes.
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		r.add("kill switch", Warn, "on: every write is stopped because DISABLED is present at "+maskRow(path),
			"remove it to allow writes again")
	case errors.Is(err, fs.ErrNotExist):
		r.add("kill switch", OK, "off: no DISABLED marker in the state directory", "")
	default:
		r.addErr("kill switch", Fail, tkerr.Wrap(tkerr.KillSwitch, err, "cannot read the kill switch at "+maskRow(path)+", so writes are stopped",
			"check the state directory's permissions"))
	}
}

// plansDirCheck reports the plans directory's mode and its files' modes: a plan
// holds personal data, so only the owner may read it (design §9.6).
func plansDirCheck(r *Report, a *app.App, cfg config.Gate) {
	const name = "plans directory"
	if cfg.PlansDir == "" && a.Loaded.Dirs.State == "" {
		r.add(name, NA, "not checked: no state directory is configured", "")
		return
	}
	dir := plan.Dir(cfg.PlansDir, a.Loaded.Dirs.State)
	fi, err := os.Stat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.add(name, Info, "not created yet; tailkeeper creates it with mode 0700 on the first plan", "")
		return
	case err != nil:
		r.addErr(name, Fail, tkerr.Wrap(tkerr.ConfigUnsafe, err, "cannot inspect the plans directory: "+maskRow(err.Error()), "check the directory's path"))
		return
	case !fi.IsDir():
		r.add(name, Fail, "the plans path is not a directory: "+maskRow(dir), "name a directory for gate.plansDir")
		return
	}
	if runtime.GOOS == "windows" {
		r.add(name, Info, "found at "+maskRow(dir)+"; Windows reports no POSIX modes, so check its access yourself", "")
		return
	}
	mode := fi.Mode().Perm()
	if mode&0o077 != 0 {
		r.add(name, Fail, fmt.Sprintf("the directory is %04o, so other users can reach the plans in it", mode),
			"run chmod 700 on the plans directory")
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		r.addErr(name, Fail, tkerr.Wrap(tkerr.ConfigUnsafe, err, "cannot list the plans directory: "+maskRow(err.Error()), ""))
		return
	}
	var open []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			r.addErr(name, Fail, tkerr.Wrap(tkerr.ConfigUnsafe, err, "cannot inspect a plan file: "+maskRow(err.Error()), ""))
			return
		}
		if info.Mode().Perm()&0o077 != 0 {
			open = append(open, e.Name())
		}
	}
	if len(open) > 0 {
		r.add(name, Fail, fmt.Sprintf("%d plan file(s) are not 0600 and other users can reach them, starting with %s", len(open), maskRow(open[0])),
			"run chmod 600 on the files in the plans directory")
		return
	}
	r.add(name, OK, fmt.Sprintf("%04o, %d plan file(s), all 0600", mode, len(entries)), "")
}
