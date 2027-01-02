# Audit and lock down a tailnet

This workflow uses only read-only checks to find stale nodes, outdated clients (including clients older than `1.106` for post-quantum key exchange), shipped security advisories, and policy gaps between what you intend and what the live policy allows.

## 1. Verify configuration, scopes, and audit log

```
tailkeeper doctor
```

Fix any failing check before trusting scan results. Confirm `privacy key` is loaded if you want consistent pseudonyms, and confirm `audit log` reports an intact chain.

## 2. Find stale nodes and clients behind `1.106`

`tailkeeper devices list` reads the device inventory from `api.tailscale.com`. Use `--stale-days` for offline devices you may want to revoke or remove, and check `updateAvailable` plus `clientVersion` for post-quantum key exchange readiness (introduced in Tailscale `1.106`):

```
tailkeeper devices list --stale-days 30
```

To list every device whose reported `clientVersion` is below `1.106.0` or where Tailscale reports an available update (requires `jq`):

```sh
#!/bin/sh
set -eu

devices_json="$(tailkeeper --json devices list)"
printf '%s\n' "$devices_json" | jq -r '
  (if .truncated then error("devices list truncated at 512 rows; narrow with --os or --tags") else . end)
  | .devices[]
  | (.clientVersion // "") as $raw
  | (if ($raw | test("^[0-9]+\\.[0-9]+\\.[0-9]+")) then ($raw | capture("^(?<maj>[0-9]+)\\.(?<min>[0-9]+)\\.(?<pat>[0-9]+)")) else null end) as $v
  | select(
      .updateAvailable == true
      or $v == null
      or (($v.maj | tonumber) < 1)
      or (($v.maj | tonumber) == 1 and ($v.min | tonumber) < 106)
    )
  | [.nodeId, .os, ($raw | if . == "" then "unknown" else . end), ("update=" + (.updateAvailable | tostring)), ((.tags // []) | join(","))]
  | @tsv
'
```

Why this is separate from `security scan`: post-quantum key exchange in `1.106` is a release feature, not a security bulletin. `security scan` judges devices only against the official Tailscale security bulletins embedded in the binary, so checking `1.106` through `devices list` avoids fake vulnerability findings.

Check this machine's CLI and running daemon separately (a newer CLI does not prove the daemon restarted):

```
tailkeeper local version
tailkeeper local status --peers
```

## 3. Run the shipped advisory scan

```
tailkeeper security scan fleet --format text
```

Interpret exit codes carefully:

- Exit `8`: one or more `affected` or `potentially_affected` findings met `--threshold` (default `low`; rules without a severity count at every threshold).
- Exit `1`: no findings met `--threshold`, and coverage is `partial` — either because of the shipped catalog's expected feature or intent limits (with the shipped catalog today, a healthy fleet still exits `1` because three features required by `TS-2026-014`..`TS-2026-017` — `ssh_forwarding_allowed`, `serve_unix_backend`, `serve_tls_multi_mount` — have no observation source) or because a collection source failed (such as an unavailable or rejected credential, an API error, or a missing local `tailscale` binary, recorded as a gap in `.coverage`).
- Exit `0`: complete coverage with no findings at or above `--threshold` (reserved for when every rule in the catalog has full version, feature, and requested intent coverage).
- Any other non-zero exit (`2` usage, `6` configuration or `audit.reads: none`, `7` audit log): the scan could not start.

Do not gate CI or scripts on exit `8` alone (which fails open when the scan could not run): fail on exit `8` and on any exit code other than `0` or `1`, and when exit is `1` inspect `--json` `.coverage` (checking each row's `status` and `explanation`) to confirm no unexpected collection error occurred — on a node with a running local `tailscale` daemon, `versions` and `catalog` are `"complete"` and `features` names only the three unsourced features above (on a headless runner without local `tailscale`, `versions` and `features` also record `local_binary_missing`, whereas a credential or API failure records its error in `versions` and `features` and must fail the check).

Use `--json` for scripts or `--format markdown` for a review summary. Remember that `security scan` only checks the rules listed in `catalog.rules`; see `docs/security/coverage.md` and `docs/security/advisories.md`.

## 4. Check live policy intent with invariants

Generate a private starter invariants file (`0600`, never overwritten):

```
tailkeeper doctor --policy --out invariants.hujson --admin-group group:admin --tag tag:prod
```

Review and edit `invariants.hujson` so it names the access rules that must hold (for example, personal devices reach servers, while tagged workloads cannot reach personal or admin ports). Then run the CLI-only policy explainer:

```
tailkeeper security explain --invariants invariants.hujson
```

`security explain` reads the live policy and sends canary-backed validation requests to `POST .../acl/validate` (which makes no policy change). It prints `met` (exit 0), `unmet` (exit 8), `met_with_limits` (exit 1), `unknown` (exit 1), or `not_evaluated` (exit 1, for example past the 64-pair cap) for each expectation, candidate matching rules, and what a compromised source could reach under the witnessed policy. Do not treat exit `1` as an unconditional pass.

## 5. Next steps

- Point `acl.invariantsFile` at your reviewed `invariants.hujson` so `acl validate` enforces it on every proposed policy change. When `acl.invariantsFile` is set, `security scan` also records an `intent` coverage row (`partial: intent not evaluated`); run `security explain` to witness live policy intent.
- Automate PR checks with `docs/recipes/github-actions.md` and scheduled drift checks with `docs/recipes/cron.md`.
- Keep `invariants.hujson` mode `0600`; it is an owner document and may contain real logins.
