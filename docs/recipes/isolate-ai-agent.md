# Isolate an AI agent VM or container

This workflow uses device tags, one-way `grants`, and invariants to let your personal devices reach an AI agent VM or container (`tag:agent`) while blocking the agent host from initiating connections back to your personal or production devices.

## 1. Define tags and one-way grants

Merge these sections into your candidate policy file (`policy.hujson`, exported from the admin console or your GitOps repo) rather than overwriting unrelated rules. Include `tag:tailkeeper` in `tagOwners` only for the tags you want `tailkeeper` to assign through gated `devices set-tags` plans:

```hujson
{
  "tagOwners": {
    "tag:tailkeeper": ["autogroup:admin"],
    "tag:personal": ["autogroup:admin"],
    "tag:prod": ["autogroup:admin"],
    "tag:agent": ["autogroup:admin", "tag:tailkeeper"]
  },
  "grants": [
    {
      "src": ["tag:personal"],
      "dst": ["tag:agent"],
      "ip": ["tcp:22", "tcp:8080"]
    }
  ],
  "ssh": [
    {
      "action": "accept",
      "src": ["tag:personal"],
      "dst": ["tag:agent"],
      "users": ["agent"]
    }
  ]
}
```

Do not put `autogroup:member` or broad `dst: ["*"]` grants on `tag:agent`. Keep credentials and secrets out of the agent VM; tagging isolates network reachability, not files already stored on that machine.

Note: tagging a device in Tailscale replaces its user ownership with tag ownership. Apply `tag:personal` only to dedicated operator jump hosts or workstations you intend to manage as tagged nodes; if your laptop or phone should stay user-owned, use `autogroup:admin` or an operator group (such as `group:ops`) as `src` instead (user and group sources also let `ssh` use `"action": "check"`). If you use `autogroup:admin` or `group:ops` instead of `tag:personal`, replace `tag:personal` accordingly in `invariants.hujson` and the `acl test` commands below.

## 2. Write invariants testing one-way isolation

Create `invariants.hujson` (mode `0600`) asserting what must work and listing every sensitive destination and port that must be denied (invariants test the pairs you list):

```hujson
{
  "tests": [
    {
      "src": "tag:personal",
      "accept": ["tag:agent:22", "tag:agent:8080"]
    },
    {
      "src": "tag:agent",
      "deny": ["tag:personal:22", "tag:personal:443", "tag:prod:22", "tag:prod:443"]
    }
  ],
  "sshTests": [
    {
      "src": "tag:agent",
      "dst": ["tag:personal", "tag:prod"],
      "deny": ["root", "admin"]
    }
  ]
}
```

## 3. Validate and diff before applying the policy

Validate the candidate policy against the invariants and inspect the semantic diff against the live policy (nothing is applied):

```
tailkeeper acl validate --from policy.hujson --invariants invariants.hujson
tailkeeper acl diff --against live --from policy.hujson
```

`acl validate` exits `0` on `pass`, `9` if an invariant fails, `2` if the policy is invalid or has an unresolved selector, and `1` if the answer is `unknown` (never treat `unknown` as a pass). Apply the reviewed policy in the admin console or through your GitOps PR flow.

## 4. Verify live reachability

Once the policy is live, verify directly against Tailscale's validator:

```
tailkeeper acl test tag:agent --deny tag:personal:22 --deny tag:personal:443 --deny tag:prod:22 --deny tag:prod:443
tailkeeper acl test tag:personal --accept tag:agent:22 --accept tag:agent:8080
```

## 5. Tag the agent node through the approval gate

Look up the node ID (replace `nAAAA11CNTRL` with the node ID from `devices list`). Remember that `devices set-tags` replaces the device's **entire** tag set, so `--tags` must list every tag the device should keep:

```
tailkeeper devices list
tailkeeper devices set-tags nAAAA11CNTRL --tags tag:agent
```

`devices set-tags` changes nothing immediately: it returns `approval_required` and a `<planId>`.

- **SSH signing route** (see `docs/recipes/write-setup.md`):
  ```
  tailkeeper plan show <planId>
  tailkeeper plan sign <planId> --key ~/.ssh/id_ed25519_sk
  tailkeeper plan apply <planId>
  ```
- **macOS Touch ID helper route** (after `tailkeeper setup writes --tags tag:agent` — pass every tag `tag:tailkeeper` owns in `tagOwners`, e.g. `--tags tag:agent,tag:media` if combining recipes):
  ```
  tailkeeper plan apply <planId>
  ```

After applying, re-run `tailkeeper security explain --invariants invariants.hujson` whenever you edit the policy to confirm `tag:agent` still cannot reach personal or production devices.
