# One gated write: a device's tags

This recipe sets up the first write slice of milestone M2: `device_set_tags`, which replaces one device's tag set after you sign the plan. It names every step and holds no value.

**Personal mode stops misuse through tool calls only.** Code that runs as you can edit `allowed_signers`, the gate configuration and the plans directory, delete the kill switch and resolve the write secret through its provider. It can approve and run a plan without you. Sandbox your agent, keep the read and write clients separate, and treat hardened mode (M6) as the control for same-user code. Design §3 and §26 say the same.

## 1. Decide which tags the client may apply

The write client carries the tag `tag:tailkeeper`. A tag it applies must be one it owns in `tagOwners`, so add `tag:tailkeeper` to the `tagOwners` entry of every tag a plan should set. That is a policy change: make it through your usual GitOps flow (a pull request, `acl validate`, `acl diff`, review), never by pasting into the admin console, and never from an agent's tool call. tailkeeper does not edit the policy.

If the tag list you want is already owned by `tag:tailkeeper`, skip this step.

## 2. Create the write client

In the admin console, create an OAuth client for writes, separate from the read client:

- scopes: `devices:core` only. It needs no read scope: the resident process reads with the read client.
- tags: `tag:tailkeeper`, the documented tag for tailkeeper's clients.
- no API access token: such a token carries its owner's full permissions.

Record the client ID (not a secret) and the client secret. The secret goes into its own item in your secret manager, never into the configuration, a shell profile or an agent's settings.

## 3. Store the write secret

Use a separate secret-manager item from the read credential's, so that a leaked item costs one class. The item holds the client ID and secret as the two variables the child's wrapper sets: `TAILKEEPER_WRITE_CLIENT_ID` and `TAILKEEPER_WRITE_CLIENT_SECRET`. Never print either, and never pass one as an argument.

## 4. Configure the write provider

The write class accepts `exec` and `oidc` only. An environment variable or a file read by the resident process would put the write secret where every read is served from, so tailkeeper refuses both for writes.

```hujson
"credentials": {
  "write": {
    "provider": "exec",
    "command": ["/absolute/path/to/your-secret-runner", "--env-file=/absolute/path/to/write.env", "--"]
  }
}
```

The wrapper is an absolute path, its argument list ends with `--`, and the file it reads names the variables whose values come from the secret manager. The `proton-pass.md` and `1password.md` recipes show the same wrapper shape for reads. The secret reaches only the child that runs the plan, never the MCP server or the CLI process.

On Windows the `exec` provider is not available; use `oidc` with a federated identity, or start tailkeeper under the wrapper yourself and use `env` for the read class only.

For an MCP host (Claude Code, Claude Desktop and others) to list `device_set_tags`, `plan_status` and `plan_apply`, set the profile to `core` (or `full`) in the same configuration file:

```hujson
"mcp": {"profile": "core"}
```

The default profile, `reads`, never lists a write or plan tool, and `core` lists the write tools only for a context that has a write credential. `tailkeeper mcp --profile core` does the same for one server. Restart the MCP host after the change, so it reads the new tool list.

## 5. Generate the signing key

An SSH signature is the only approver in this slice. A security key, with user presence required, earns `presence` assurance; a software key earns `session`:

```
ssh-keygen -t ed25519-sk -O verify-required
```

The public key is written beside the private key, as a file ending `.pub`. Keep the private key where only you can read it. You will touch the key when you sign a plan.

## 6. List the key in `allowed_signers`

Create an `allowed_signers` file with mode 0600, in a directory only you can write. Every line must carry an explicit `namespaces=` option; tailkeeper refuses the file at load if a line does not, so a key listed for plans cannot sign a policy by accident.

```
you@example.com namespaces="tailkeeper-plan" sk-ssh-ed25519@openssh.com AAAA...
```

The last two fields are the public key exactly as `ssh-keygen` wrote it: the key type and its base64 blob. Set `gate.allowedSigners` to the file's absolute path, and `gate.sshKeygen` if `ssh-keygen` is not at `/usr/bin/ssh-keygen`.

A file with no `sk-` key still works: every approval then carries `session` assurance, and `tailkeeper doctor` warns that a hardware-backed key would give presence. To require presence for a tier, set `gate.minAssurance` to `presence` for it (a lower level than `session` is refused at load).

## 7. Run doctor

`tailkeeper doctor` reports, beside its read checks:

- `ssh-keygen`: the OpenSSH version it found, or a failure naming the path it looked for.
- `allowed_signers`: whether the file loads, every line's namespaces, and a warning when no key is hardware-backed.
- `write credential`: the configured provider, that the pinned Touch ID helper holds it, or that writes are off; with a Touch ID approver that cannot run here (off macOS, or not pinned yet) the row is n/a and gives the approver row's reason.
- `write scopes`: for an `oidc` client, the scopes and tags its key record holds; anything beyond `devices:core` and `tag:tailkeeper` is a warning. An `exec` provider keeps the client ID out of the parent process, so the row says what the client should hold instead.
- `kill switch`: whether `DISABLED` is present.
- `plans directory`: that the directory and its files are private (mode 0700 and 0600).
- `approver`: with a Touch ID approver configured on a Mac, that the helper app is where `gate.approver` says, passes the pinned code-signature requirement and has its keys pinned; with `gate.approver` set and no `allowed_signers`, the `ssh-keygen` and `allowed_signers` rows are not used.
- `approver opt-in`: whether the last Touch ID approval in the audit log counted the Mac password as presence.

On a Mac the Touch ID helper is a second route, set up from inside Claude with the `setup_writes` tool instead of the steps above (README, "One gated write"): it needs no SSH key and no write credential in the configuration.

Fix every failure before the first plan.

## 8. The ceremony

An agent calls `device_set_tags` with a node ID and the complete tag list. Nothing changes: the result is `approval_required`, with the plan ID, its digest and its expiry (exit 10 on the command line).

Then, as the owner:

```
tailkeeper plan show <id>
tailkeeper plan sign <id> --key ~/.ssh/id_ed25519_sk
tailkeeper plan apply <id>
```

`plan show` prints the whole plan: its ID and digest, the context and masked tailnet, the requester, its creation and expiry, the tool, tier, flags, effects, device ID, the current tags and the new ones, the scopes, the credential, the precondition and the operations. `plan sign` prints the same plan on the controlling terminal, then asks you to type the plan ID there. The terminal prompt is not the barrier: the signing key is. An agent with a shell and read access to the key file can sign a plan without any prompt, so keep the key where the agent cannot reach it: an `sk-` key made with `-O verify-required` (which earns presence assurance), or a passphrase key that is never added to `ssh-agent`. `plan sign` signs the sealed plan file bytes. `plan apply` verifies that signature over those bytes, re-checks the gate and claims the plan before it starts a child. The child verifies the signature again, re-runs the gate, refuses a plan whose parent did not record its intent unless that intent is in the audit log, appends its own `write_intent` line before it sends anything and its own `write_result` after, and takes a single-use run marker. It re-reads the device, refuses a changed tag list with `precondition_failed` (exit 4), sends only the plan's own `POST .../device/{id}/tags`, then reads the device back; a read-back that does not hold the plan's tags is `outcome_unknown`, not `failed`. `device_set_tags` exits 0 with the receipt (`status: "approval_required"`); `plan apply` on a plan nobody has signed exits 10 with `approval_required`, and an unknown outcome exits 11. An agent can call `plan_apply` after you sign.

A plan is single-use (`plan_used`) and expires after 24 hours. If the child's outcome is unknown, the result says so (`outcome_unknown`, exit 11) and reports whether the tags landed; tailkeeper does not retry a write.

## 9. The kill switch

Create `<state>/DISABLED` to stop every write at once; remove it to allow writes again. The state directory is derived from `$HOME`: `~/Library/Application Support/tailkeeper/state` on macOS and `~/.local/state/tailkeeper` on Linux, which never follows `XDG_STATE_HOME`; on Windows it is `%LocalAppData%\tailkeeper`, and plans are not supported there in this slice. The default plans directory is `<state>/plans`, unless `gate.plansDir` moves it. A marker that cannot be read, including a dangling symbolic link, also stops writes: the gate fails closed.

## What this slice does not do

Bundles, the dialog, tty, elicit, exec and policy approvers, undo, secret sinks, the `mint` and `user` credential classes and hardened mode follow in later slices. `device_set_tags` is the only write tool: DNS, policy, keys and settings stay read-only until their slices land. In personal mode, as the box above says, none of this is a boundary against code that already runs as you: code that holds the write secret can call the Tailscale API directly, outside tailkeeper. The gate stops misuse through tailkeeper's tools; hardened mode (M6) stops the rest.
