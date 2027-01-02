# Grant access to one service without exposing the tailnet

This workflow shows how to share a single application (for example, a media server on port `8096`) with a family member or restricted group while testing that they cannot reach the SSH, admin, and personal destinations and ports you list in your invariants.

## Choose node sharing vs in-tailnet grants

- **Tailscale node sharing** (configured in the admin console): best when the person has their own tailnet. They see only the shared node, never the rest of your tailnet, and do not count as a member of your tailnet.
- **In-tailnet `grants`**: best when the person is already a member of your tailnet (or belongs to a group such as `group:family`) and should reach only one tag and port.

The steps below cover in-tailnet `grants`.

## 1. Define a service tag and narrow grant

Give the service host its own tag (`tag:media`) and allow `group:family` only on the app port (`tcp:8096`). Merge these sections into your candidate policy file (`policy.hujson`, exported from the admin console or your GitOps repo) rather than replacing your existing rules:

```hujson
{
  "groups": {
    "group:family": ["member@example.com"]
  },
  "tagOwners": {
    "tag:tailkeeper": ["autogroup:admin"],
    "tag:personal": ["autogroup:admin"],
    "tag:admin": ["autogroup:admin"],
    "tag:media": ["autogroup:admin", "tag:tailkeeper"]
  },
  "grants": [
    {
      "src": ["group:family"],
      "dst": ["tag:media"],
      "ip": ["tcp:8096"]
    },
    {
      "src": ["autogroup:admin"],
      "dst": ["tag:media", "tag:admin", "tag:personal"],
      "ip": ["*"]
    }
  ]
}
```

Do not include `tag:media` in any wide `autogroup:member` grant, and confirm the policy does not fall through to a default allow-all rule (remember that an absent `acls` section without `grants` permits everything).

## 2. Write invariants for the allowed port and denied ports

Create `invariants.hujson` (mode `0600`) that checks `group:family` can reach `tag:media:8096` and is denied on the sensitive destinations and ports you name (add every sensitive tag, group, and port in your tailnet — invariants only test the pairs listed):

```hujson
{
  "tests": [
    {
      "src": "group:family",
      "accept": ["tag:media:8096"],
      "deny": ["tag:media:22", "tag:media:443", "tag:admin:22", "tag:admin:443", "tag:personal:22", "tag:personal:443"]
    }
  ],
  "sshTests": [
    {
      "src": "group:family",
      "dst": ["tag:media", "tag:admin", "tag:personal"],
      "deny": ["root", "admin"]
    }
  ]
}
```

## 3. Validate, diff, and test

Validate the candidate policy against the invariants and check the semantic diff before saving the change in the admin console or your GitOps repo:

```
tailkeeper acl validate --from policy.hujson --invariants invariants.hujson
tailkeeper acl diff --against live --from policy.hujson
```

Once live, test the group directly — or look up one user's pseudonym with `users list` if testing an individual member (never pass a literal email while masking is on):

```
tailkeeper acl test group:family --accept tag:media:8096 --deny tag:media:22 --deny tag:media:443 --deny tag:admin:22 --deny tag:admin:443 --deny tag:personal:22 --deny tag:personal:443
tailkeeper --json users list
tailkeeper acl test p:k7x2m5qd4a --accept tag:media:8096 --deny tag:media:22   # replace p:k7x2m5qd4a with the pseudonym from users list
```

Expect exit `0` (`pass`). Exit `9` means at least one `--accept` was blocked or one `--deny` was unexpectedly permitted. Exit `2` means a selector did not resolve or a literal login was refused by masking. Exit `1` means the result is `unknown` (never treat exit `1` as a pass).

## 4. Tag the service node through the approval gate

If the server is not yet tagged `tag:media`, create a plan by node ID (replace `nBBBB11CNTRL` with the node ID from `devices list`). Remember that `--tags` replaces the device's **entire** tag set, so include every tag the device should keep:

```
tailkeeper devices set-tags nBBBB11CNTRL --tags tag:media
```

Approve and run the plan with `tailkeeper plan show <planId>`, `tailkeeper plan sign <planId> --key ~/.ssh/id_ed25519_sk` (or, for the macOS Touch ID helper route after running `tailkeeper setup writes --tags tag:media` — pass every tag `tag:tailkeeper` owns in `tagOwners` — skip `plan sign`), and `tailkeeper plan apply <planId>`.
