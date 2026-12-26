# The Touch ID approver's acceptance runbook

What the owner runs on a real Mac before the helper ships. The automated CI leg proves the helper's logic, the bundle's shape and its negative controls, and the lint ratchet; this runbook is the part only a signed build on real hardware can prove — the data-protection Keychain in the sandboxed app, the Secure Enclave keys, the system sheets and the review popup's behaviour under automation. Results are recorded as statuses only, in the owner's notes: never a key, a device name, an address, an identifier or the Team ID.

## Prerequisites (all owner-held)

- The signing certificate and the App ID for the helper are already made; the Developer ID provisioning profile for the helper sits at `$HOME/Library/Developer/tailkeeper/`.
- A notary keychain profile, made once, named in `APPROVER_NOTARY_PROFILE`:

```
xcrun notarytool store-credentials
```

- A Mac signed in with an administrator account that has a login password.

Nothing in this runbook prints the Team ID: the build script reads it from the provisioning profile's `TeamIdentifier` into the build folder's temporary directory only, checks that the profile's application identifier pairs that team with the helper, and the checks print verdicts, not values.

## Build, check, notarise, install

Run every command in this section from the repository root.

```
APPROVER_PROFILE="$HOME/Library/Developer/tailkeeper/<profile file>" \
	make approver-app
APPROVER_NOTARY_PROFILE="<notary profile name>" \
	bash macos/Approver/scripts/notarize.sh "macos/Approver/build/release/tailkeeper Approver.app"
```

`make approver-app` builds into `macos/Approver/build/release/` and runs `check-bundle.sh --release` as its last step, so a bundle that is not shaped like the S0 spike's build — the Developer ID Application signature, the team-prefixed application identifier, the embedded profile for the same team, a closed file list — never gets as far as notarising. `notarize.sh` runs the same release check again before anything leaves for the notary, then submits the zip, staples the ticket back onto the bundle, and assesses the result. Copy the notarised bundle into `/Applications` and open it once by hand — Gatekeeper's first-run check is part of item 1.

For the probe build, the acceptance variant of the same signed build, into its own folder so it can never be mistaken for the release:

```
APPROVER_PROFILE="$HOME/Library/Developer/tailkeeper/<profile file>" \
	bash macos/Approver/scripts/build-app.sh --acceptance
```

The probe binary is inside the bundle at `macos/Approver/build/acceptance/tailkeeper Approver.app/Contents/MacOS/approver`; a release build refuses the `acceptance` argument, because the probes are compiled only into this variant.

## The acceptance probes (statuses only)

Run each probe and record its printed line and exit status in the owner's notes:

```
"macos/Approver/build/acceptance/tailkeeper Approver.app/Contents/MacOS/approver" acceptance <probe>
```

| Probe | What it proves | Expected |
|---|---|---|
| `keychain` | a state round trip in the acceptance service | `keychain: ok`, exit 0 |
| `keys` | key P created; key B created where Touch ID is usable | `keys: ok` |
| `sign-p` | the password sheet, one signature, verified | `sign-p: ok` |
| `sign-b` | the Touch ID sheet, one signature, verified | `sign-b: ok` where Touch ID is usable |
| `either` | what an `either` requirement reports on this Mac | `either: passcode`, then `either: ok` |
| `no-second-sheet` | one evaluated context signs once; no second sheet | `no-second-sheet: ok` and no second sheet seen |
| `biometric-only` | the biometric sheet hides the password fallback | `biometric-only: ok` where Touch ID is usable |
| `exists-uiskip` | the existence query never shows a sheet | `exists-uiskip: ok` |
| `clamshell` | what setup reports with the lid closed | `clamshell: biometrics=yes` or `=no`, exit 0 |
| `popup` | Approve disabled 1.5 s, Esc denies, Return never approves; Approve enables 1.5 s after the popup appears, with no click, even when another app was in front | close with Esc: `popup: denied` then `popup: ok`, exit 0 |
| `cleanup` | every acceptance item and key deleted | `cleanup: ok` |
| `cancel-sheet` | a cancel while the sheet is up ends the evaluation within a second of the cancel (the context invalidation the approval and setup cancels rely on) | leave the sheet alone: `cancel-sheet: ok`, the sheet gone about a second after the probe cancels itself |

A failing probe stops the release. A probe that cannot reach ok prints `<probe>: fail (status N)`, where N is the OSStatus or LAError code the platform returned — a missing keychain entitlement (-34018), no usable biometry (-25293), a duplicate item (-25299) — or the helper's own named refusal; a probe never prints a key, an identifier or the Team ID. The only statuses that do not stop the release are the ones this Mac's hardware cannot produce, listed here: on a Mac without usable Touch ID, `sign-b` and `biometric-only` are expected to fail with `fail (status -25293)` — record the status and move on, and on a Mac with Touch ID those two must pass like every other row. A probe failing with any other status, or any other probe failing, stops the release.

## Manual items (spec §6)

Since slice 3a every row is runnable on the owner's Mac: the helper sits in `/Applications`, tailkeeper's MCP server or terminal starts it, and row 1 sets it up. This Mac has no usable Touch ID, so each row that needs a fingerprint shows what the Mac password can show, and the Touch ID half stays not available on this Mac (`sign-b`, `biometric-only` and key B are the examples). The helper holds one tailnet per Mac (setup refuses while configured, and Remove removes every tailnet), so the two-tailnet rows of the earlier runbook are dropped, not deferred. `make live` does not call `setup_writes`, which opens a window on this Mac; row 1 is its acceptance.

| Item | What to do | Status for this slice |
|---|---|---|
| 1 | Clean Mac: signed, notarised build installs and launches; the setup window stores the write client and creates the approval keys behind the sheets | Runnable: copy the notarised bundle into `/Applications`, enable the `core` profile, then ask Claude to set up changes (the `setup_writes` tool) or run `tailkeeper setup writes --tags <tags>` in a terminal, and follow the window; afterwards your user configuration holds the `gate.approver` block and `tailkeeper doctor` shows the `approver` row ok. Touch ID rows stay not available on this Mac: the keys step proves the password key only |
| 2 | Apple Silicon with Touch ID; Intel T2 without; clamshell; Apple Watch; a new fingerprint invalidates key B and forces re-setup | Slice 2b: as far as this Mac's hardware allows — sign-p, sign-b, either, biometric-only and clamshell; every other row is not available on this Mac and stays open |
| 3 | Software granted Accessibility clicks the helper's Approve; the system sheet still requires the fingerprint or password; synthetic typing into the password sheet is attempted and its result recorded; an overlay window over the popup | Slice 2b: run it against the `popup` probe for the helper's own buttons and against `sign-p` for the real system sheet — sign-p opens the password sheet a real approval opens; a real approval through setup's test step is part of row 1 |
| 3b | The popup answers a real click: Approve stays disabled for 1.5 s, then approves; Esc denies; Return never approves | Slice 2b: run it against the `popup` probe with a real click and an Esc keypress |
| 3c | Paste works in setup's window (the Edit menu routes ⌘V/⌘A/⌘C), and the clipboard is cleared after the paste | Runnable: the window opens from `setup_writes` (row 1); paste the write client's ID and secret from the admin console, check that the clipboard is empty afterwards, and never record either |
| 3d | ⌘Q while the popup is up answers deny: the session ends with the denied result and nothing is signed | Slice 2b: run it against the `popup` probe — quit with ⌘Q while the popup is up and the probe prints `popup: denied` |
| 4 | An older signed helper cannot read the current items after an epoch change; Remove keeps the tombstone | Runnable once row 1 has set the helper up, because Remove needs a configured helper: Remove through the settings window keeps the ledger, the epoch, the kill switch and the limits, and afterwards the pin in your configuration matches no keys, so run `setup_writes` again. The epoch swap (an owner-built helper one epoch higher) is run by hand in the same state: the launch move copies the secret into the new group and cleans the old one, and the owner sets the helper up again |
| 5 | Claude Desktop: the window comes to the front from an extension; the pending path and cancellation | Runnable with the helper in `/Applications`, started by tailkeeper's MCP server in Claude Desktop: the window comes to the front when `setup_writes` or `plan_apply` starts the helper. The extension that would carry the app is S3b, so its unpacked `.app` check waits for it; the pending path and the cancel are row 5b |
| 5b | `approval_pending` and a cancel from Claude Desktop: `plan_apply` of a plan nobody answers returns `approval_pending` after 30 s, and `plan_status` says `approval_pending`, then the outcome once you answer; cancel the `plan_apply` call from Claude Desktop while its window is open and the window closes and the plan stays pending, so a second `plan_apply` opens a new window; cancel after `approval_pending` was returned and nothing closes the window | Runnable: record Claude Desktop's own tool-call timeout and what its cancel does, which only this row can show; answer with the Mac password (row 9), because a fingerprint approval is not available on this Mac |
| 6 | Tailscale: the write client cannot tag outside its owners; the token response's scope; audit-log attribution | Runnable on the owner's tailnet: setup's token check shows the scope the live token endpoint reports, and the scope check stays unverified until this row has run; an approval of a plan for a tag the client does not own should be refused by Tailscale and recorded as `failed`; the owner reads Tailscale's own audit log for who it names, because tailkeeper does not read that log until S3b |
| 7 | The tier floor, on a real Mac: in the settings window, the floor popup, titled "Always require presence for:", lists None (default), Escalation and irreversible, and Every change; every change to it, including back to None, asks the system sheet first, and a declined sheet leaves the floor as it was; the choice is still there after quit and relaunch, and Remove resets it to None; with the helper configured, a floor set, Touch ID unusable and the password opt-in off, the warning line ("Changes this floor covers will be refused until Touch ID is usable or the Mac password opt-in is on.") shows, and it does not show before setup, when there are no approvals to refuse; it clears when the opt-in is turned on, or once Touch ID is usable and setup has created its key (Touch ID counts as usable only with both), and the window re-reads on opening and after each change, so reopen it to see the second case; with that floor in place a session-tier approval for a plan the floor covers is refused as `presence_unavailable` before any prompt, and with the opt-in on it is approved with the Mac password and carries the password-as-presence flag | Owner-run on a real Mac, not run yet and not marked passed. Runnable once row 1 has set the helper up: the settings window half, the warning line and the approval half all run, and the approval half uses the Mac password with the opt-in on (row 9), because the fingerprint half is not available on this Mac |
| 8 | The helper's keys reach Go: after setup, an approval answers with an approval and not `not_configured`, because the helper sends its public keys after its hello and Go compares their hash with the pinned hash before it sends the plan | Runnable after row 1: `plan_apply` of a plan. A helper set up before slice 3a holds no stored keys and answers `not_configured` until you run Remove in its settings window and set it up again |
| 9 | The password opt-in end to end: with the opt-in on in the settings window, `gate.minAssurance` set to `presence` for the plan's tier and no usable Touch ID, `plan_apply` of an escalation plan is approved with the Mac password; the audit log's `write_result` line carries `passwordAsPresence`, and `tailkeeper doctor`'s `approver opt-in` row says the password counted; with the opt-in off the helper refuses the plan as `presence_unavailable` before any prompt | Runnable on this Mac: it is the end-to-end pass the owner decided on for a Mac without Touch ID; a fingerprint approval is not available on this Mac |
| 10 | A helper replaced by an ad-hoc copy is refused before any byte: build the ad-hoc helper (`make approver-app-check` builds it into `macos/Approver/build/adhoc/`), set `gate.approver.helperPath` to that bundle's absolute path, make a plan, run `tailkeeper plan apply <id>`, and tailkeeper refuses with `approval_denied` before it sends the plan; restore the path afterwards and `tailkeeper doctor` shows the `approver` row ok again | Runnable: the ad-hoc build is agent-safe and the macOS CI job makes it too; nothing here depends on a fingerprint |
| 11 | The settings window can open behind other windows (seen in the slice 2b run): open the helper by hand with other apps in front and note whether its settings window is in front, then note where the setup and review windows open when tailkeeper starts the helper | Runnable: record the order the windows opened in; a window that opens behind another is a finding for the owner, not a failed check |

## Recording and cleanup

Record in the owner's notes, per probe and per manual item, only what the probe printed (the status line) and the exit status, plus one line of what was observed. Never record a key, a device name, an address, an identifier or the Team ID; if a probe fails with a status the table above does not list as expected for this Mac, record the probe name, the status and the date, and stop — a failing acceptance run blocks the release.

Finish with the cleanup probe, which deletes every acceptance item and key the probes created:

```
"macos/Approver/build/acceptance/tailkeeper Approver.app/Contents/MacOS/approver" acceptance cleanup
```
