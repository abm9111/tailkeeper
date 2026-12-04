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

| Item | What to do | Status for this slice |
|---|---|---|
| 1 | Clean Mac: signed, notarised build installs and launches; the setup window stores the write client and creates the approval keys behind the sheets | S3: the helper's setup window cannot run until tailkeeper sends it the setup frame (S3 wires `setup_writes`); in slice 2b, run the install-and-launch half only |
| 2 | Apple Silicon with Touch ID; Intel T2 without; clamshell; Apple Watch; a new fingerprint invalidates key B and forces re-setup | Slice 2b: as far as this Mac's hardware allows — sign-p, sign-b, either, biometric-only and clamshell; every other row is not available on this Mac and stays open |
| 3 | Software granted Accessibility clicks the helper's Approve; the system sheet still requires the fingerprint or password; synthetic typing into the password sheet is attempted and its result recorded; an overlay window over the popup | Slice 2b: run it against the `popup` probe for the helper's own buttons and against `sign-p` for the real system sheet — sign-p opens the password sheet a real approval opens; "a real approval through setup's test step" needs Go's setup side and is S3 |
| 3b | The popup answers a real click: Approve stays disabled for 1.5 s, then approves; Esc denies; Return never approves | Slice 2b: run it against the `popup` probe with a real click and an Esc keypress |
| 3c | Paste works in setup's window (the Edit menu routes ⌘V/⌘A/⌘C), and the clipboard is cleared after the paste | S3: setup's window is not reachable until Go sends the setup frame |
| 3d | ⌘Q while the popup is up answers deny: the session ends with the denied result and nothing is signed | Slice 2b: run it against the `popup` probe — quit with ⌘Q while the popup is up and the probe prints `popup: denied` |
| 4 | An older signed helper cannot read the current items after an epoch change; Remove keeps the tombstone | S3: Remove through the settings window keeps the ledger, the epoch, the kill switch and the limits, but Remove needs a configured helper, and only Go's setup configures one — slice 2b has no way to reach a configured helper to Remove from; the epoch move itself stays covered by the migration tests, and a manual epoch swap is the row below |
| 4b | Two tailnets, then Remove through the settings window: both stored clients and both epochs' keys are gone, the tombstone keeps the ledger, the epoch, the kill switch and the limits | S3: in slice 2b the helper holds one tailnet per Mac (setup refuses while configured, and Remove removes every tailnet); whether S3 enrols a second tailnet is S3's decision |
| 4c | Two tailnets, then a security-epoch swap (an owner-built helper one epoch higher): the launch move copies both secrets into the new group and cleans the old one, and both work after re-setup | S3: in slice 2b the helper holds one tailnet per Mac (setup refuses while configured, and Remove removes every tailnet); whether S3 enrols a second tailnet is S3's decision, and until then only a one-tailnet swap can run once Go's setup configures the helper |
| 5 | Claude Desktop: the window comes to the front from an extension; the pending path and cancellation | S3 |
| 6 | Tailscale: the write client cannot tag outside its owners; the token response's scope; audit-log attribution | S3; the scope check is unverified until S3 probes the live token endpoint |
| 7 | The tier floor, on a real Mac: in the settings window, the floor popup, titled "Always require presence for:", lists None (default), Escalation and irreversible, and Every change; every change to it, including back to None, asks the system sheet first, and a declined sheet leaves the floor as it was; the choice is still there after quit and relaunch, and Remove resets it to None; with the helper configured, a floor set, Touch ID unusable and the password opt-in off, the warning line ("Changes this floor covers will be refused until Touch ID is usable or the Mac password opt-in is on.") shows, and it does not show before setup, when there are no approvals to refuse; it clears when the opt-in is turned on, or once Touch ID is usable and setup has created its key (Touch ID counts as usable only with both), and the window re-reads on opening and after each change, so reopen it to see the second case; with that floor in place a session-tier approval for a plan the floor covers is refused as `presence_unavailable` before any prompt, and with the opt-in on it is approved with the Mac password and carries the password-as-presence flag | Owner-run on a real Mac, not run yet and not marked passed. Slice 2b can run the settings window half except the warning line, which shows only on a configured helper; the warning line and the approval half need Go's setup and approve frame to a configured helper, which is S3 |

## Recording and cleanup

Record in the owner's notes, per probe and per manual item, only what the probe printed (the status line) and the exit status, plus one line of what was observed. Never record a key, a device name, an address, an identifier or the Team ID; if a probe fails with a status the table above does not list as expected for this Mac, record the probe name, the status and the date, and stop — a failing acceptance run blocks the release.

Finish with the cleanup probe, which deletes every acceptance item and key the probes created:

```
"macos/Approver/build/acceptance/tailkeeper Approver.app/Contents/MacOS/approver" acceptance cleanup
```
