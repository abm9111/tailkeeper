# The Touch ID approver's acceptance runbook

What the owner runs on a real Mac before the helper ships. The automated CI leg proves the helper's logic, the bundle's shape and the lint ratchet; this runbook is the part only a signed build on real hardware can prove — the data-protection Keychain in the sandboxed app, the Secure Enclave keys, the system sheets and the review popup's behaviour under automation. Results are recorded as statuses only, in the owner's notes: never a key, a device name, an address, an identifier or the Team ID.

## Prerequisites (all owner-held)

- The signing certificate and the App ID for the helper are already made; the Developer ID provisioning profile for the helper sits at `~/Library/Developer/tailkeeper/`.
- A notary keychain profile, made once, named in `APPROVER_NOTARY_PROFILE`:

```
xcrun notarytool store-credentials
```

- A Mac signed in with an administrator account that has a login password.

Nothing in this runbook prints the Team ID: the build script reads it from the provisioning profile into the build folder only, and the checks print verdicts, not values.

## Build, notarise, install

```
make approver-app
macos/Approver/scripts/notarize.sh "macos/Approver/build/tailkeeper Approver.app"
```

The build script reads the profile from the path in `APPROVER_PROFILE`, embeds it, and signs with the owner's identity; notarize.sh submits the zip, staples the ticket back onto the bundle, and assesses the result. Copy the notarised bundle into `/Applications` and open it once by hand — Gatekeeper's first-run check is part of item 1.

For the probe build, the acceptance variant of the same signed build:

```
APPROVER_PROFILE="~/Library/Developer/tailkeeper/<profile file>" \
	bash macos/Approver/scripts/build-app.sh --acceptance
```

The probe binary is inside the bundle at `Contents/MacOS/approver`; a release build refuses the `acceptance` argument, because the probes are compiled only into this variant.

## The acceptance probes (statuses only)

Run each probe and record its printed line and exit status in the owner's notes:

```
"macos/Approver/build/tailkeeper Approver.app/Contents/MacOS/approver" acceptance <probe>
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
| `popup` | Approve disabled 1.5 s, Esc denies, Return never approves | close with Esc: `popup: denied`, exit 0 |
| `cleanup` | every acceptance item and key deleted | `cleanup: ok` |

`sign-b` and `biometric-only` fail on a Mac without usable Touch ID; that is the expected status there, and the clamshell probe records what the helper would report.

## Manual items (spec §6)

| Item | What to do | Status for this slice |
|---|---|---|
| 1 | Clean Mac: signed, notarised build installs and launches; the setup window stores the write client and creates the approval keys behind the sheets | Slice 2b: run it (setup through the helper's own window; the setup frame from tailkeeper arrives in S3) |
| 2 | Apple Silicon with Touch ID; Intel T2 without; clamshell; Apple Watch; a new fingerprint invalidates key B and forces re-setup | Slice 2b: as far as this Mac's hardware allows — sign-p, sign-b, either, biometric-only and clamshell; every other row is not available on this Mac and stays open |
| 3 | Software granted Accessibility clicks the helper's Approve; the system sheet still requires the fingerprint or password; synthetic typing into the password sheet is attempted and its result recorded; an overlay window over the popup | Slice 2b: run it against the popup probe and a real approval through setup's test step |
| 4 | An older signed helper cannot read the current items after an epoch change; Remove keeps the tombstone | Slice 2b: Remove through the settings window (the ledger, the epoch and the limits survive); the epoch move itself is covered by the migration tests, and a manual epoch swap stays with the owner |
| 5 | Claude Desktop: the window comes to the front from an extension; the pending path and cancellation | S3 |
| 6 | Tailscale: the write client cannot tag outside its owners; the token response's scope; audit-log attribution | S3 |

## Recording and cleanup

Record in the owner's notes, per probe and per manual item, only what the probe printed (the status line) and the exit status, plus one line of what was observed. Never record a key, a device name, an address, an identifier or the Team ID; if a probe fails, record the probe name, the status and the date, and stop — a failing acceptance run blocks the release.

Finish with the cleanup probe, which deletes every acceptance item and key the probes created:

```
"macos/Approver/build/tailkeeper Approver.app/Contents/MacOS/approver" acceptance cleanup
```
