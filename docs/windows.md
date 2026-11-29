# tailkeeper on Windows

The Windows build (`windows_amd64`) runs the same tools as macOS and Linux, with these differences. They are tracked for Windows hardened mode (`docs/design.md` §4 and §24).

| Area | On macOS and Linux | On Windows |
|---|---|---|
| Audit-log lock | An exclusive `flock` on the log, retried every 1 to 50 ms for up to 2 seconds. It excludes other tailkeeper processes and the other calls of the same process. If it cannot be taken in time, the append fails with `audit_unavailable` ("the audit log stayed locked for 2s"). | No file lock. The appends of one process are serialised by a lock in memory, so one MCP server's parallel calls keep the chain, and that lock gives up after 2 seconds with the same error. Two tailkeeper processes appending at the same moment (for instance `tailkeeper doctor` while the MCP server runs) can still fork the chain: both read the last line and write the next one, so two lines carry one sequence number. `tailkeeper audit verify` then reports a break ("line N has seq M, want N (a line was removed or inserted)") although nothing was altered, `tailkeeper doctor` fails its audit-log check, and later appends go on after the bad line. To go on, stop every tailkeeper process and move `audit.jsonl` aside; the new log is not linked to the old one. |
| `tailkeeper audit rotate` | Verifies the log, keeps it beside the new one as an archive, and starts a new chain whose first entry records where the archive ends. | Refused with `validation_failed` (exit 2): "audit rotate is not available on Windows yet: the log has no file lock there". The log grows without bound; `tailkeeper doctor` warns at 64 MiB and gives the manual procedure: stop every tailkeeper process, then move the log aside; the next run starts a new one. |
| Strict mode (configuration and secret-file ownership) | The configuration file and the directory that holds it must belong to root or to you and be writable by neither group nor others. A `file` provider's credential file must also have no group or other access (mode 0600). A symlink is refused. The file is read through the one that passed the check: the open refuses a symlink and never waits on a FIFO, and the open file must be a regular file with the device, inode, owner, group, mode, size, modification time and change time that the check saw. | Not enforced; `tailkeeper doctor` warns that ownership and permissions were not checked. The check refuses only a path that is not a regular file (a symlink or a directory); it reads no owner, ACL or mode, of the file or of its directory. The file is read through the one that was inspected: tailkeeper reads the file's volume serial number and index from a handle that does not follow a reparse point when it checks the file, opens it, and compares the two (as for a policy file, below), so a file put in its place is refused. The kind, mode, size and modification time of the `lstat` are also compared with the open file; Go's `FileInfo` carries no change time or owner on Windows, so neither is compared. A reparse point at the path (a symbolic link, a junction, a OneDrive Files On-Demand placeholder) is refused. A system configuration in `%ProgramData%\tailkeeper`, whose location comes from the environment variable of that name, wins outright over yours (as `/etc/tailkeeper` does), and nothing checks who wrote it. |
| Stopping a timed-out `tailscale` call | The CLI runs in its own process group, and on a timeout or a cancellation the whole group gets SIGKILL, so nothing it started survives. | Only `tailscale.exe` itself is stopped. A process it started is not (that needs a Job Object). The call is still bounded: tailkeeper waits 2 seconds for the CLI's output pipes to close, and if a process the CLI started still holds them, the call fails with `local_command_failed` ("tailscale <subcommand> exited but left a process holding its output"). |
| Plan-gated writes (`device_set_tags`, `plan_apply`) and plan files | Supported: a sealed plan is a private file (0600) in a private directory (0700) and its approval is an OpenSSH signature checked with `ssh-keygen`. | Not supported in this slice. Windows reports no POSIX modes, so a plan file's privacy cannot be enforced there, and the signing tools are not part of Windows. No write tool and no `plan_*` tool is advertised over MCP, and `tailkeeper devices set-tags` and `tailkeeper plan *` refuse with `feature_unavailable` (exit 1) and a message naming Windows; `tailkeeper plan --help` still lists the commands. Plans arrive with hardened mode (M6), where the daemon holds the plans and the signing key. |
| The `exec` credential provider | tailkeeper replaces itself (`execve`) with your wrapper, a secret manager's run command, which starts tailkeeper again with the credential in its environment. Standard input and output survive, so the stdio MCP server works. | Not supported. A command that needs the credential fails with `config_invalid` (exit 6): "the exec provider is not supported on Windows yet", with the fix "start tailkeeper under the wrapper and use the env provider". Start tailkeeper under your secret manager's run command yourself (`docs/recipes/`), so the credential is already in its environment: the `exec` provider accepts variables that are already set, and the `env` provider needs nothing more. The `file` and `oidc` providers are available (the `file` provider's file is not checked for its owner or mode, as above). |

Also different on Windows:

- **A file given to a command (a policy file, for the policy tools).** On every platform the name is checked, the file must be a regular file and not a symlink, and the file that is read must be the one that was checked. Windows has no `O_NOFOLLOW`, so tailkeeper reads the file's volume serial number and index when it checks it, opens it without following a reparse point, and compares the two. Any reparse point is refused, including a file in a OneDrive folder with Files On-Demand on, which is one: copy the file to a local folder first. UNC paths, `\\?\`, `\\.\` and `\??\` paths, device names and alternate data streams are refused by name.
- **Where tailkeeper keeps its files.** Your configuration is `%AppData%\tailkeeper\config.hujson`, a system configuration is `%ProgramData%\tailkeeper\config.hujson`, and the audit log and state are in `%LocalAppData%\tailkeeper` (`audit.jsonl`). `ProgramData`, `AppData` and `LocalAppData` must all be set, or tailkeeper fails with `config_invalid`.
- **The audit log's permissions.** On macOS and Linux tailkeeper creates the log's directory with mode 0700 and the file with 0600. On Windows `os.Chmod` only sets or clears the read-only attribute, so neither mode is applied: access to the log is whatever `%LocalAppData%\tailkeeper` inherits.
- **The local tools.** `tailkeeper local ...` and the `local_*` tools look for `C:\Program Files\Tailscale\tailscale.exe`; anywhere else, set `local.tailscaleBinary` to an absolute path. No test has run them against a real `tailscale.exe`: the tests use a shell script as the stand-in CLI, which Windows cannot run (see the list below).

## Policy files

A policy file is UTF-8 with no byte order mark (BOM). A UTF-8 BOM and UTF-16 (a BOM of either byte order) are `invalid`, kind `encoding`, at line 1, column 1. The UTF-8 BOM message says to save the file as UTF-8 without one; the UTF-16 message says to save it as UTF-8. PowerShell 5.1 adds a UTF-8 BOM with `-Encoding UTF8`, and it writes UTF-16 for `>`. A NUL byte and a byte that is not valid UTF-8 are the same status and the same kind, at the line and column of that byte.

On PowerShell 7, write the file with `-Encoding utf8NoBOM`. Set `[Console]::InputEncoding` and `$OutputEncoding` to UTF-8 with no BOM before a policy is read from the console or written by a command that uses those encodings. PowerShell 5.1's `>` and `-Encoding UTF8` are what the refusal is for. Do not point `$OutputEncoding` at UTF-16: that is an encoding the tool refuses.

Lines are counted by line feed and columns in bytes, as Tailscale counts them. A lone carriage return is whitespace, not a line break, so a file whose lines end in CRLF is reported on the same line and column as the same file with line feeds only. When a finding of `acl validate` or `acl diff` has a line, the text, GitHub and Markdown layouts add a notice, whether or not the file contains a carriage return: "Lines are counted by line feed and columns in bytes, as Tailscale counts them: an editor that counts a lone carriage return may disagree." A report with no line number does not add it. The notice is a line of those layouts; it is not a field of the JSON result.

A path is printed as it was typed, a space included, in the text layout and in Markdown. A GitHub annotation's `file` property is that path when it names a file of the repository: backslashes become forward slashes, a space stays, and a comma, a colon and a percent sign are escaped. A path it cannot place is omitted from `file` and shown in the message as typed.

On Windows the name is refused before the file is opened. Refused: a UNC path; a path whose prefix is `\\?\`, `\\.\` or `\??\` (a `/` counts as a `\`, including a mix of the two); a device name (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM` or `LPT` with a digit 0 to 9, and `COM` or `LPT` with a superscript 1, 2 or 3), in any directory, with any extension, in any case; an alternate data stream (a colon after the drive letter). Other platforms do not apply that name check.

The same name check applies to a credential file: the `file` provider's path, a `file:` reference, an OIDC `tokenFile` and the file that holds the privacy key, all read through the checked private-file reader, and to the configuration file when it is read. On Windows such a read is refused with `config_unsafe`, before the file is opened (the configuration file before it is read: its path is first looked up and its identity taken), when its path is a UNC path, a `\\?\`, `\\.\` or `\??\` path, a device name or an alternate data stream. (Before this check only a file given to a command was held to it.)

## Tests that do not run on Windows

The suite runs on Windows in CI (the `test-os` job). These tests do not run there, each for the reason given. `scripts/windows-skips.sh` compares the first list with the tests that report SKIP in that job, by package and test name, and the job fails when they differ, so the list is kept true; a test that stops skipping, or a new one that skips, must change it. A test in the second list is not compiled on Windows, which `internal/workflows/windows_test.go` checks against the source.

One subtest skips outside CI only, so it is in neither list: the `symlink` case of `TestAgentRulesDocumentImportKeepsThePostingCheckEffective` (`internal/workflows`) skips on a Windows account that lacks the symbolic-link privilege. In CI that error fails it, as does any other error anywhere.

### Skipped when the tests run on Windows

<!-- windows-skipped:begin -->
- `TestHarnessWithNothingToAnswer` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestHarnessCredentialWithoutScope` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestHarnessFailsWhenDiscoveryFindsNoID` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestHarnessRunsTheTwoPolicyToolsWithTheSmallestHonestCalls` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestACLTestFailureIsAnAnswer` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestAnErrorDocumentThatExitsZeroIsAProblem` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestACredentialShapeInAnErrorDocumentIsCaught` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestAnExitMustBeTheOneTheResultSays` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestAnExtraCallCountsTowardTheAuditLowerBoundButAddsNoRow` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestAnACLTestExitMustMatchItsStatus` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestTheDoctorProbeJudgesItsOutputAndItsExit` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestTheDoctorProbeCountsItsAuditLinesAndFailsWhenItWroteNone` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestTheDoctorProbeJudgesTheRowsAndNotOnlyTheCount` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestTheDoctorJudgeExcusesOnlyTheReadProbeOfAListedTool` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestTheGitOpsOracleSaysNotRequestedWhenTheVariableIsUnsetAndItIsNotASkippedTest` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestTheGitOpsOracleIsNotRunWhenThePolicyIsNotExternallyManagedAndItPrintsNoPath` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestTheGitOpsOracleDiffsTheOwnersFileAgainstTheLivePolicyAndHoldsWhenEqual` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestTheGitOpsOracleFailsWhenTheOwnersFileIsNotTheLivePolicy` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestEveryRegisteredToolHasARowInTheLiveRunIncludingACLHistory` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestTheWarningsBaselineValidatesACopyThatIsNotTheLivePolicy` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestACopyThatIsTheLivePolicyByteForByteFailsTheBaselineCheck` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestATailnetWhoseOwnTestsFailIsANoteAndTheCopyCheckIsNotMade` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestTheInvariantsCheckIsRecordedAsNotRunAndSendsNoEmptyFile` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestVersionPairDiffsTheLastRowOfThePageWithItself` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestAVersionPairThatIsNotEqualIsAProblem` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestTheLivePolicyRunStartsTheSelfCheckAndJudgesIt` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestTheDNSAndPseudonymChecksAreMadeOnTheAnswer` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestTheCallCountInTheMakefileCommentIsTheMostProcessesARunCanStart` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestAuditGrowsByOneLinePerCall` (`cmd/tailkeeper`): the stand-in binary is a POSIX shell script.
- `TestCheckScriptJudgesALiveRun` (`cmd/tailkeeper`): the check is a POSIX shell script.
- `TestTheLiveLogicCountsTheThirdTestAndItsClosingLine` (`cmd/tailkeeper`): the check is a POSIX shell script.
- `TestLiveReads` (`cmd/tailkeeper`): reads the configured tailnet; skipped on every platform unless `make live` runs it.
- `TestLiveMCP` (`cmd/tailkeeper`): reads the configured tailnet; skipped on every platform unless `make live` runs it.
- `TestLivePolicy` (`cmd/tailkeeper`): reads the configured tailnet; skipped on every platform unless `make live` runs it.
- `TestExecProviderReexecKeepsStdio` (`cmd/tailkeeper`): the `exec` provider re-executes with `execve`, which Windows lacks.
- `TestInterruptEndsAHungCall` (`cmd/tailkeeper`): `os.Interrupt` cannot be sent to another process on Windows.
- `TestInterruptEndsAHungLocalCall` (`cmd/tailkeeper`): `os.Interrupt` cannot be sent to another process on Windows.
- `TestClientDisconnectEndsAHungLocalCall` (`cmd/tailkeeper`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestSecondInterruptEndsTheServerAtOnce` (`cmd/tailkeeper`): `os.Interrupt` cannot be sent to another process on Windows.
- `TestExecProviderReexecRunsACLICommand` (`cmd/tailkeeper`): the `exec` provider re-executes with `execve`, which Windows lacks.
- `TestExecProviderLoopGuardStopsAWrapperThatSuppliesNothing` (`cmd/tailkeeper`): the `exec` provider re-executes with `execve`, which Windows lacks.
- `TestReadmeChecksumStepFailsWhenItChecksNothing` (`cmd/tailkeeper`): the step it runs is a shell script.
- `TestOperationsMatchTheDocument` (`internal/api/openapi`): compares with a copy of Tailscale's live OpenAPI document; skipped on every platform unless `TAILKEEPER_OPENAPI_LIVE` names one.
- `TestLiveDocumentMatchesThePin` (`internal/api/openapi`): compares with a copy of Tailscale's live OpenAPI document; skipped on every platform unless `TAILKEEPER_OPENAPI_LIVE` names one.
- `TestUnsafeConfigurationRefusesEverything` (`internal/app`): Windows has no strict mode (`docs/design.md` §4).
- `TestOpenTightensExistingModes` (`internal/audit`): Windows reports no POSIX modes: `os.Chmod` only sets the read-only attribute there.
- `TestUnreadableKillSwitchStops` (`internal/gate`): Windows does not deny the owner access to a directory with mode 0000.
- `TestADanglingKillSwitchSymlinkWarns` (`internal/doctor`): a Windows account without the symlink privilege cannot make the dangling marker.
- `TestAllowedSignersOpenToOtherWritersFailsTheRow` (`internal/doctor`): Windows reports no POSIX group/other write modes.
- `TestAuditRotate` (`internal/cli`): `audit rotate` needs the file lock, which Windows does not have yet.
- `TestAuditVerifyWarnsAboutAMissingArchive` (`internal/cli`): `audit rotate` needs the file lock, which Windows does not have yet.
- `TestAuditVerifyEscapesTheNamesItPrints` (`internal/cli`): Windows refuses a control character in a directory name, which the test creates.
- `TestAuditRotateEscapesThePathsItPrints` (`internal/cli`): `audit rotate` needs the file lock, which Windows does not have yet.
- `TestAuditRotateNamesTheWholeArchivePath` (`internal/cli`): `audit rotate` needs the file lock, which Windows does not have yet.
- `TestAuditVerifyReturnsAWriteErrorOnAnyLine` (`internal/cli`): `audit rotate` needs the file lock, which Windows does not have yet.
- `TestAuditLinesStartingWithThePathHoldNoCILogCommand` (`internal/cli`): `audit rotate` needs the file lock, which Windows does not have yet.
- `TestCheckOwnershipRefusesGroupWritable` (`internal/config`): Windows has no strict mode (`docs/design.md` §4).
- `TestStrictModeChecksTheDirectoryAndSecretModes` (`internal/config`): Windows has no strict mode (`docs/design.md` §4).
- `TestLoadReadsOnlyTheFileTheCheckApproved` (`internal/config`): Windows has no strict mode (`docs/design.md` §4).
- `TestReadSecretFileChecksAndReadsTheSameFile` (`internal/config`): Windows has no strict mode (`docs/design.md` §4).
- `TestIndirectionRejectsSymlinkAndReplacement` (`internal/creds`): Windows symlink creation requires privileges; checked-reader reparse tests cover rejection separately.
- `TestASystemWithoutReadSecretFileStillReadsThroughTheCheckedFile` (`internal/creds`): Windows has no strict mode (`docs/design.md` §4).
- `TestUnknownDaemonVersionWarns` (`internal/doctor`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestAPlanFileOpenToOtherUsersFailsThePlansRow` (`internal/doctor`): Windows reports no POSIX modes, so the row checks no file mode.
- `TestEnvironmentIsBuiltNotInherited` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestArgvAndSocket` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestTimeoutKillsProcessGroup` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestOutputCap` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestClassifiesDaemonStates` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestVersionSkewWarning` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestVersionSkewWarningIgnoresABuildSuffix` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestAChildOverTheOutputCapIsStoppedAtOnce` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestRateLimit` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestRunRefusesMisuse` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestTimeoutNamesTheSubcommand` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestCancellationIsReported` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestBackgroundChildDoesNotHoldRun` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestStderrInErrorsIsSanitized` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestStderrInErrorsCannotCloseItsQuotes` (`internal/local`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalStatusClassifiesPathsAndHidesEndpoints` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalStatusOmitsUnreadCounts` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalStatusNeedsLoginHidesAuthURL` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalDaemonUnreachable` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalNetcheckRequiresDaemonAndDropsPublicIPs` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalPingOutcomes` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalPingNoReplyNeedsANonZeroExit` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalPingRefusesNonTailnetTargets` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalDNSQueryAllowlist` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalDNSQueryAllowlistBoundaries` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalIPAndMetricsRefuseEmptyOutput` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalSyspolicyRedactsStrings` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalServeStatusIncludesForegroundAndServices` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalLockStatusPinsSchema` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalVersionSkew` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalPrefsAllowlist` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalWhoamiAndWhois` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalIPFamilyFlag` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalDNSStatus` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestNoCLIIsReportedPerCall` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalNetcheckAndDNSQueryRequireRunning` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalNetcheckAndDNSQuerySpendOneTokenEach` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalUnrecognizedOutputIsAnError` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalSyspolicyRedactsErrors` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalFlagShapedInputNeverReachesTheCLI` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalPrefsShowRouteLists` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalSyspolicyAcceptsNoPolicies` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalSentinelsBehindTheStatusGate` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalIdentitiesAndTailnetNameAreMasked` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestPublicAddressesAreCutUnlessTheOwnerOptsIn` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestPlainConfigurationKeepsItsAddresses` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLongHealthMessagesAreMaskedBeforeTheyAreCut` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLongErrorsAreMaskedBeforeTheyAreCut` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestTailnetNameIsMaskedOnlyWhenItIsALogin` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestCollectionPreservesEveryDecisionFieldPresenceAndVersionOrigin` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestAbsentLocalSSHPreferenceIsNoFact` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestAffectedLocalAndAPIFleetKnownPositive` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalScopeAsksTheAPINothing` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalNetmapDoesNotClaimFleetCoverage` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestNoSourceIsAskedBeforeItsAttemptIsRecorded` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestLocalFactsJoinAFleetCollectionOnlyIfTheNodeIsInTheListedTailnet` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestALocalNodeTheListNamesTwiceIsStillInTheTailnet` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestALocalCollectionNeedsNoListToJoinTheNodesFacts` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestSourceErrorTextWithACredentialShapeReachesNothing` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestVersionsCoverageNeedsAVersionOfTheDaemonOrTheAPIForEveryDevice` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestVersionsCoverageNamesTheDevicesWithoutAVersion` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestFeaturesCoverageNamesWhatNoSourceGivesAndWhatADeviceLacks` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestANodeListedBeyondTheRoomStillJoinsItsLocalFacts` (`internal/tools`): the stand-in `tailscale` CLI is a POSIX shell script.
- `TestWindowsSkipCheckJudgesALog` (`internal/workflows`): the check it runs is a POSIX shell script.
- `TestWindowsSkipCheckKnowsATestByPackageAndName` (`internal/workflows`): the check it runs is a POSIX shell script.
- `TestReleaseNotesCheckJudgesALog` (`internal/workflows`): the check it runs is a POSIX shell script.
- `TestChangelogTopSectionGivesReleaseNotes` (`internal/workflows`): the release job's command is a POSIX shell command that runs awk.
- `TestChangelogNotesCheckFindsAnEmptySection` (`internal/workflows`): the release job's command is a POSIX shell command that runs awk.
- `TestTheActionlintTargetFailsWhenAnyCheckOfTheRecipesFails` (`internal/workflows`): the target is a POSIX shell recipe that runs make with shell stand-ins.
- `TestTheGitHubActionsConfigParses` (`internal/workflows`): the recipe's configuration is for a Linux runner: its POSIX absolute path is not absolute on Windows.
- `TestTheCronScriptExitsWithTheCodeOfTheFailingCommandAndPingsOnlyOnSuccess` (`internal/workflows`): the recipe's check script is a POSIX shell script.
- `TestTheVerifyStepStopsBeforeInstallingWhenAnyCheckFails` (`internal/workflows`): the workflow step is a bash script.
- `TestTheVerifyStepFallsBackToShasumAndStopsOnItsFailure` (`internal/workflows`): the workflow step is a bash script.
- `TestTheVerifyStepWritesNothingIntoTheWorkspace` (`internal/workflows`): the workflow step is a bash script.
- `TestTheLiveCheckStepWritesTheConfigurationAndRunsTheGatesWithTheirFlags` (`internal/workflows`): the workflow step is a bash script.
- `TestTheCheckStepsRecordTheValidateExitThenTheDiffExit` (`internal/workflows`): the workflow step is a bash script.
- `TestTheLiveCheckStepStopsWithoutAnIdAndRefusesAnOddOne` (`internal/workflows`): the workflow step is a bash script.
- `TestTheLiveCheckStepRefusesASystemConfigurationWithExitSix` (`internal/workflows`): the workflow step is a bash script.
- `TestTheOfflineCheckStepRunsOnlyOfflineCommands` (`internal/workflows`): the workflow step is a bash script.
- `TestTheExitStepMapsEachRecordedCodeAndNeverPassesAForkOnTheOfflineChecksAlone` (`internal/workflows`): the workflow step is a bash script.
- `TestTheSummaryStepAppendsTheDiffAndKeepsTheOfflineJobOffline` (`internal/workflows`): the workflow step is a bash script.
- `TestTheBaseFilesStepKeepsItsModesAndFailsWhenTheBaseHasNoPolicy` (`internal/workflows`): the workflow step is a bash script.
- `TestTheResultStepPassesOnlyWhenTheLiveJobSucceededAndTheOfflineJobWasSkipped` (`internal/workflows`): the workflow step is a bash script.
- `TestReleaseRefusesAnythingButAPublicRepository` (`internal/workflows`): the release workflow's check is a POSIX shell command, which the test runs with `sh`.
- `TestTheCronFileBaselineIsThePolicyTextAndDiffReadsIt` (`internal/cli`): the recipe's lines are a POSIX shell script that runs `jq`.
- `TestIndirectionRejectsUnsafeOwnerModeAndOversize/env-id/mode` (`internal/creds`): Windows does not enforce POSIX ownership and mode privacy.
- `TestIndirectionRejectsUnsafeOwnerModeAndOversize/env-key/mode` (`internal/creds`): Windows does not enforce POSIX ownership and mode privacy.
- `TestIndirectionRejectsUnsafeOwnerModeAndOversize/env-secret/mode` (`internal/creds`): Windows does not enforce POSIX ownership and mode privacy.
- `TestIndirectionRejectsUnsafeOwnerModeAndOversize/exec/mode` (`internal/creds`): Windows does not enforce POSIX ownership and mode privacy.
- `TestIndirectionRejectsUnsafeOwnerModeAndOversize/file/mode` (`internal/creds`): Windows does not enforce POSIX ownership and mode privacy.
- `TestIndirectionRejectsUnsafeOwnerModeAndOversize/oidc-env/mode` (`internal/creds`): Windows does not enforce POSIX ownership and mode privacy.
- `TestIndirectionRejectsUnsafeOwnerModeAndOversize/oidc-file/mode` (`internal/creds`): Windows does not enforce POSIX ownership and mode privacy.
- `TestIndirectionRejectsUnsafeOwnerModeAndOversize/privacy-env/mode` (`internal/creds`): Windows does not enforce POSIX ownership and mode privacy.
- `TestIndirectionRejectsUnsafeOwnerModeAndOversize/privacy-exec/mode` (`internal/creds`): Windows does not enforce POSIX ownership and mode privacy.
- `TestIndirectionRejectsUnsafeOwnerModeAndOversize/privacy-file/mode` (`internal/creds`): Windows does not enforce POSIX ownership and mode privacy.
- `TestAScanTellsTheCollectionWhichFeaturesTheCatalogRequires/every_source_whole` (`internal/tools`): the stand-in tailscale CLI is a POSIX shell script.
- `TestNoFindingsWithMissingCoverageIsIncomplete/a_rule_still_pending` (`internal/tools`): the stand-in tailscale CLI is a POSIX shell script.
- `TestNoFindingsWithMissingCoverageIsIncomplete/a_source_failed` (`internal/tools`): the stand-in tailscale CLI is a POSIX shell script.
- `TestNoFindingsWithMissingCoverageIsIncomplete/every_source_whole,_intent_not_requested:_complete_and_0` (`internal/tools`): the stand-in tailscale CLI is a POSIX shell script.
- `TestScanNoInvariantsIgnoresConfiguredFile/a_readable_file_is_not_read_for_its_digest` (`internal/tools`): the stand-in tailscale CLI is a POSIX shell script.
- `TestScanWithConfiguredInvariantsIsPartialAndCarriesDigest/the_same_fleet,_now_partial` (`internal/tools`): the stand-in tailscale CLI is a POSIX shell script.
- `TestScanWithoutInvariantsHasIntentNotRequested/nothing_configured:_not_requested,_and_the_scan_can_be_complete` (`internal/tools`): the stand-in tailscale CLI is a POSIX shell script.
- `TestSecurityScanOutputHoldsNoUnkeyedIdentifierOrRawDeviceReference/privacy_key_false` (`internal/tools`): the stand-in tailscale CLI is a POSIX shell script.
- `TestSecurityScanOutputHoldsNoUnkeyedIdentifierOrRawDeviceReference/privacy_key_true` (`internal/tools`): the stand-in tailscale CLI is a POSIX shell script.
- `TestThisNodesAPIRowWithNoDaemonVersionClearsNoRunningDaemonRuleUnlessGuarded/connected,_last_seen_31_minutes_ago` (`internal/tools`): the stand-in tailscale CLI is a POSIX shell script.
- `TestThisNodesAPIRowWithNoDaemonVersionClearsNoRunningDaemonRuleUnlessGuarded/connected_and_fresh:_the_API_speaks_for_the_daemon` (`internal/tools`): the stand-in tailscale CLI is a POSIX shell script.
- `TestThisNodesAPIRowWithNoDaemonVersionClearsNoRunningDaemonRuleUnlessGuarded/connection_not_reported` (`internal/tools`): the stand-in tailscale CLI is a POSIX shell script.
- `TestThisNodesAPIRowWithNoDaemonVersionClearsNoRunningDaemonRuleUnlessGuarded/disconnected` (`internal/tools`): the stand-in tailscale CLI is a POSIX shell script.
<!-- windows-skipped:end -->

### Not compiled on Windows

The extracted MCPB process tests carry `//go:build darwin` and execute only on macOS. Other listed files carry `//go:build !windows`, except `internal/doctor/starter_unix_test.go`, which carries `//go:build unix`. These fixtures require Unix shell execution, file-locking, rotation, FIFO, change-time or private-mode semantics, or reliable symbolic-link creation.

<!-- windows-excluded:begin -->
- `TestTheCLIChildDoesNotInheritAStrayDescriptor` (`internal/local`): opens a descriptor without close-on-exec through Unix system calls; on Windows os/exec passes only the standard handles.
- `TestExecutedReleaseReproduction` (`internal/workflows`): executes the release workflow with Bash and Unix archive tools.
- `TestBuiltPackReplayRedactDoNotStartExecProvider` (`internal/cli`): uses private pack files and Unix provider process semantics.
- `TestPackInterruptedCommandsDoNotPublish` (`internal/tools`): private pack files require Unix ownership and mode checks.
- `TestArchiveSBOMRejectsSymlinkThin` (`internal/releasebundle`): archive input fixtures require Unix symbolic-link creation and semantics.
- `TestArchiveSBOMRejectsSymlinkThinDirectory` (`internal/releasebundle`): archive input fixtures require Unix symbolic-link creation and semantics.
- `TestMCPBBundledServerInSpacedPathWithMinimalPATH` (`cmd/tailkeeper`): executes the extracted Mach-O server and requires Darwin.
- `TestMCPBUnlockedExecWrapperKeepsStdio` (`cmd/tailkeeper`): executes the extracted Mach-O server and requires Darwin.
- `TestMCPBCompleteInheritedCredentialSkipsWrapper` (`cmd/tailkeeper`): executes the extracted Mach-O server and requires Darwin.
- `TestMCPBMissingEnvironmentIsVisible` (`cmd/tailkeeper`): executes the extracted Mach-O server and requires Darwin.
- `TestMCPBLockedExecWrapperRefusesWithoutInheritedCredential` (`cmd/tailkeeper`): executes the extracted Mach-O server and requires Darwin.
- `TestMCPBNonExecutableServerRefused` (`cmd/tailkeeper`): executes the extracted Mach-O server and requires Darwin.
- `TestMCPBProviderReferencesRemainExternal` (`internal/cli`): synthetic native provider fixtures require Unix private-file and wrapper semantics.
- `TestMCPBSystemConfigPrecedence` (`internal/cli`): synthetic native provider fixtures require Unix private-file and wrapper semantics.
- `TestBuildRejectsSymlinkDocument` (`internal/releasebundle`): symbolic-link refusal requires Unix link creation and semantics.
- `TestVerifyRejectsSymlinkThinBuildDirectory` (`internal/releasebundle`): symbolic-link refusal requires Unix link creation and semantics.
- `TestVerifyRejectsSymlinkThinInput` (`internal/releasebundle`): symbolic-link refusal requires Unix link creation and semantics.
- `TestPublicDemoAdvisoryApplicability` (`internal/cli`): synthetic demos share Unix private-pack ownership and mode fixtures.
- `TestPublicDemoExcessiveAccess` (`internal/cli`): synthetic demos share Unix private-pack ownership and mode fixtures.
- `TestPublicDemoCorrectionVerification` (`internal/cli`): synthetic demos share Unix private-pack ownership and mode fixtures.
- `TestSecurityVerifyCancelledPreflightIsIncomplete` (`internal/cli`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestSecurityVerifyClassifiesMissingCredentialBeforeContext` (`internal/cli`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestSecurityVerifyCorrectionDemo` (`internal/cli`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestSecurityVerifyInvalidCorrectionPrecedesMissingAudit` (`internal/cli`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestSecurityVerifyMasksCorrectionTextAfterPackReload` (`internal/cli`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestSecurityVerifyMasksEmbeddedRuleAfterReload` (`internal/tools`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestSecurityVerifyMissingAuditStopsBeforeCollection` (`internal/cli`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestSecurityVerifyReadAuditWarningDoesNotChangeRecordedVerdict` (`internal/cli`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestSecurityVerifyRefusalsDoNotCollect` (`internal/cli`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestSecurityVerifyRefusesDifferentContextWithoutCollection` (`internal/cli`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestSecurityVerifyReportsContradictionAndRequiresFinalAudit` (`internal/cli`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestSecurityVerifyRerunsOnlyUnchangedCurrentIntent` (`internal/cli`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestSecurityVerifyTextNamesExpectedFactAndRole` (`internal/cli`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestSecurityVerifyUsesCredentialedBuilder` (`internal/cli`): shares Unix-only verification fixtures with private-file ownership and mode checks.
- `TestPackCLIRefusesTamperingAndReportsNonreproduction` (`internal/cli`): private pack files require Unix ownership and mode checks.
- `TestPackStoppedEarlyMapsToCLIExitOne` (`internal/cli`): the pack command test fixture is Unix-only.
- `TestPackToolsAbsentFromBuiltMCP` (`internal/cli`): the isolated process environment uses Unix home and path conventions.
- `TestPackPrivacyMatrixAcrossReplay` (`internal/cli`): private pack files require Unix ownership and mode checks.
- `TestPackExportRefusesUnsafeDestinations` (`internal/tools`): symbolic links and private file checks require Unix.
- `TestPackOfflineCommandsNeverOpenCredentialFile` (`internal/cli`): private pack files require Unix ownership and mode checks.
- `TestPackConcurrentExportsPreserveIdentityAndBytes` (`internal/tools`): private pack files require Unix ownership and mode checks.
- `TestPackRedactPublishesWhenReadAuditFails` (`internal/cli`): private pack files require Unix ownership and mode checks.
- `TestPackExportAndReplayAreNotAssessmentGates` (`internal/cli`): private pack files require Unix ownership and mode checks.
- `TestPackExportAccessAndAudit` (`internal/cli`): private pack files require Unix ownership and mode checks.
- `TestPackExportPrivacyFailurePrecedesCollection` (`internal/tools`): private pack files require Unix ownership and mode checks.
- `TestPackExportRequiresAPIBeforeCollection` (`internal/tools`): the owner pack fixture shares a Unix-only test file.
- `TestPackCommandsThroughCLI` (`internal/cli`): private pack files require Unix ownership and mode checks.
- `TestPackExportAuditBeforePublicationAndReplay` (`internal/tools`): private pack files require Unix ownership and mode checks.
- `TestPackExportRefusesPublicationOnAuditFailure` (`internal/tools`): private pack files require Unix ownership and mode checks.
- `TestPackToolsAreOwnerOnly` (`internal/tools`): the owner pack fixture shares a Unix-only test file.
- `TestSecretDescriptorRejectsDifferentPathApproval` (`internal/config`): ancestor symlink switching and Unix private permission checks.
- `TestRecordDoesNotRetryAnUnavailableLog` (`internal/app`): holds the audit log's file lock with `syscall.Flock`.
- `TestAppendGivesUpOnAStuckLock` (`internal/audit`): holds the file lock from the test with `syscall.Flock`.
- `TestOpenLockedKeepsOneDeadlineAcrossReopens` (`internal/audit`): holds the file lock from the test with `syscall.Flock`.
- `TestRotateKeepsTheArchiveAndContinuesTheChain` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestVerifyChecksTheArchiveARotatedLogContinues` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestVerifyRefusesARotatedEntryNamingNoArchive` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestRotateRefusesAnEmptyOrDamagedLog` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestMissingLogIsUnavailable` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestRotateRefusesALogThatFailsVerification` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestVerifyHistoryFollowsEveryArchive` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestVerifyCatchesAReplacedLastArchiveLine` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestRotateFailureAfterTheLinkChangesNothing` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestRotateSweepsStaleTempsAndRefusesASymlink` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestConcurrentAppendsAndRotationsKeepEveryLineOnce` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestRotateVerifiesLinesAppendedWhileItWaited` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestRotateCountsCRLFLines` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestRotateWaitsForALineBeingWritten` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestOverlappingRotationsBothSucceed` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestRotateRefusesALogThatShrankMeanwhile` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestArchiveErrorsNameTheArchive` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestADanglingArchiveLinkIsMissing` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestVerifyReportsAMissingFinalNewline` (`internal/audit`): rotation and the archives it makes; `audit rotate` is refused on Windows.
- `TestAppendAfterARotationItWaitedThroughWritesTheNewLog` (`internal/audit`): rotation while an appender waits on the file lock, and a read-only directory (a mode Windows does not report).
- `TestRotateInAReadOnlyDirectoryChangesNothing` (`internal/audit`): rotation while an appender waits on the file lock, and a read-only directory (a mode Windows does not report).
- `TestAFifoSwappedInAfterTheCheckIsRefusedNotWaitedOn` (`internal/config`): needs FIFOs (`syscall.Mkfifo`), `O_NOFOLLOW` and the change time of a file.
- `TestReadCheckedDoesNotFollowASymlinkToTheCheckedFile` (`internal/config`): needs FIFOs (`syscall.Mkfifo`), `O_NOFOLLOW` and the change time of a file.
- `TestReadCheckedRefusesAFifoThatHasTheCheckedFilesDeviceAndInode` (`internal/config`): needs FIFOs (`syscall.Mkfifo`), `O_NOFOLLOW` and the change time of a file.
- `TestReadCheckedRefusesAFileRewrittenInPlaceAfterTheCheck` (`internal/config`): needs FIFOs (`syscall.Mkfifo`), `O_NOFOLLOW` and the change time of a file.
- `TestReadCheckedRefusesAFileWhoseChangeTimeMovedAfterTheCheck` (`internal/config`): needs FIFOs (`syscall.Mkfifo`), `O_NOFOLLOW` and the change time of a file.
- `TestReadCheckedRefusesASameSizeRewriteWithTheModTimeRestoredWithinTheSecond` (`internal/config`): needs FIFOs (`syscall.Mkfifo`), `O_NOFOLLOW` and the change time of a file.
- `TestReadCheckedReadsAnUnchangedFileWhoseAccessTimeMoves` (`internal/config`): needs FIFOs (`syscall.Mkfifo`), `O_NOFOLLOW` and the change time of a file.
- `TestSameChangeTimeFailsClosedWithoutAStat` (`internal/config`): needs FIFOs (`syscall.Mkfifo`), `O_NOFOLLOW` and the change time of a file.
- `TestOwnedByRefusesAnotherOwnerAndAGroupWritableFile` (`internal/config`): reads the owner and group of a file from `syscall.Stat_t`, which Windows lacks.
- `TestOwnedByChecksTheDirectoryToo` (`internal/config`): reads the owner and group of a file from `syscall.Stat_t`, which Windows lacks.
- `TestOwnedByRefusesThroughSafefileRead` (`internal/config`): reads the owner and group of a file from `syscall.Stat_t`, which Windows lacks.
- `TestUnchangedRefusesAChangedOwner` (`internal/config`): reads the owner and group of a file from `syscall.Stat_t`, which Windows lacks.
- `TestAnInspectionFailureIsConfigUnsafeInLoadAndReadSecretFile` (`internal/config`): provokes the failure with a file name longer than 255 bytes, which Windows does not refuse in the same way.
- `TestUnrecordedReadsWarnInTheAuditLogCheck` (`internal/doctor`): holds the audit log's file lock with `syscall.Flock`.
- `TestTheStarterFileIsMode0600AndAnExistingFileASymlinkAndADirectoryAreRefused` (`internal/doctor`): needs a symbolic link and a POSIX file mode, which this build does not check.
- `TestAuditWarningRearmsAfterRecovery` (`internal/mcpserver`): holds the audit log's file lock with `syscall.Flock`.
- `TestPrivateExactCap` (`internal/safefile`): exercises private-file ownership and POSIX permissions, which Windows cannot verify.
- `TestPrivateFailureCleanup` (`internal/safefile`): exercises private-file ownership and POSIX permissions, which Windows cannot verify.
- `TestPrivateLifecycle` (`internal/safefile`): exercises private-file ownership and POSIX permissions, which Windows cannot verify.
- `TestPrivateOwnerInfo` (`internal/safefile`): exercises private-file ownership and POSIX permissions, which Windows cannot verify.
- `TestPrivateParentReplacement` (`internal/safefile`): exercises private-file ownership and POSIX permissions, which Windows cannot verify.
- `TestPrivatePostLinkFailure` (`internal/safefile`): exercises private-file ownership and POSIX permissions, which Windows cannot verify.
- `TestPrivateReadReplacement` (`internal/safefile`): exercises private-file ownership and POSIX permissions, which Windows cannot verify.
- `TestPrivateSafety` (`internal/safefile`): exercises private-file ownership and POSIX permissions, which Windows cannot verify.
- `TestPrivateUmask` (`internal/safefile`): exercises private-file ownership and POSIX permissions, which Windows cannot verify.
- `TestAFifoIsRefusedNotWaitedOn` (`internal/safefile`): needs FIFOs (`syscall.Mkfifo`).
- `TestAFifoSwappedInAfterTheInspectionIsRefusedNotWaitedOn` (`internal/safefile`): needs FIFOs (`syscall.Mkfifo`) and `O_NOFOLLOW`.
- `TestTheConfiguredInvariantsFileIsReadWithOwnershipChecks` (`internal/tools`): reads the owner and group of a file from `syscall.Stat_t`, which Windows lacks.
- `TestSelfInfoBesideAnExecProviderNeverStartsTheWrapper` (`cmd/tailkeeper`): the stand-in wrapper is a POSIX shell script, and the `exec` provider re-executes with `execve`, which Windows lacks.
- `TestAPipedPolicyReachesTheProcessThatHoldsTheCredential` (`internal/cli`): the stand-in wrapper is a POSIX shell script, and the `exec` provider re-executes with `execve`, which Windows lacks.
- `TestAnOfflineCommandReadsItsOwnStandardInputAndSkipsTheWrapper` (`internal/cli`): the stand-in wrapper is a POSIX shell script.
- `TestABadPathNeverStartsTheStandInWrapper` (`internal/cli`): the stand-in wrapper is a POSIX shell script.
- `TestAPolicyFromStandardInputPassesThroughTheExecWrapper` (`internal/cli`): the stand-in wrapper is a POSIX shell script, and the `exec` provider re-executes with `execve`, which Windows lacks.
- `TestADiffOfAPipedPolicyPassesThroughTheExecWrapperOnlyWhenItNeedsTheCredential` (`internal/cli`): the stand-in wrapper is a POSIX shell script.
- `TestABadPathNeverStartsTheWrapperForThePolicyCommands` (`internal/cli`): the stand-in wrapper is a POSIX shell script.
- `TestAScanWithEveryRequestedCoverageCompleteExitsZero` (`internal/cli`): the stand-in `tailscale` command is a POSIX shell script.
- `TestAScanGivenAnIntentIsPartialThroughTheCommandLine` (`internal/cli`): the stand-in `tailscale` command is a POSIX shell script.
- `TestAThresholdAboveEveryFindingExitsOneWhenThePartialScanFoundNothingAtIt` (`internal/cli`): the stand-in `tailscale` command is a POSIX shell script.
- `TestAScanByTheShippedCatalogOfACleanWholeFleetIsPartialForWantOfThreeFeatures` (`internal/cli`): the stand-in `tailscale` command is a POSIX shell script.
- `TestHelperProcess` (`internal/cli`): the process the stand-in wrapper starts; it runs only for the three tests that start it with the test tool.
- `TestHelperACLProcess` (`internal/cli`): the process the stand-in wrapper starts for the policy commands; it runs only for the three tests that start it with them.
- `TestAddingATagIsEscalation` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestAllowedSignersKeepsNamespacesPerLine` (`internal/signer`): ssh-keygen is not part of Windows, and this slice has no other way to verify a signature.
- `TestAllowedSignersRefusesALineWithoutNamespaces` (`internal/signer`): ssh-keygen is not part of Windows, and this slice has no other way to verify a signature.
- `TestAnUntaggedDeviceIsUserOwnedEvenWithNoUser` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestAPlanThatAppearsDuringTheCallIsReturned` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestAppliedPlanIsAuditedWithTheVerifiedApproval` (`internal/app`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestAppliedStatusNeverClaimsAnEmptyOrUnknownResultApplied` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestApplyChecksTheWriteProviderBeforeRecordingAnIntent` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestApplyRecordsAnOutcomeOnEveryFailureAfterMarkUsed` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestApplyRefusesAGateFailureBeforeRecordingAnIntent` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestApplyRefusesAPlanForAnotherContext` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestApplyRefusesASignatureThatDoesNotVerify` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestApplyRefusesAUsedPlanBeforeRecordingAnIntent` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestApplyRefusesUnsignedPlan` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestApplyWithoutSignatureIsApprovalRequired` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestCanonicalRefusesDuplicateKeysAndInvalidUTF8` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestCanonicalSortsKeysAndKeepsNumbers` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestChildOutputHasNoSecret` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestChildRechecksTheGate` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestChildRefusesAForgedIntentMarker` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestChildRefusesWithoutIntent` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestChildSendsOnlyThePlansOperation` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestChildStderrIsCappedSanitizedAndPersisted` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestChildStopsWhenItsOwnIntentLineCannotBeWritten` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestChildWritesItsOwnAuditLines` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestDigestCoversEveryPlanField` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestDigestCoversEveryStepField` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestDigestIgnoresApprovalAndResults` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestDriftAbortsWithPreconditionFailed` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestEmptyTagsOnTaggedDeviceRefused` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestExecPlanAcceptsAPipeOnStandardInput` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestExecPlanRefusesATerminalStdin` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestExecPlanRefusesDirectCall` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestExecSpawnerCapsItsOutput` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestExecSpawnerKeepsOnlyTheAllowlistedEnvironment` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestExecSpawnerKeepsTheWrapperAndMarksTheChild` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestExecSpawnerKillsTheWholeProcessGroup` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestExpiredPlanRefused` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestHostileDeviceIDsMakeNoPlan` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestHostileTagStringsAreRefusedBeforeAPlan` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestIntentFailureMeansNoWrite` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestIntentMarkerCarriesTheAuditPosition` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestLoadAndMarkUsedRefuseABadIDWithAFilePresent` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestLoadBindsFileNameAndVersion` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestLoadRefusesAnApprovalOrResultInThePlanFile` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestLoadRefusesBadID` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestLoadRefusesNonCanonicalUnknownAndTrailingBytes` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestLoadRefusesTamperedPlan` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestMarkUsedHasOneWinnerUnderConcurrency` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestMarkUsedIsSingleUse` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestMCPApplyPlanRefusesAnInvalidSignature` (`internal/mcpserver`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestNewIDIncludesCreationTime` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestNewIDIsStableAndArgOrderFree` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestOpenExplicitLeavesAnExistingDirectoryModeAlone` (`internal/audit`): the test checks a POSIX directory mode, which Windows does not report.
- `TestOpenStillTightensItsOwnDirectory` (`internal/audit`): the test checks a POSIX directory mode, which Windows does not report.
- `TestOutcomeUnknownReReadsOnce` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestParseSigRefusesGarbage` (`internal/signer`): ssh-keygen is not part of Windows, and this slice has no other way to verify a signature.
- `TestParseSKSignatureReadsFlagsAndCounter` (`internal/signer`): ssh-keygen is not part of Windows, and this slice has no other way to verify a signature.
- `TestPlanApplyMapsTheResultToItsCode` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanApplyPrintsAResultLineForAChildThatDidNotStart` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanApplyPrintsTheAppliedResult` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanApplyReportsAnUnknownOutcomeAsExit11` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanHelpNamesEveryCommand` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanIDsThatCouldNameAPathAreRefused` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestPlannerRefusesWithoutAWriteCredential` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlannerSendsNoWrite` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanPruneIsACLICommandOnly` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanPruneRemovesPlansExpiredBeforeTheWindow` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanShowEscapesHostileTags` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanShowMarksAnMCPRequesterUnverified` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanShowRendersTheWholePlanAndMasksTheTailnet` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanShowSaysTheSignatureIsPresentButNotVerified` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanSignRefusesWithoutATTYEvenWhenStdinCarriesThePlanID` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanSignRendersWhereItPrompts` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanSignShowsThePlanAndSignsTheStoredBytes` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanSignWithAWrongConfirmationSignsNothing` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanStatusReadsThePersistedResult` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPlanStatusRefusesAMalformedID` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestPrepareDirRefusesAnOpenDirectory` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestPruneRemovesOnlyPlansExpiredBeforeTheWindow` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestReadBackFailureNamesItsCode` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestReadBackMismatchIsOutcomeUnknown` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestRealChildAppliesAPlan` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestReceiptHasNoCredentialShape` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestReleaseUsedLetsAPlanRunAgain` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestRemovingOnlyIsReversible` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestSameRequestReturnsSamePlan` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestSaveAndLoadResult` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestSaveRefusesApprovalOrResultsInThePlan` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestSaveRefusesFiftyOnePendingPlansForOneRequester` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestSaveRefusesMismatchedDigest` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestSaveSignatureRefusesASymlink` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestSaveSignatureReplacesAtomically` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestSaveSweepsExpiredPlansAndTheirSidecars` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestSecondApplyIsPlanUsed` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestSecondChildRunIsPlanUsed` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestSignRefusesWithoutATerminal` (`internal/cli`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestSKSignatureWithDataAfterTheCounterIsRefused` (`internal/signer`): ssh-keygen is not part of Windows, and this slice has no other way to verify a signature.
- `TestSKWithoutPresenceIsRefused` (`internal/signer`): ssh-keygen is not part of Windows, and this slice has no other way to verify a signature.
- `TestSKWithPresenceIsPresence` (`internal/signer`): ssh-keygen is not part of Windows, and this slice has no other way to verify a signature.
- `TestStateReadsTheResultThenTheMarkers` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestStateReportsAnExpiredPlan` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestStoreModes` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
- `TestTaggingAUserOwnedDeviceIsIrreversible` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestTheFiftyFirstPlanIsWriteLimitExceeded` (`internal/tools`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestTheWholeCeremonyAgainstTheFake` (`cmd/tailkeeper`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestUnsignedChildRunLeavesNoRunMarker` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestVerifyRealSoftwareKeyIsSession` (`internal/signer`): ssh-keygen is not part of Windows, and this slice has no other way to verify a signature.
- `TestVerifySignatureErrorNeverYieldsAnApproval` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestVerifyUsesFixedArgv` (`internal/signer`): ssh-keygen is not part of Windows, and this slice has no other way to verify a signature.
- `TestVerifyWrongNamespaceFails` (`internal/signer`): ssh-keygen is not part of Windows, and this slice has no other way to verify a signature.
- `TestWriteFailureSaysItCouldNotBeReadBack` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestWriteFailureSaysTheChangeDidNotLand` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestWriteFailureSaysTheChangeLanded` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestWriteToolAnnotationsFollowTier` (`internal/mcpserver`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestWriteToolHiddenWhenSelectedContextHasNoWriteCredential` (`internal/mcpserver`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestWriteToolHiddenWithoutWriteCredential` (`internal/mcpserver`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestApplyRefusesAnAllowedSignersFileOthersCanWrite` (`internal/executor`): the write path needs private plan files and ssh-keygen, which this slice does not support on Windows.
- `TestSaveOnceReturnsThePlanThatIsAlreadyThere` (`internal/plan`): plan files need private POSIX modes, which Windows does not report, and this slice does not support plans there.
<!-- windows-excluded:end -->
