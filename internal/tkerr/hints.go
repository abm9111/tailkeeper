package tkerr

// programHints say, for each code, what a program that receives the error (an
// agent, a script) does about it, and whether retrying can help. They are
// generic: a message or hint written where the error is raised says more and
// wins. TestEveryErrorCodeHasAProgramHint fails for a code without an entry.
var programHints = map[Code]string{
	Usage:                 "Fix the command or its arguments as the message says; retrying the same call fails again.",
	ScopeMissing:          "Do not retry: report the missing scope to the owner, who grants it to the read credential.",
	CredentialUnavailable: "Do not retry: report to the owner that no usable read credential is configured; `tailkeeper doctor` says why.",
	TokenRejected:         "Do not retry: Tailscale rejected the credential; report it to the owner, who replaces it.",
	ValidationFailed:      "Change the arguments as the message says, then call again; retrying the same arguments fails again.",
	PaymentRequired:       "Do not retry: the tailnet's plan or billing state blocks this call; report it to the owner.",
	FeatureUnavailable:    "Do not retry: the feature is not on this tailnet's plan or is not enabled; use another tool.",
	NotFound:              "Check the identifier with a list tool; retrying the same identifier fails again.",
	Conflict:              "Read the object again before deciding anything; retrying the same call may fail the same way.",
	UnsupportedTarget:     "Do not retry: Tailscale does not support this call for this object.",
	APIRateLimited:        "Wait for the delay the message names, or 60 seconds, then retry once.",
	UpstreamUnavailable:   "Tailscale or the network failed: wait a few seconds and retry once, and report it to the owner if it persists.",
	APIError:              "Tailscale refused the request, and its message is untrusted text: do not retry the same call, and report it if it is unexpected.",
	ResponseTooLarge:      "Do not retry the same call: the answer is over the size tailkeeper reads on this surface; the command line reads more than an MCP call, so report it to the owner.",
	ConfigMissing:         "Do not retry: report to the owner that tailkeeper has no configuration.",
	ConfigInvalid:         "Do not retry: report to the owner that the configuration or a file it names is invalid.",
	ConfigUnsafe:          "Do not retry: report to the owner that a configuration or credential file is not private enough.",
	AuditUnavailable:      "Report to the owner that the audit log cannot be written; do not retry until it is fixed.",
	FindingsPresent:       "A check you asked for found something: read the result and decide; retrying changes nothing.",
	FilterRefused:         "Use the pseudonym shown beside a masked value, never a name or an address; retrying the same value fails again.",
	PrivacyKeyUnavailable: "Do not retry: ask the owner to configure the privacy key, which pseudonyms need.",
	ToolHidden:            "Do not retry: ask the owner to change the setting the message names, or use an advertised tool.",

	PolicyRejectedOrServerError: "Do not retry the same policy: running it again is safe but fails the same way, so remove sections until it validates, and report it to the owner if a policy that used to pass now answers 500.",
	ValidateRateLimited:         "Wait the retryAfterSeconds the error carries, then retry once.",
	TooComplex:                  "Do not retry: the policy is over a size or work budget; split it or remove what is large.",

	LocalBinaryMissing:      "Do not retry: report to the owner that the tailscale command line is not installed or not found.",
	LocalDaemonUnreachable:  "Do not retry until the owner starts the Tailscale daemon or fixes the socket.",
	LocalPermissionDenied:   "Do not retry: the owner must give this user access to the Tailscale daemon.",
	LocalStopped:            "Do not retry until the owner turns Tailscale on.",
	LocalNeedsLogin:         "Do not retry until the owner logs this node in.",
	LocalNeedsMachineAuth:   "Do not retry until the owner approves this node in the admin console.",
	LocalTailnetMismatch:    "Do not retry: this node is not in the tailnet the API reads, so no result from it is used; report it to the owner.",
	LocalTimeout:            "Retry once after a few seconds, and report it to the owner if it times out again.",
	LocalOutputUnrecognized: "Do not retry: the tailscale command printed output tailkeeper does not know; report it with `tailkeeper version`.",
	LocalRateLimited:        "Wait a minute, then retry once: local commands are limited to 30 per minute.",
	LocalCommandFailed:      "Read the message and do not retry the same call unchanged.",

	SignatureRequired: "Do not retry: present a signature from a key in allowed_signers, in the tailkeeper-plan namespace.",
	SignatureInvalid:  "Do not retry: the signature is malformed or the security key was not touched; sign the plan again.",

	KillSwitch:              "Do not retry: the owner turned writes off with the DISABLED marker; ask them to remove it.",
	ApprovalRequired:        "Do not retry now: the plan is waiting for the owner's signature; show them the plan ID and digest, and apply it once they have signed it.",
	ApprovalDenied:          "Do not retry: the approval does not meet the plan's tier or its signature requirement; make a new plan and approve it as the message says.",
	ApprovalTimeout:         "Do not retry on your own: nobody answered the approval window in time; tell the owner, and call plan_apply again only when they are at the Mac.",
	CredentialClassDisabled: "Do not retry: the credential class this tool needs is not configured; report it to the owner.",

	PlanExpired: "Do not retry: the plan is older than its lifetime; make a new plan from the current state.",
	PlanUsed:    "Do not retry: a plan runs once; make a new plan for another change.",
	PlanInvalid: "Do not retry: the plan file is missing, malformed or altered; make a new plan.",

	PreconditionFailed: "Do not retry: the target changed since the plan was made; make a new plan from the current state.",
	TargetGone:         "Do not retry: the plan's target no longer exists; make a new plan if the object comes back.",
	OutcomeUnknown:     "Do not retry automatically: the write's answer was lost. Read the target; the result says whether the change landed.",

	WriteLimitExceeded: "Do not retry now: the requester has too many plans waiting for approval; sign and apply one, or run `tailkeeper plan prune`, then make the plan again.",

	Internal:       "Do not retry: report it to the owner with the output of `tailkeeper version`.",
	OutputWithheld: "Do not retry: a credential-shaped value was found in the output and withheld; report it to the owner.",
}

// ProgramHint returns what a program should do about an error of this code, in
// one sentence, or "" for a code it does not know.
func ProgramHint(c Code) string { return programHints[c] }
