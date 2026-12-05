# Local dashboard customization

Release: `4.6.4-merged.6-runtime-patch4-lean+local-tokenless-review.6`.
Upstream base: `4.6.4-merged.6-runtime-patch4-lean`.
Original archive SHA-256:
`8e24716013c190af0e11bb9577c6e59dff5e346fb2bd82fe6879414dbbecd53c`.

This separate local build adds token-free approval and rejection to the Unified
dashboard launched by `START_DASHBOARD.ps1`. Its checksum differs from the
original companion ZIP. The original ZIP and verified upstream staging remain
available. This build does not claim independent publisher authenticity.

For each V4 finding, choose **Review / Approve**, inspect its finding details and
recorded independent verification context, enter a reason, select Approve or
 Reject, check the human confirmation box and save. A final browser
confirmation records your decision. There is no viewer or reviewer token prompt
in this flow. The bulk **Reject (local note)** action is still only a display
annotation; it does not record a final review.

Redacted specialist and independent evidence previews appear inside the review
dialog. The backend binds the decision to the finding/evidence snapshot shown.
If that context changes, the decision is refused with HTTP 409 and **Reload
review** requires inspecting and confirming the new context. The automatic
revision hash is not an authentication token and requires no manual entry.

This second local build also bounds the review's database wait, returns a clear
error on malformed request targets, and validates dashboard ports before writing
startup data. Concurrent submissions can produce only one final decision.
The doctor command honors an explicitly selected OpenCode executable and fails
its prerequisite checks when that CLI, its V2 version or native configuration
cannot be verified.
An existing database that cannot be read due to corruption, a lock or an I/O
failure produces a dashboard data error rather than a false zero-record result.
Absent optional stores still allow an empty fresh dashboard.

The third local build updates the visual interface: sidebar navigation, focused
summary cards, severity distribution calculated from actual records, a compact
findings table and side-by-side evidence and decision panels. Narrow screens use
scrollable navigation and a stacked review dialog. Refresh and the `/` search
shortcut are available. Backend review eligibility, confirmation, stale-review
protection and audit behavior are unchanged.

The fourth local build names the dashboard **AgntX**, with a matching AX logo,
browser title and favicon. Navigation uses bundled SVG image assets with explicit
dimensions so the icons do not depend on inline SVG layout or an icon font.
All icon requests stay on the local dashboard origin.

The fifth local build applies the AgntX repository colors throughout the visual
interface: charcoal surfaces, a burgundy-to-crimson header, white headings,
red navigation highlights and matching primary actions, logo and review panels.
Severity and verification colors keep their existing meanings.

The sixth local build connects human approval to automatic local report creation.
The successful approval transaction records a durable, deduplicated reporting job.
The dashboard opens Reports and displays preparation, success or a visible error.
Ready drafts can be viewed and downloaded as Markdown. Findings approved before
this update can use Generate report; terminal generation errors can be retried.
Refresh and repeated clicks do not create duplicate reports. Running jobs with
uncertain ownership are not automatically restarted.

The reporting worker uses only the approved stored facts and the existing report
renderer. It does not invoke a model, retest a target or submit anything outside
the local workspace. The separately available native reporting agent is optional
for prose refinement. Review outcomes and independent proof remain separate.
The downloaded report must match the displayed draft and its current approval
and evidence context. Report failures leave the human decision intact.

All final decisions pass through `pentest.framework.validation.review` in one
transaction and record a generic local-Dashboard actor, reason, decision and audit
events. The user's personal name is not requested or stored by this flow. Existing
eligibility checks continue to reject approval while independent work is missing,
pending or running. A human decision never creates independent proof. The UI
shows recorded proof separately from finding status. No assessment, scan, model
prompt or verifier is launched when a review is saved. Legacy records remain
read-only. The framework's separate token-protected dashboard server and its
`python -m pentest.framework.cli dashboard` command have been retired; the
Unified dashboard is the only local review path.

The Unified dashboard binds only to `127.0.0.1`. Writes require an exact allowed
Host, an Origin matching that Host, same-origin fetch metadata when present,
JSON, explicit dashboard/review acknowledgement headers, and literal human
confirmation. Missing confirmation, invalid fields and cross-origin requests
are rejected. This is single-user local mode: it does not isolate local users
or local programs that can reach that port. Do not expose or reverse-proxy it to
an untrusted network.

Install this customized archive only into an idle, identified framework
destination using `INSTALL.py`; review its plan first. The original verified
checksum applies to the original archive only. Use the new archive's adjacent
SHA-256 file and the updated manifest to verify this build. Preserve existing
settings, scopes, databases, evidence, knowledge and user additions. An extracted
or tested copy is not an applied installation. Fresh scopes remain pending
authorization.
