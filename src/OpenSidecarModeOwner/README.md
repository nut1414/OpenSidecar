# OpenSidecar mode-owner journal module

This directory contains a standalone source library for the durable, explicit
operator transaction surrounding SET_MODE3. It is not directly listed as a
solution project and is not referenced by SessionHost; it is built through the
`OpenSidecarModeService` project reference. It includes a read-only GET_MODE
client, a private SET_MODE3 sender, a native pre-transition topology observer,
and the journal coordinator. The separate service scaffold owns observer
lifecycle and provides explicit baseline, arm, one-shot commit, and sanitized
post-attempt observation operations. It remains outside the product install
flow, uninstalled, and unrun.

`ModeTopologyObserver` registers PnP notifications before inventory, finds
exactly one Apple USB parent, reads its parent/container/port properties in
memory, walks bounded standard device/configuration descriptors through the
parent hub, and repeats the inventory to bracket the same target. Its
`CaptureReadOnlyModeBaseline` requires the exact `ARM MODE3` confirmation,
holds the observer lock while it captures two such snapshots around GET_MODE,
and compares the in-memory target, parent, container, port, generation, and
sanitized topology. The service calls it only after validating the elevated
administrator pipe token and exact fixed-size request. The response contains
sanitized topology counts/flags and the Win32 result, not device identifiers,
descriptor bytes, or opaque GET_MODE bytes. Raw IDs and descriptor bytes are
not copied into the evidence object or logged. The pipe worker serializes
requests and the observer lock spans both brackets and the GET_MODE call. Its
notification context remains allocated for process lifetime so an in-flight
callback cannot observe freed memory. `HasUnchangedNotificationEpoch` checks
only the notification counter; it does not prove the same attachment remains
present. The service executor takes and compares a fresh PnP/hub bracket at the
guarded operation boundary, and serialize that observation with its send
gate. The current source-only service executor takes that fresh bracket while
holding the observer operation lock and keeps the generation token private.

Protocol v9 also carries separate, bounded snapshots of the parent
configuration values read through SetupAPI's `DIREG_DEV` hardware key and its
nested `Device Parameters` subkey, plus LowerFilters counts and EnumeratorClass
state/type/approved status. The observer compares these fields across each
same-target pre-transition bracket and returns them in the baseline and
post-mode summaries. They are not persisted in the journal and do not select a
configuration or establish the active USB configuration. Do not conflate them
with values read by directly constructing an HKLM Enum instance path; that path
has not been shown to be the same key as SetupAPI's hardware key on this
machine.

After a journaled SET_MODE3 attempt, `--observe-post-mode3 <journal-sequence>` is a
separate read-only observation path. The service accepts only the exact
current journal sequence in `MayHaveBeenSent` or `ReplyRecorded`, captures a
new stable same-target bracket despite prior recognized re-enumeration events,
and rechecks journal sequence/state afterward. It reports sanitized full
descriptor/PnP counts and separately invokes the production descriptor-to-PDO
discovery helper. `MI_04`/`MI_05` parent-pair counts are explicitly labeled as
MI-number shape counters; they are not function joins. The production fields
report whether candidate inventory is complete, whether the production
discovery call succeeded, how many CDC Union/NCM functions joined registered
same-parent paths, and whether exactly one was discovered. A unique discovery
result is not NCM negotiation or session readiness. The observations
can be compared with the armed config-1 baseline, but do not prove a transition
occurred or identify the new attachment as the previous physical iPad. The
operation does not clear a faulted notification state, issue vendor requests,
or retry the mode operation. A new PnP notification during capture invalidates
the snapshot. A successful observation also writes a durable receipt bound to
that journal sequence before the service reports success. The receipt records
only that a complete stable host-local snapshot was observed for that sequence;
it does not establish mode-transition success or physical identity across
re-enumeration. This observation seam is source-only and unvalidated.

`ModeFilterClient::CaptureGetModeReply` accepts the opaque
`BracketedPreTransitionTopology` token, deriving the generation from that
token rather than accepting a caller-supplied integer. It opens only the filter's existing
protected global control endpoint, issues the read-only GET_MODE operation,
checks the exact v3 reply shape/length/operation and nonzero attachment token,
and binds both the opaque four-byte reply and ephemeral token to the topology
token's generation. The attachment token must come from the trusted service's
topology observer. A source build does not establish that
the endpoint or filter stack is present on this PC.
The initial topology token need not claim a ready filter: a successful,
validated GET_MODE operation itself proves the driver's single-ready-device
lookup succeeded, and `GetModeReplyValidator` records that fact in the sealed
baseline used by the journal. Failed or ambiguous IOCTL replies cannot set the
ready-filter evidence.
GET_MODE sends a device-recipient vendor request, so it is not passive and is
called only by the service workflow after operator validation. SET_MODE3 is
available only through the observer-owned one-shot executor after a separate
commit confirmation and durable journal transition; the public read-only
client API does not expose it.

## Safety contract

- The only arming API is `ArmAfterExplicitOperatorReconciliation`. The service
  caller must validate a local elevated administrator token separately and
  provide the exact `ARM MODE3` or `REARM MODE3` phrase.
- Arming requires a fresh complete PnP and descriptor observation, same-target
  bracketing, exactly one Apple target and one ready filter, and the measured
  pre-transition topology: active configuration 1, four advertised
  configurations, no NCM/CDC Union descriptors, and no Union-function PDO.
  These checks corroborate the observed Windows baseline. Arming requires a
  `CapturedGetModeBaseline`. It validates the outer IOCTL result, complete v3
  reply size/version/operation, inner status, exact four-byte transfer length,
  and nonzero per-filter-instance attachment token. It copies the GET_MODE
  bytes without interpreting them. The attachment token is held only in the
  in-memory `ArmedOperation` and permit, never in the journal. The
  topology and reply inputs come from tokens issued by `ModeTopologyObserver`
  and `ModeFilterClient`; the separate service invokes baseline capture only
  through its authenticated operator pipe request.
  These encapsulated C++ types are API contracts, not a security boundary.
  Production must keep both producers inside the trusted service and must not
  expose constructors or IPC that accept caller-asserted capture fields. Both
  tokens carry an attachment generation and the validator requires an exact
  match.
  `ModeTopologyObserver` currently emits this token only for the measured
  config-1, four-configuration, zero-NCM/Union baseline. The service IPC can
  request its baseline capture, but neither the service nor the request path
  has run on this PC. Historical captures observed a
  four-byte reply change alongside a
  configuration-count change, but do not establish byte semantics; the
  measured config-1 topology qualifies the pre-transition state. The filter
  performs another GET_MODE and requires an exact byte match immediately
  before SET.
- Immediately before the service executor invokes SET_MODE3, it consumes an
  `ArmedOperation` with `CommitMayHaveBeenSent`. That method writes the
  machine-wide journal state, calls `RegFlushKey`, and returns the
  move-only `SetMode3SendPermit` only after both operations succeed and the
  current attachment generation still matches. `MarkIoctlInvoked` checks the
  generation again at the immediate IOCTL boundary. A generation mismatch
  invalidates the in-memory permit, releases its send gate, and leaves the
  durable record in `MayHaveBeenSent`, so the operation cannot be retried.
  The observer-owned executor keeps generation private and serializes its
  captures. The filter checks the per-instance token then performs the final
  current-mode equality check, binding its selected WDF device context to the
  earlier GET_MODE.
  Physical removal can still race a kernel request and is represented as an
  ambiguous one-shot outcome.
- The caller must call `SetMode3SendPermit::MarkIoctlInvoked` immediately
  before `DeviceIoControl`. `RecordSetMode3Reply` rejects an unmarked permit.
  For a successful inner status it also requires the SET transfer flag, a full
  four-byte pre-request GET_MODE, exactly one returned SET byte, and the same
  nonzero attachment token captured during arming. Whenever the SET transfer
  was invoked, those four pre-request bytes must match the GET_MODE bytes in
  the armed journal record.
  The driver's USB-transfer-invoked result is a separate tri-state fact:
  unknown, known clear, or known set. An outer Win32 error alone does not
  establish whether the USB transfer ran.
- The held-mutex permit is move-constructible on its owning thread and has no
  move assignment, preventing replacement from releasing an unresolved gate.
- The named global mutex is held by the send permit across the future single
  IOCTL and reply journal commit. Dropping the permit releases the mutex but
  leaves the record non-sendable. Process termination makes the mutex
  abandoned; recovery still yields operator review and no permit.
- Every recovered nonempty record, including `Armed`, maps to
  `OperatorReviewRequired`. Recovery never reconstructs the in-memory tokens
  needed to get a send permit. Re-arming after `MayHaveBeenSent` or
  `ReplyRecorded` requires a durable receipt whose observation sequence equals
  that record's sequence, plus a fresh config-1 baseline, identical opaque
  GET_MODE bytes, and explicit `REARM MODE3` confirmation. A prior `Armed`
  record has not crossed the durable send boundary and does not require a
  post-attempt receipt. The `PreviousGetModeBaselineMatched` evidence bit
  records only the GET_MODE equality check and is separate from the receipt.
- A reply records the outer Win32 DeviceIoControl error, actual outer
  bytes-returned count, inner NTSTATUS, transfer byte count,
  pre-request byte count, and transfer-invoked state as separate fixed fields.
  A valid SET reply requires a successful outer call returning exactly 52 bytes
  plus the expected inner v3 operation fields. The ephemeral attachment token
  is checked in memory but omitted from the journal. After an outer failure the
  inner reply is unavailable; the service may mark transfer invocation known
  only if it validates a full v3 reply buffer independently, otherwise it
  must persist unknown.
- The journal stores no device path/instance ID, container, serial, peer,
  session identity, or key. It stores only opaque GET_MODE bytes from a
  `CapturedGetModeBaseline`, topology counts/flags, a random transaction
  nonce, and bounded driver result fields. Attachment generation remains an
  in-memory token and is not recovered across process restarts.

## Storage and trust boundary

The concrete backend uses one fixed REG_BINARY v2 value (`TransactionV2`) under
`HKLM\SOFTWARE\OpenSidecarModeOwnerJournal`. Both the registry key and global
mutex must have a protected DACL containing exactly SYSTEM and Built-in
Administrators with full access, and SYSTEM ownership. The code refuses to
repair or loosen an unexpected ACL. It also refuses operation unless the
process token is LocalSystem and the current thread is not impersonating.
Unknown values/subkeys, wrong registry type/size/version, invalid states, or a
bad CRC fail closed.

The v2 record adds a sequence-bound post-observation receipt and validates that
an absent receipt has sequence zero, while a present receipt is attached only
to the exact `MayHaveBeenSent`/`ReplyRecorded` sequence. `TransactionV1`,
unknown value names, and unknown record versions fail closed; this source does
not synthesize receipts or automatically migrate a v1 journal. A future
deployment encountering a v1 value needs an explicit migration/recovery plan.

The fixed record is updated as one binary value and flushed with `RegFlushKey`.
If the write or flush fails, no send permit is returned. The record's CRC
detects accidental corruption; it is not an authenticity check against an
administrator. Administrator access is an explicit part of the local trust
boundary. Windows registry hive crash behavior and this ACL design still need
independent review on the exact service image before production use.

The SCM service source is the only mode-filter IOCTL caller and validates the
operator pipe client before invoking the coordinator. Do not run this library
from SessionHost or a current-user process. No service registration, install,
signature, boot-policy change, test, or USB operation is included here. The
service/filter request route and package integration remain unverified.

## Isolated build

Build only the static library, with output redirected to an isolated task
directory. Consumer binaries must link `advapi32.lib` and `bcrypt.lib`.

### REARM observation receipt — 2026-11-02

Before the receipt change, REARM did not require a successful `--observe-post-mode3`; the old `ReconcilesPreviousAttempt` bit represented only the GET_MODE byte comparison. The current source renames that evidence to `PreviousGetModeBaselineMatched` and stores the observation receipt separately. For `MayHaveBeenSent` and `ReplyRecorded`, a complete stable `--observe-post-mode3 <sequence>` snapshot must be flushed to the v2 journal under that same sequence before REARM can proceed. A prior `Armed` record may be re-armed without a post-attempt receipt because SET_MODE3 was not durably committed.

The receipt is not a mode-transition result, CDC Union/NCM readiness result, admission result, or physical-device continuity proof. It records only a bounded host-local observation for a journal sequence. v1/unknown journal formats fail closed and are not automatically converted. Recovery, idempotent receipt confirmation, and rearm now require a successful journal flush before exposing or consuming an existing receipt, because a failed earlier flush can leave cached registry bytes visible. After this flush-recovery hardening, the affected ModeService and ModeClient Release x64 projects were built on 2026-11-02 into the isolated `.task-tmp/mode-receipt-flush-hardening-20261102` tree (exit 0); the ModeOwner static library was built as the service project reference. No tests or runtime validation were performed, and no USB operation is authorized by this documentation.
