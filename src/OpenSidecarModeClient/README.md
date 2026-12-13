# OpenSidecar mode-owner operator client

This standalone client speaks version 9 of the source-only local named-pipe
protocol from `OpenSidecarModeService`. It is included in `OpenSidecar.sln` for compilation
but is not staged for installation and was not run.

The baseline and post-mode summaries include bounded numeric states and values
read through the SetupAPI `DIREG_DEV` hardware key, plus its separately queried
nested `Device Parameters` subkey, LowerFilters counts, and EnumeratorClass
state/type/approved status. These are host-local observations; neither
registry location is reported as the effective USB configuration selection,
and the fields are not persisted in the journal. Registry state does not
establish active USB configuration, NCM readiness, or a mode transition.

- `--status` requests only SCM and observer status.
- `--recovery-status` reads the durable mode-owner journal and prints the
  prior transaction's state, categorized result, transfer-invoked facts, and
  recorded topology summary and post-observation receipt sequence. It does not
  print opaque mode bytes, attachment
  tokens, or device/peer identifiers.
- `--observe-post-mode3 <journal-sequence>` captures the current bounded
  descriptor/PnP topology only for the specified `may_have_been_sent` or
  `reply_recorded` transaction. It performs standard descriptor reads and
  read-only PnP inventory, sends no vendor request, does not retry SET_MODE3,
  reports whether descriptor value 5 is actually present, labels MI_04/MI_05
  counts as parent-shape counters, and separately reports the production
  candidate-inventory completeness, descriptor/CDC Union-to-PDO discovery
  result, and joined function count. It also reports a separate bounded
  service-filtered UsbNcm devnode inventory correlated in memory to the exact
  bracketed Apple parent; only bounded counts and completeness/ambiguity flags
  are returned. This is not a WinUSB path count, does not prove an Ethernet
  route, and does not gate the durable receipt. Inventory completeness means
  the returned service list was fully traversed, not that it was an atomic
  snapshot or proof of physical continuity. A unique discovery does not prove NCM
  negotiation or session readiness. The operation also states that neither
  mode-transition success nor physical continuity across re-enumeration is
  proven. Exit 0 means the required descriptor/PnP snapshot is
  complete and its descriptor/PnP active-configuration values agree, and its
  receipt for the requested journal sequence was flushed successfully.
- `--capture-readonly-mode-baseline` prompts for `ARM MODE3` and performs a
  read-only baseline capture.
- `--arm-mode3` first displays the recovery status, then takes a fresh baseline
  and records an armed transaction. A previous journal requires `REARM MODE3`,
  which the service accepts only when the opaque GET_MODE reply matches the
  prior record exactly. For `MayHaveBeenSent` and `ReplyRecorded`, REARM also
  requires the durable post-observation receipt for that exact sequence. A
  prior `Armed` record does not require that receipt.
- `--commit-mode3` requires a separate `COMMIT MODE3` confirmation and asks the
  service to durably commit then issue one SET_MODE3 IOCTL. The client reports
  sanitized outcome fields and does not retry an uncertain result.

The service itself remains uninstalled and unstarted. Running the client
requires the service to be installed and its local pipe to be available. The
operator-pipe commands require an elevated local Administrators client, as
checked by the service before it parses the message. Do not run arming or commit
commands until the exact current service/package/signer/rollback workflow and
machine security gates have been reviewed and authorized. The service remains
uninstalled and unstarted; no command in this client has been run.
The recovery display distinguishes `previous_get_mode_baseline_matched` from
`post_observation_receipt` and its sequence. Neither field proves physical
continuity across re-enumeration or that a mode transition succeeded.

Build only:

```powershell
& 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\MSBuild\Current\Bin\MSBuild.exe' `
  .\src\OpenSidecarModeClient\OpenSidecarModeClient.vcxproj `
  /p:Configuration=Release /p:Platform=x64 /v:minimal
```
