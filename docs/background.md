# Background: how the Secure Boot 2023 certificate update works

This page explains the mechanism the script relies on. It is a summary for operators. Each
statement cites its Microsoft source, and the sources were checked on 2026-11-27. Microsoft
updates these pages often, so recheck them before rollout.

Sources used:

* **[KB5068202]** [Registry key updates for Secure Boot: Windows devices with IT-managed updates](https://support.microsoft.com/help/5068202) (Microsoft Support)
* **[KB5016061]** [Secure Boot DB and DBX variable update events](https://support.microsoft.com/help/5016061) (Microsoft Support)
* **[Learn-Server]** [Troubleshooting Windows Server Secure Boot certificate update issues](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/troubleshoot-windows-server-secure-boot-certificate-update-issues)
* **[Learn-Client]** [Update Secure Boot certificates for Windows devices](https://learn.microsoft.com/troubleshoot/windows-client/windows-security/update-secure-boot-certificates)
* **[Learn-CSP]** [Policy CSP - SecureBoot](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-secureboot)
* **[Learn-Autopatch]** [Secure Boot status report in Windows Autopatch](https://learn.microsoft.com/windows/deployment/windows-autopatch/monitor/secure-boot-status-report)
* **[Learn-AzS]** [Manage Secure Boot certificate updates (Azure Stack Hub)](https://learn.microsoft.com/azure-stack/operator/secure-boot-certificates) (certificate table)

## Why the certificates change

UEFI Secure Boot checks boot components against certificates stored in firmware variables.
The certificate table below comes from [Learn-AzS]. That page also gives the expiry dates (June
to October 2026).

| Variable | Expiring 2011 certificate | 2023 replacement | Purpose |
|---|---|---|---|
| KEK | Microsoft Corporation KEK CA 2011 | Microsoft Corporation KEK 2K CA 2023 | Signs updates to DB and DBX |
| DB | Microsoft Windows Production PCA 2011 | Windows UEFI CA 2023 | Signs the Windows boot loader |
| DB | Microsoft UEFI CA 2011 | Microsoft UEFI CA 2023 | Signs third-party boot loaders and EFI applications |
| DB | Microsoft UEFI CA 2011 | Microsoft Option ROM UEFI CA 2023 | Signs third-party option ROMs |

Devices that are not updated keep booting, but they may not receive future protections for early
boot components [Learn-Client].

## The servicing mechanism

**Trigger.** Set `AvailableUpdates` (REG_DWORD) under
`HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot` to `0x5944`. This "deploys all needed
certificates and updates to the PCA2023 signed boot manager" [KB5068202]. The Group Policy / MDM
equivalent writes `AvailableUpdatesPolicy` with the value 22852 (0x5944) [Learn-CSP]. Microsoft
marks that value "for reference only – do not update this key through the registry" [KB5068202],
so the script only reports it.

**Individual bits.** Microsoft's KB says that "as each bit in 0x5944 is processed successfully, it
is cleared" [KB5068202]. It does not publish the meaning of each bit. The script therefore does
not interpret individual bits. It accepts only the documented value 0x5944 and recognizes only
these documented states [KB5068202]:

| AvailableUpdates | Meaning |
|---|---|
| 0 or not set | No update requested |
| `0x5944` | Full deployment requested |
| `0x4100` | Shortly after the task runs. Restart the device, then the task updates the boot manager |
| `0x4000` | Value after the boot manager update |
| anything else | Partially processed. Use `UEFICA2023Status` and the events below |

**Worker.** The scheduled task `\Microsoft\Windows\PI\Secure-Boot-Update` processes the value. "The
task that processes these updates runs every 12 hours", and starting it manually makes it run
right away [KB5068202]. If the task is disabled or deleted, "Secure Boot certificate updates won't
progress" [Learn-Autopatch]. A disabled task can also be a deliberate administrative choice,
which is why the script only re-enables it when asked to with `-EnableUpdateTask`.

**Restarts.** "Initiating the deployment of the Secure Boot updates will not cause a restart". The
boot manager update may wait for a normal restart [KB5068202].

**Status.** Under `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing` [KB5068202]:

| Value | Meaning |
|---|---|
| `UEFICA2023Status` | `NotStarted`, `InProgress` or `Updated` |
| `UEFICA2023Error` | Non-zero code for the first error. On error, the status remains `InProgress` |
| `UEFICA2023ErrorEvent` | The event ID Windows logged for that error |
| `ConfidenceLevel`, `BucketHash` | The device's rollout bucket and confidence, matching the events |
| `WindowsUEFICA2023Capable` | For reference only. Microsoft says not to use it for status |

> **Location discrepancy.** [Learn-Server] shows `UEFICA2023Status` directly under
> `...\Control\SecureBoot`, while [KB5068202] places it under `...\SecureBoot\Servicing`. The
> script reads `Servicing` first and falls back to the parent key.

**Opt-in / opt-out values** (SecureBoot key) [KB5068202], [Learn-CSP]: `HighConfidenceOptOut`
(non-zero opts out of automatic high-confidence deployment through cumulative updates) and
`MicrosoftUpdateManagedOptIn`. The script reports them.

## Events

All events are in the System log with source `TPM-WMI` [KB5016061]. The script reads these:

| Event | Meaning [KB5016061] | Script treatment |
|---|---|---|
| 1808 | All needed certificates applied and boot manager updated | Success |
| 1036, 1043, 1044, 1045 | DB, KEK, Option ROM CA and UEFI CA 2023 updates applied | Progress |
| 1799 | Boot manager signed with Windows UEFI CA 2023 installed | Progress |
| 1800 | A restart is required before the update can be installed | Progress, restart likely |
| 1801 | Certificates updated but not yet applied to the device firmware | Progress |
| 1795 | Firmware returned an error for a DB, DBX or KEK update. Windows retries at the next restart | Error. **Blocked** if it occurs twice or more since the last success |
| 1796 | Unexpected error. Windows retries at the next restart | Error |
| 1802 | Update intentionally blocked: the device matches a known firmware issue | **Blocked** |
| 1803 | No PK-signed KEK for this device in the cumulative update | **Blocked** |
| 1032 | Update not applied because of the BitLocker configuration. Microsoft says to suspend BitLocker for two restart cycles | **Blocked** (BitLocker). `-SuspendBitLocker` is allowed |

[Learn-Server] lists 1808, 1801, 1800, 1803 and 1795 with the same meanings.
[Learn-Autopatch] adds that for "Temporarily Paused" devices (event 1802) administrators should
"not deploy certificate updates" and should check for OEM firmware updates.

Treating two 1795 events as Blocked is this script's own policy, not a Microsoft rule. Windows
retries on its own, so repeating the request does not help.

## How the script uses this

* **Assess / Verify** read the values above and classify the device as `UefiNotSupported`,
  `SecureBootDisabled`, `Updated`, `Blocked`, `Error`, `InProgress` or `UpdateRequired`.
  Certificates are detected by name in the raw KEK and DB variables (`Get-SecureBootUEFI`).
* **Deploy** writes 0x5944 and starts the task only after these checks pass:
  * not `Blocked` or `Error` (no override exists);
  * no `AvailableUpdatesPolicy` (unless `-OverridePolicy`);
  * the task exists and is enabled (unless `-EnableUpdateTask`);
  * BitLocker does not protect the OS volume, or `-SuspendBitLocker` / `-Force` is given.

  An existing partially processed request is not rewritten unless `-OverwritePending`.

## BitLocker

[Learn-Client] lists BitLocker recovery prompts, including repeated prompts, among the higher-risk
outcomes on devices with outdated firmware. For event 1032, [KB5016061] tells administrators to
suspend BitLocker for two restart cycles (`Manage-bde -Protectors -Disable %systemdrive%
-RebootCount 2`). `-SuspendBitLocker` uses the equivalent
`Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 2`.

## Not verified against Microsoft documentation

Treat these statements as observations, per Microsoft guidance at the time of writing, and verify
them yourself:

* Some Hyper-V Generation 2 VMs on older hosts logged repeated 1795 errors when writing the KEK.
  Patching and restarting the host, then fully power-cycling the VM, helped in the cases the
  maintainer saw. Check Microsoft release health for the current status.
* Platform-managed virtual firmware (for example cloud VMs with trusted launch) may not allow
  guests to write KEK or DB. Follow the platform vendor's guidance and exclude such VMs from
  Deploy.
