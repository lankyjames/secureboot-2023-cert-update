# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-27

### Added

- `Update-SecureBootCertificate.ps1` with `Assess`, `Deploy` and `Verify` modes, based on
  Microsoft's documented registry and scheduled-task mechanism (KB5068202).
- Detection of the 2023 KEK and DB certificates and the 2011 third-party CA from UEFI variables.
- Classification into UefiNotSupported, SecureBootDisabled, Updated, Blocked, Error, InProgress and
  UpdateRequired, using servicing registry values and TPM-WMI events (KB5016061).
- Deploy safety checks: no action on Blocked or Error devices; explicit opt-in for Group Policy /
  MDM-managed devices, a disabled update task, and BitLocker-protected OS volumes
  (`-SuspendBitLocker` or `-Force`).
- `-WhatIf` support, before/after logging, optional CSV run log, documented exit codes 0-9.
- Background (with Microsoft citations) and rollout documentation, Pester tests and CI workflow.
