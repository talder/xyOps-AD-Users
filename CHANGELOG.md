# Changelog

All notable changes to the xyOps AD Users Plugin will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-02-22

### Added

#### 18 Tools across 5 categories

**Account Lifecycle (5):**
- **Create User** — Create a new AD user account with full attribute support (name, department, title, company, office, manager, email, address, etc.)
- **Delete User** — Permanently delete user accounts from AD (dry-run by default)
- **Copy User** — Create a new user by copying attributes and group memberships from a template user
- **Rename User** — Change a user's SamAccountName, UPN, DisplayName, GivenName, Surname, or CN (dry-run by default)
- **Bulk Import** — Create multiple users from an array of user data objects (dry-run by default)

**Account State (4):**
- **Enable Account** — Enable one or more disabled user accounts (skips already-enabled)
- **Disable Account** — Disable accounts with optional group membership removal (dry-run by default)
- **Unlock Account** — Unlock locked-out user accounts (skips not-locked)
- **Offboard User** — Full offboarding workflow: disable, remove groups, clear manager, update description with date stamp, move to disabled OU (dry-run by default)

**Password Management (2):**
- **Reset Password** — Reset passwords with cryptographically secure random generation or a specified password, with optional must-change-at-logon
- **Set Password Options** — Configure per-user password policies: never expires, cannot change, must change at logon

**Group Management (2):**
- **Add to Group** — Add one or more users to one or more AD groups (skips existing members)
- **Remove from Group** — Remove users from groups (dry-run by default)

**Attribute Management (5):**
- **Update User** — Update display name, department, title, company, office, email, phone, manager, description, and address fields
- **Set Expiration** — Set or clear account expiration dates (yyyy-MM-dd format)
- **Move User** — Move users between Organizational Units (dry-run by default)
- **Set Profile** — Set home directory, home drive, profile path, and logon script (supports %username% variable)
- **Manage Proxy Addresses** — Add/remove SMTP proxy addresses, set primary SMTP address with automatic demotion of current primary

#### Safety Features
- **Dry-run mode** defaults to true on all destructive operations
- Per-user success/failure tracking with structured audit output
- Multi-target support (comma-separated SamAccountNames)
- Cryptographically secure random password generation using `System.Security.Cryptography.RandomNumberGenerator`

#### Shared Helpers
- `Write-XY`, `Write-XYProgress`, `Write-XYSuccess`, `Write-XYError` — xyOps I/O contract
- `Read-JobFromStdin`, `Get-Param` — Job input handling
- `Assert-ActiveDirectoryModule` — RSAT module check with installation instructions
- `Format-ADValue` — Human-readable value formatting
- `Get-MultipleInputs` — Parse comma/semicolon/newline-separated input
- `Get-DryRunFlag`, `Get-DryRunLabel` — Dry-run mode helpers
- `Resolve-ADUsers` — Batch user resolution with progress tracking
- `New-RandomPassword` — Cryptographic password generator

### Technical Details
- **Script Size**: ~1,820 lines
- **Tools**: 18
- **Functions**: 30+ (helpers + tool functions + entry point)
- **Embedded Script**: ~97K chars in xyops.json
- **Dependencies**: ActiveDirectory PowerShell module (RSAT)
- **PowerShell Version**: 7.0+
- **Exit Codes**: 0 (success), 1 (error)

### Prerequisites
- Windows machine with RSAT ActiveDirectory PowerShell module installed
- Domain-joined machine or connectivity to a domain controller
- Account with Write access to relevant AD objects
- PowerShell 7.0 or later

---

## Version History Summary

| Version | Date | Description |
|---------|------|-------------|
| 1.0.0 | 2026-02-22 | Initial release with 18 tools across 5 categories |

---

For detailed information about features and usage, see [README.md](README.md).
