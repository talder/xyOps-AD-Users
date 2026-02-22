<p align="center"><img src="https://raw.githubusercontent.com/talder/xyOps-AD-Users/refs/heads/main/logo.png" height="108" alt="xyOps AD Users Logo"/></p>
<h1 align="center">xyOps AD Users</h1>

# xyOps Active Directory Users Event Plugin

[![Version](https://img.shields.io/badge/version-1.0.0-blue.svg)](https://github.com/xyOps/xyOps-AD-Users)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE.md)
[![PowerShell](https://img.shields.io/badge/PowerShell-7.0+-blue.svg)](https://github.com/PowerShell/PowerShell)
[![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey.svg)]()

A comprehensive **toolset** for Active Directory user account management. Includes **18 dedicated tools** across 5 categories — account lifecycle, account state, password management, group management, and attribute management. Destructive tools default to **dry-run mode** for safety. This is an **event plugin** — use it as a step in an xyOps workflow.

## Disclaimer

**USE AT YOUR OWN RISK.** This software is provided "as is", without warranty of any kind, express or implied. The author and contributors are not responsible for any damages, data loss, or other issues that may arise from the use of this software. Always test in non-production environments first.

---

## Tools (18)

### Account Lifecycle (5)
| Tool | Description |
|------|-------------|
| **Create User** | Create a new AD user account with full attribute support |
| **Delete User** | Permanently delete user accounts (dry-run by default) |
| **Copy User** | Create a new user by copying attributes and groups from a template |
| **Rename User** | Change name, username, UPN, or display name (dry-run by default) |
| **Bulk Import** | Create multiple users from an array of user data (dry-run by default) |

### Account State (4)
| Tool | Description |
|------|-------------|
| **Enable Account** | Enable one or more disabled user accounts |
| **Disable Account** | Disable accounts, optionally remove group memberships (dry-run by default) |
| **Unlock Account** | Unlock one or more locked-out user accounts |
| **Offboard User** | Full offboarding: disable, remove groups, clear manager, move to disabled OU (dry-run by default) |

### Password Management (2)
| Tool | Description |
|------|-------------|
| **Reset Password** | Reset passwords with random generation or a specified password |
| **Set Password Options** | Configure per-user password policies (never expires, cannot change, must change) |

### Group Management (2)
| Tool | Description |
|------|-------------|
| **Add to Group** | Add one or more users to one or more AD groups |
| **Remove from Group** | Remove users from AD groups (dry-run by default) |

### Attribute Management (5)
| Tool | Description |
|------|-------------|
| **Update User** | Update one or more attributes of an existing user |
| **Set Expiration** | Set or clear account expiration date |
| **Move User** | Move users to a different Organizational Unit (dry-run by default) |
| **Set Profile** | Set home directory, profile path, or logon script |
| **Manage Proxy Addresses** | Add, remove, or change primary SMTP proxy addresses |

## Features

### Safety — Dry-Run Mode
All destructive tools default to **dry-run mode** (`dryRun = true`). In dry-run mode, the tool shows exactly what would happen without making any changes. Disable dry-run to execute the actual operation.

Dry-run enabled by default on: Delete User, Rename User, Bulk Import, Disable Account, Offboard User, Remove from Group, Move User.

### Multi-Target Support
Most tools accept comma-separated lists of users, processing each one individually with per-user success/failure tracking.

### Audit Trail
Every action emits structured results including the tool name, success/failure status, and counts — ideal for workflow logging and compliance.

### Secure Password Generation
The Reset Password and Create User tools use a cryptographically secure random password generator (via `System.Security.Cryptography.RandomNumberGenerator`) that ensures each password contains uppercase, lowercase, digits, and special characters.

## Prerequisites

> **Important:** The machine running this plugin must meet the following requirements.

### 1. ActiveDirectory PowerShell Module (RSAT)

**Windows 10/11:**
```powershell
Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
```

**Windows Server:**
```powershell
Install-WindowsFeature RSAT-AD-PowerShell
```

### 2. Domain Connectivity

The machine must be **domain-joined** or have network connectivity to a domain controller.

### 3. Account Permissions

The account under which xyOps runs must have **Write access** to the relevant AD objects.

| Scenario | Required Permission |
|----------|-------------------|
| Create/delete users | Account Operators or delegated OU permissions |
| Enable/disable/unlock | Account Operators or delegated permissions |
| Reset passwords | Account Operators or delegated Reset Password |
| Modify group membership | Group owner or Account Operators |
| Move objects between OUs | Write permission on both source and target OUs |
| Modify user attributes | Write permission on target user objects |

## Installation

1. Clone or download this repository to your xyOps plugins directory
2. The plugin will verify that the ActiveDirectory module is installed on first run
3. If the module is missing, a detailed error message with installation instructions is displayed

## Configuration

The plugin uses a **toolset** architecture — select a tool from the dropdown, and only the relevant parameters for that tool are shown.

### Common Parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `targetUsers` | Text | — | SamAccountName(s) — comma-separated for multiple |
| `dryRun` | Checkbox | `true` | Preview changes without executing (destructive tools only) |

### Tool-Specific Parameters

| Parameter | Tool(s) | Type | Description |
|-----------|---------|------|-------------|
| `firstName` / `lastName` | Create User, Copy User | Text | Name of the new user |
| `samAccountName` | Create User, Copy User | Text | Username (auto-generated if empty) |
| `password` | Create User, Copy User | Text | Password (random if empty) |
| `targetOU` | Create User, Bulk Import, Move User | Text | Target OU distinguished name |
| `enabled` | Create User, Copy User, Bulk Import | Checkbox | Enable account on creation |
| `sourceUser` | Copy User | Text | Template user to copy from |
| `copyGroups` | Copy User | Checkbox | Copy group memberships |
| `newSamAccountName` | Rename User | Text | New username |
| `disabledOU` | Offboard User | Text | OU for offboarded users |
| `offboardNote` | Offboard User | Text | Note added to description |
| `newPassword` | Reset Password | Text | Specific password to set |
| `generateRandom` | Reset Password | Checkbox | Generate random password |
| `passwordLength` | Reset Password | Number | Random password length (8-128) |
| `targetGroups` | Add/Remove from Group | Text | Group name(s) |
| `expirationDate` | Set Expiration | Text | Date in yyyy-MM-dd format |
| `homeDirectory` | Set Profile | Text | UNC path (supports %username%) |
| `profilePath` | Set Profile | Text | Roaming profile UNC path |
| `proxyAddresses` | Manage Proxy Addresses | Text | Email addresses to add/remove |
| `setPrimary` | Manage Proxy Addresses | Text | New primary SMTP address |

---

## Version History

| Version | Date | Description |
|---------|------|-------------|
| 1.0.0 | 2026-02-22 | Initial release with 18 tools |

---

For changelog details, see [CHANGELOG.md](CHANGELOG.md).
