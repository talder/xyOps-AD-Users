#requires -Version 7.0
# Copyright (c) 2026 xyOps. All rights reserved.
<#!
xyOps Active Directory Users Event Plugin v1.0 (PowerShell 7)
A comprehensive collection of Active Directory user management action tools (18 tools):

Account Lifecycle:  Create User, Delete User, Copy User, Rename User, Bulk Import
Account State:      Enable Account, Disable Account, Unlock Account, Offboard User
Password:           Reset Password, Set Password Options
Group Management:   Add to Group, Remove from Group
Attributes:         Update User, Set Expiration, Move User, Set Profile, Manage Proxy Addresses

Safety:
- Destructive tools default to dry-run mode (preview changes without executing)
- Every action emits structured audit data (who, what, when)
- Multi-target support with per-user success/failure tracking

Prerequisites:
- ActiveDirectory PowerShell module (RSAT)
- Domain-joined machine or connectivity to a domain controller
- Account with Write access to target AD objects

I/O contract:
- Read one JSON object from STDIN (job), write progress/messages as JSON lines of the
  form: { "xy": 1, ... } to STDOUT.
- On success, emit: { "xy": 1, "code": 0, "data": <result>, "description": "..." }
- On error, emit:   { "xy": 1, "code": <nonzero>, "description": "..." } and exit 1.

Test locally:
  pwsh -NoProfile -ExecutionPolicy Bypass -File .\adusers.ps1 < job.json
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region xyOps Output Helpers

function Write-XY {
  param([hashtable]$Object)
  $payload = [ordered]@{ xy = 1 }
  foreach ($k in $Object.Keys) { $payload[$k] = $Object[$k] }
  [Console]::Out.WriteLine(($payload | ConvertTo-Json -Depth 20 -Compress))
  [Console]::Out.Flush()
}

function Write-XYProgress {
  param([double]$Value, [string]$Status)
  $o = @{ progress = [math]::Round($Value, 4) }
  if ($Status) { $o.status = $Status }
  Write-XY $o
}

function Write-XYSuccess {
  param($Data, [string]$Description, [array]$Files = @())
  $o = @{ code = 0; data = $Data }
  if ($Description) { $o.description = $Description }
  if ($Files.Count -gt 0) { $o.files = $Files }
  Write-XY $o
}

function Write-XYError {
  param([int]$Code, [string]$Description)
  Write-XY @{ code = $Code; description = $Description }
}

function Read-JobFromStdin {
  $raw = [Console]::In.ReadToEnd()
  if ([string]::IsNullOrWhiteSpace($raw)) { throw 'No job JSON received on STDIN' }
  return $raw | ConvertFrom-Json -ErrorAction Stop
}

function Get-Param {
  param($Params, [string]$Name, $Default = $null)
  if ($Params.PSObject.Properties.Name -contains $Name) { return $Params.$Name }
  return $Default
}

#endregion

#region Module Check

function Assert-ActiveDirectoryModule {
  Write-XYProgress 0.05 'Checking ActiveDirectory module...'

  if (-not (Get-Module -ListAvailable -Name 'ActiveDirectory')) {
    throw @"
ActiveDirectory PowerShell module is not installed.

To install RSAT on Windows 10/11:
  Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0

On Windows Server:
  Install-WindowsFeature RSAT-AD-PowerShell

The machine must be domain-joined or able to reach a domain controller.
The account running xyOps must have Write access to the relevant AD objects.
"@
  }

  Import-Module ActiveDirectory -ErrorAction Stop
  Write-XYProgress 0.08 'ActiveDirectory module loaded'
}

#endregion

#region Shared Helpers

function Format-ADValue {
  param($Value, [string]$PropertyName)

  if ($null -eq $Value) { return '-' }

  if ($Value -is [datetime]) {
    if ($Value.Year -le 1601) { return 'Never' }
    return $Value.ToString('yyyy-MM-dd HH:mm')
  }

  if ($Value -is [bool]) {
    if ($Value) { return 'Yes' } else { return 'No' }
  }

  if ($Value -is [System.Security.Principal.SecurityIdentifier]) {
    return $Value.ToString()
  }

  if ($PropertyName -in @('Manager', 'ManagedBy') -and $Value -is [string] -and $Value -match 'CN=([^,]+)') {
    return $Matches[1]
  }

  if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
    $items = @($Value)
    if ($items.Count -eq 0) { return '-' }
    if ($items.Count -le 3) { return ($items -join ', ') }
    return "$($items[0..2] -join ', ') (+$($items.Count - 3) more)"
  }

  $str = [string]$Value
  if ([string]::IsNullOrWhiteSpace($str)) { return '-' }
  return $str
}

function Get-MultipleInputs {
  param($Value, [int]$MaxItems = 50)
  $items = @()
  if ($null -eq $Value) { return $items }
  if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
    $items = @($Value | ForEach-Object { if ($_ -is [string]) { $_.Trim() } else { [string]$_ } } | Where-Object { $_ -ne '' })
  } else {
    $items = @([string]$Value -split '[,;\n\r]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
  }
  return @($items | Select-Object -First $MaxItems)
}

function Get-DryRunFlag {
  param($Params)
  if ($Params.PSObject.Properties.Name -contains 'dryRun') { return [bool]$Params.dryRun }
  return $true  # Default: dry-run enabled (safe)
}

function Get-DryRunLabel {
  param([bool]$IsDryRun)
  if ($IsDryRun) { return '[DRY-RUN] ' } else { return '' }
}

function Resolve-ADUsers {
  param([array]$Identities, [double]$ProgressStart = 0.15, [double]$ProgressEnd = 0.35)

  $resolved = [System.Collections.Generic.List[object]]::new()
  $idx = 0
  foreach ($identity in $Identities) {
    $idx++
    $pct = $ProgressStart + (($ProgressEnd - $ProgressStart) * $idx / $Identities.Count)
    Write-XYProgress $pct "Resolving user '$identity'..."
    try {
      $user = Get-ADUser -Identity $identity -Properties Name, SamAccountName, Enabled,
        DisplayName, EmailAddress, Department, Title, DistinguishedName,
        LastLogonDate, PasswordLastSet, LockedOut, AccountExpirationDate,
        MemberOf, Description -ErrorAction Stop
      $resolved.Add([PSCustomObject]@{
        User     = $user
        Identity = $identity
        Success  = $true
        Error    = $null
      })
    } catch {
      $resolved.Add([PSCustomObject]@{
        User     = $null
        Identity = $identity
        Success  = $false
        Error    = $_.Exception.Message
      })
    }
  }
  return $resolved
}

function New-RandomPassword {
  param([int]$Length = 16)
  if ($Length -lt 8) { $Length = 8 }
  if ($Length -gt 128) { $Length = 128 }

  $upper   = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
  $lower   = 'abcdefghjkmnpqrstuvwxyz'
  $digits  = '23456789'
  $special = '!@#$%&*-_=+'

  # Ensure at least one of each category
  $password = [System.Text.StringBuilder]::new()
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $bytes = [byte[]]::new(4)

  $getRandomChar = {
    param([string]$Charset)
    $rng.GetBytes($bytes)
    $idx = [System.BitConverter]::ToUInt32($bytes, 0) % $Charset.Length
    return $Charset[$idx]
  }

  [void]$password.Append((& $getRandomChar $upper))
  [void]$password.Append((& $getRandomChar $lower))
  [void]$password.Append((& $getRandomChar $digits))
  [void]$password.Append((& $getRandomChar $special))

  $allChars = $upper + $lower + $digits + $special
  for ($i = 4; $i -lt $Length; $i++) {
    [void]$password.Append((& $getRandomChar $allChars))
  }

  # Shuffle
  $chars = $password.ToString().ToCharArray()
  for ($i = $chars.Length - 1; $i -gt 0; $i--) {
    $rng.GetBytes($bytes)
    $j = [System.BitConverter]::ToUInt32($bytes, 0) % ($i + 1)
    $temp = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $temp
  }

  return [string]::new($chars)
}

function Build-UserSummaryRow {
  param($User, [int]$Index)
  $enabled = Format-ADValue -Value $User.Enabled -PropertyName 'Enabled'
  $lastLogon = Format-ADValue -Value $User.LastLogonDate -PropertyName 'LastLogonDate'
  $dept = if ($User.Department) { $User.Department } else { '-' }
  return @($Index, $User.Name, $User.SamAccountName, $enabled, $dept, $lastLogon)
}

#endregion

#region Account Lifecycle Tools

function Invoke-CreateUser {
  param($Params)

  Write-XYProgress 0.10 'Preparing to create user...'

  $firstName     = (Get-Param $Params 'firstName' '').Trim()
  $lastName      = (Get-Param $Params 'lastName' '').Trim()
  $samAccount    = (Get-Param $Params 'samAccountName' '').Trim()
  $upnSuffix     = (Get-Param $Params 'upnSuffix' '').Trim()
  $password      = (Get-Param $Params 'password' '').Trim()
  $targetOU      = (Get-Param $Params 'targetOU' '').Trim()
  $enableAccount = if ($Params.PSObject.Properties.Name -contains 'enabled') { [bool]$Params.enabled } else { $false }
  $displayName   = (Get-Param $Params 'displayName' '').Trim()
  $department    = (Get-Param $Params 'department' '').Trim()
  $title         = (Get-Param $Params 'title' '').Trim()
  $company       = (Get-Param $Params 'company' '').Trim()
  $office        = (Get-Param $Params 'office' '').Trim()
  $manager       = (Get-Param $Params 'manager' '').Trim()
  $email         = (Get-Param $Params 'email' '').Trim()
  $description   = (Get-Param $Params 'description' '').Trim()
  $phone         = (Get-Param $Params 'phone' '').Trim()
  $streetAddress = (Get-Param $Params 'streetAddress' '').Trim()
  $city          = (Get-Param $Params 'city' '').Trim()
  $state         = (Get-Param $Params 'state' '').Trim()
  $postalCode    = (Get-Param $Params 'postalCode' '').Trim()
  $country       = (Get-Param $Params 'country' '').Trim()
  $changePasswordAtLogon = if ($Params.PSObject.Properties.Name -contains 'changePasswordAtLogon') { [bool]$Params.changePasswordAtLogon } else { $true }

  if (-not $firstName) { throw 'First name is required.' }
  if (-not $lastName) { throw 'Last name is required.' }
  if (-not $samAccount) { $samAccount = ($firstName.Substring(0,1) + $lastName).ToLower() -replace '[^a-z0-9._-]', '' }
  if (-not $password) { $password = New-RandomPassword -Length 16 }
  if (-not $displayName) { $displayName = "$firstName $lastName" }

  # Determine UPN
  if (-not $upnSuffix) {
    $domain = Get-ADDomain -ErrorAction Stop
    $upnSuffix = $domain.DNSRoot
  }
  $upn = "$samAccount@$upnSuffix"
  $name = "$firstName $lastName"

  Write-XYProgress 0.30 'Creating user account...'

  $newUserParams = @{
    Name                  = $name
    GivenName             = $firstName
    Surname               = $lastName
    SamAccountName        = $samAccount
    UserPrincipalName     = $upn
    DisplayName           = $displayName
    AccountPassword       = (ConvertTo-SecureString $password -AsPlainText -Force)
    Enabled               = $enableAccount
    ChangePasswordAtLogon = $changePasswordAtLogon
  }
  if ($targetOU) { $newUserParams.Path = $targetOU }

  New-ADUser @newUserParams -ErrorAction Stop
  Write-XYProgress 0.55 'User account created'

  # Set optional attributes
  Write-XYProgress 0.60 'Setting additional attributes...'
  $setParams = @{}
  if ($department) { $setParams.Department = $department }
  if ($title) { $setParams.Title = $title }
  if ($company) { $setParams.Company = $company }
  if ($office) { $setParams.Office = $office }
  if ($email) { $setParams.EmailAddress = $email }
  if ($description) { $setParams.Description = $description }
  if ($phone) { $setParams.OfficePhone = $phone }
  if ($streetAddress) { $setParams.StreetAddress = $streetAddress }
  if ($city) { $setParams.City = $city }
  if ($state) { $setParams.State = $state }
  if ($postalCode) { $setParams.PostalCode = $postalCode }
  if ($country) { $setParams.Country = $country }

  if ($setParams.Count -gt 0) {
    Set-ADUser -Identity $samAccount @setParams -ErrorAction Stop
  }

  if ($manager) {
    try { Set-ADUser -Identity $samAccount -Manager $manager -ErrorAction Stop } catch {}
  }

  Write-XYProgress 0.80 'Building output...'

  $createdUser = Get-ADUser -Identity $samAccount -Properties * -ErrorAction Stop

  $rows = @(
    @('Name', $createdUser.Name),
    @('Username', $createdUser.SamAccountName),
    @('UPN', $createdUser.UserPrincipalName),
    @('Display Name', $createdUser.DisplayName),
    @('Enabled', $(Format-ADValue -Value $createdUser.Enabled -PropertyName 'Enabled')),
    @('OU', $createdUser.DistinguishedName -replace "^CN=[^,]+,", ""),
    @('Department', $(if ($createdUser.Department) { $createdUser.Department } else { '-' })),
    @('Title', $(if ($createdUser.Title) { $createdUser.Title } else { '-' })),
    @('Email', $(if ($createdUser.EmailAddress) { $createdUser.EmailAddress } else { '-' })),
    @('Password', $(if ($Params.PSObject.Properties.Name -contains 'password' -and $Params.password) { '(set as provided)' } else { $password })),
    @('Must Change Password', $(Format-ADValue -Value $changePasswordAtLogon -PropertyName ''))
  )

  Write-XY @{ table = @{
    title   = "User Created — $($createdUser.Name)"
    header  = @('Property', 'Value')
    rows    = $rows
    caption = "User '$samAccount' created successfully"
  } }

  return [PSCustomObject]@{
    tool = 'Create User'; success = $true
    samAccountName = $samAccount; upn = $upn; name = $name
    enabled = $enableAccount; dn = $createdUser.DistinguishedName
    generatedFiles = @()
  }
}

function Invoke-DeleteUser {
  param($Params)

  $dryRun = Get-DryRunFlag $Params
  $label = Get-DryRunLabel $dryRun
  $targetUsersInput = Get-Param $Params 'targetUsers' ''
  $targets = @(Get-MultipleInputs $targetUsersInput 50)
  if ($targets.Count -eq 0) { throw 'No target user(s) specified.' }

  Write-XYProgress 0.10 "${label}Resolving users..."
  $resolved = Resolve-ADUsers -Identities $targets

  Write-XYProgress 0.40 "${label}Processing deletions..."

  $displayHeaders = @('#', 'Name', 'Username', 'Status', 'Detail')
  $tableRows = @()
  $successCount = 0; $failCount = 0
  $idx = 0

  foreach ($r in $resolved) {
    $idx++
    $pct = 0.40 + (0.45 * $idx / $resolved.Count)
    if (-not $r.Success) {
      $failCount++
      $tableRows += ,@($idx, '-', $r.Identity, 'FAILED', "Not found: $($r.Error)")
      continue
    }

    $user = $r.User
    Write-XYProgress $pct "${label}Processing '$($user.SamAccountName)'..."

    if ($dryRun) {
      $groupCount = if ($user.MemberOf) { @($user.MemberOf).Count } else { 0 }
      $successCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'WOULD DELETE',
        "Enabled: $(Format-ADValue $user.Enabled 'Enabled') | Groups: $groupCount | Last Logon: $(Format-ADValue $user.LastLogonDate 'LastLogonDate')")
    } else {
      try {
        Remove-ADUser -Identity $user.DistinguishedName -Confirm:$false -ErrorAction Stop
        $successCount++
        $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'DELETED', 'Account removed from AD')
      } catch {
        $failCount++
        $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'FAILED', $_.Exception.Message)
      }
    }
  }

  $modeText = if ($dryRun) { 'DRY-RUN — no changes made' } else { "$successCount deleted, $failCount failed" }
  Write-XY @{ table = @{
    title   = "${label}Delete User"
    header  = $displayHeaders
    rows    = $tableRows
    caption = "$modeText"
  } }

  return [PSCustomObject]@{
    tool = 'Delete User'; success = ($failCount -eq 0); dryRun = $dryRun
    totalTargets = $targets.Count; successCount = $successCount; failCount = $failCount
    generatedFiles = @()
  }
}

function Invoke-CopyUser {
  param($Params)

  Write-XYProgress 0.10 'Preparing to copy user...'

  $sourceUser    = (Get-Param $Params 'sourceUser' '').Trim()
  $firstName     = (Get-Param $Params 'firstName' '').Trim()
  $lastName      = (Get-Param $Params 'lastName' '').Trim()
  $samAccount    = (Get-Param $Params 'samAccountName' '').Trim()
  $password      = (Get-Param $Params 'password' '').Trim()
  $enableAccount = if ($Params.PSObject.Properties.Name -contains 'enabled') { [bool]$Params.enabled } else { $false }
  $copyGroups    = if ($Params.PSObject.Properties.Name -contains 'copyGroups') { [bool]$Params.copyGroups } else { $true }

  if (-not $sourceUser) { throw 'Source user (template) is required.' }
  if (-not $firstName) { throw 'First name is required.' }
  if (-not $lastName) { throw 'Last name is required.' }
  if (-not $password) { $password = New-RandomPassword -Length 16 }
  if (-not $samAccount) { $samAccount = ($firstName.Substring(0,1) + $lastName).ToLower() -replace '[^a-z0-9._-]', '' }

  Write-XYProgress 0.20 "Loading template user '$sourceUser'..."
  $template = Get-ADUser -Identity $sourceUser -Properties Department, Title, Company, Office,
    Manager, Description, MemberOf, DistinguishedName, UserPrincipalName,
    StreetAddress, City, State, PostalCode, Country, ScriptPath, HomeDrive,
    HomeDirectory, ProfilePath -ErrorAction Stop

  Write-XYProgress 0.35 'Creating new user from template...'

  $upnDomain = ($template.UserPrincipalName -split '@')[-1]
  $upn = "$samAccount@$upnDomain"
  $name = "$firstName $lastName"
  $displayName = "$firstName $lastName"
  $ou = $template.DistinguishedName -replace '^CN=[^,]+,'

  $newUserParams = @{
    Name              = $name
    GivenName         = $firstName
    Surname           = $lastName
    SamAccountName    = $samAccount
    UserPrincipalName = $upn
    DisplayName       = $displayName
    AccountPassword   = (ConvertTo-SecureString $password -AsPlainText -Force)
    Enabled           = $enableAccount
    Path              = $ou
    ChangePasswordAtLogon = $true
  }

  New-ADUser @newUserParams -ErrorAction Stop
  Write-XYProgress 0.50 'User created, copying attributes...'

  # Copy attributes from template
  $setParams = @{}
  if ($template.Department)    { $setParams.Department    = $template.Department }
  if ($template.Title)         { $setParams.Title         = $template.Title }
  if ($template.Company)       { $setParams.Company       = $template.Company }
  if ($template.Office)        { $setParams.Office        = $template.Office }
  if ($template.Description)   { $setParams.Description   = $template.Description }
  if ($template.StreetAddress) { $setParams.StreetAddress = $template.StreetAddress }
  if ($template.City)          { $setParams.City          = $template.City }
  if ($template.State)         { $setParams.State         = $template.State }
  if ($template.PostalCode)    { $setParams.PostalCode    = $template.PostalCode }
  if ($template.Country)       { $setParams.Country       = $template.Country }
  if ($template.ScriptPath)    { $setParams.ScriptPath    = $template.ScriptPath }

  if ($setParams.Count -gt 0) {
    Set-ADUser -Identity $samAccount @setParams -ErrorAction Stop
  }

  if ($template.Manager) {
    try { Set-ADUser -Identity $samAccount -Manager $template.Manager -ErrorAction Stop } catch {}
  }

  # Copy group memberships
  $groupsCopied = 0
  if ($copyGroups -and $template.MemberOf) {
    Write-XYProgress 0.65 'Copying group memberships...'
    foreach ($groupDN in $template.MemberOf) {
      try {
        Add-ADGroupMember -Identity $groupDN -Members $samAccount -ErrorAction Stop
        $groupsCopied++
      } catch {}
    }
  }

  Write-XYProgress 0.85 'Building output...'

  $copiedAttrs = @($setParams.Keys) + @(if ($template.Manager) { 'Manager' })
  $rows = @(
    @('Template User', "$($template.Name) ($($template.SamAccountName))"),
    @('New User', "$name ($samAccount)"),
    @('UPN', $upn),
    @('OU', $ou),
    @('Enabled', $(Format-ADValue -Value $enableAccount -PropertyName '')),
    @('Attributes Copied', $(if ($copiedAttrs.Count -gt 0) { $copiedAttrs -join ', ' } else { 'None' })),
    @('Groups Copied', "$groupsCopied of $(@($template.MemberOf).Count)"),
    @('Password', $(if ($Params.PSObject.Properties.Name -contains 'password' -and $Params.password) { '(set as provided)' } else { $password }))
  )

  Write-XY @{ table = @{
    title   = "User Copied — $name"
    header  = @('Property', 'Value')
    rows    = $rows
    caption = "User '$samAccount' created from template '$($template.SamAccountName)'"
  } }

  return [PSCustomObject]@{
    tool = 'Copy User'; success = $true
    sourceUser = $template.SamAccountName; newUser = $samAccount
    groupsCopied = $groupsCopied; attributesCopied = $copiedAttrs.Count
    generatedFiles = @()
  }
}

function Invoke-RenameUser {
  param($Params)

  $dryRun = Get-DryRunFlag $Params
  $label = Get-DryRunLabel $dryRun
  $targetUser    = (Get-Param $Params 'targetUser' '').Trim()
  $newSamAccount = (Get-Param $Params 'newSamAccountName' '').Trim()
  $newUPN        = (Get-Param $Params 'newUPN' '').Trim()
  $newDisplayName = (Get-Param $Params 'newDisplayName' '').Trim()
  $newFirstName  = (Get-Param $Params 'newFirstName' '').Trim()
  $newLastName   = (Get-Param $Params 'newLastName' '').Trim()
  $newCN         = (Get-Param $Params 'newCN' '').Trim()

  if (-not $targetUser) { throw 'Target user is required.' }
  if (-not $newSamAccount -and -not $newUPN -and -not $newDisplayName -and -not $newCN -and -not $newFirstName -and -not $newLastName) {
    throw 'At least one new value must be provided (newSamAccountName, newUPN, newDisplayName, newFirstName, newLastName, or newCN).'
  }

  Write-XYProgress 0.15 "${label}Loading user..."
  $user = Get-ADUser -Identity $targetUser -Properties DisplayName, UserPrincipalName,
    GivenName, Surname, SamAccountName -ErrorAction Stop

  Write-XYProgress 0.35 "${label}Preparing rename..."

  $changes = @()

  if ($newSamAccount -and $newSamAccount -ne $user.SamAccountName) {
    $changes += @('SamAccountName', $user.SamAccountName, $newSamAccount)
  }
  if ($newUPN -and $newUPN -ne $user.UserPrincipalName) {
    $changes += @('UPN', $user.UserPrincipalName, $newUPN)
  }
  if ($newDisplayName -and $newDisplayName -ne $user.DisplayName) {
    $changes += @('DisplayName', $(if ($user.DisplayName) { $user.DisplayName } else { '-' }), $newDisplayName)
  }
  if ($newFirstName -and $newFirstName -ne $user.GivenName) {
    $changes += @('GivenName', $(if ($user.GivenName) { $user.GivenName } else { '-' }), $newFirstName)
  }
  if ($newLastName -and $newLastName -ne $user.Surname) {
    $changes += @('Surname', $(if ($user.Surname) { $user.Surname } else { '-' }), $newLastName)
  }
  if ($newCN -and $newCN -ne $user.Name) {
    $changes += @('CN (Name)', $user.Name, $newCN)
  }

  if ($changes.Count -eq 0) {
    throw 'No changes detected — all new values match current values.'
  }

  $displayHeaders = @('Property', 'Current', 'New')
  $tableRows = @()
  for ($i = 0; $i -lt $changes.Count; $i += 3) {
    $tableRows += ,@($changes[$i], $changes[$i+1], $changes[$i+2])
  }

  if (-not $dryRun) {
    Write-XYProgress 0.55 'Applying changes...'

    $setParams = @{}
    if ($newSamAccount -and $newSamAccount -ne $user.SamAccountName) { $setParams.SamAccountName = $newSamAccount }
    if ($newUPN -and $newUPN -ne $user.UserPrincipalName) { $setParams.UserPrincipalName = $newUPN }
    if ($newDisplayName -and $newDisplayName -ne $user.DisplayName) { $setParams.DisplayName = $newDisplayName }
    if ($newFirstName -and $newFirstName -ne $user.GivenName) { $setParams.GivenName = $newFirstName }
    if ($newLastName -and $newLastName -ne $user.Surname) { $setParams.Surname = $newLastName }

    if ($setParams.Count -gt 0) {
      Set-ADUser -Identity $user.DistinguishedName @setParams -ErrorAction Stop
    }

    # CN rename requires Rename-ADObject
    if ($newCN -and $newCN -ne $user.Name) {
      Rename-ADObject -Identity $user.DistinguishedName -NewName $newCN -ErrorAction Stop
    }
  }

  $modeText = if ($dryRun) { 'DRY-RUN — no changes made' } else { "$($tableRows.Count) attribute(s) updated" }
  Write-XY @{ table = @{
    title   = "${label}Rename User — $($user.Name)"
    header  = $displayHeaders
    rows    = $tableRows
    caption = $modeText
  } }

  return [PSCustomObject]@{
    tool = 'Rename User'; success = $true; dryRun = $dryRun
    targetUser = $user.SamAccountName; changesCount = $tableRows.Count
    generatedFiles = @()
  }
}

function Invoke-BulkImport {
  param($Params, $JobInput)

  $dryRun = Get-DryRunFlag $Params
  $label = Get-DryRunLabel $dryRun
  $defaultOU     = (Get-Param $Params 'targetOU' '').Trim()
  $enableByDefault = if ($Params.PSObject.Properties.Name -contains 'enabled') { [bool]$Params.enabled } else { $false }
  $defaultPassword = (Get-Param $Params 'defaultPassword' '').Trim()
  $changePasswordAtLogon = if ($Params.PSObject.Properties.Name -contains 'changePasswordAtLogon') { [bool]$Params.changePasswordAtLogon } else { $true }

  # Get user data from input (workflow previous step) or params
  $usersData = Get-Param $Params 'users' $null
  if (-not $usersData -and $JobInput -and $JobInput.PSObject.Properties.Name -contains 'data') {
    $usersData = $JobInput.data
  }
  if (-not $usersData -or @($usersData).Count -eq 0) {
    throw 'No user data provided. Provide an array of user objects with at least firstName and lastName.'
  }

  $users = @($usersData)
  Write-XYProgress 0.10 "${label}Processing $($users.Count) user(s)..."

  $displayHeaders = @('#', 'Name', 'Username', 'Status', 'Detail')
  $tableRows = @()
  $successCount = 0; $failCount = 0
  $idx = 0

  foreach ($userData in $users) {
    $idx++
    $pct = 0.10 + (0.80 * $idx / $users.Count)
    Write-XYProgress $pct "${label}Processing user $idx of $($users.Count)..."

    try {
      $fn = (Get-Param $userData 'firstName' '').Trim()
      $ln = (Get-Param $userData 'lastName' '').Trim()
      if (-not $fn -or -not $ln) { throw 'firstName and lastName required' }

      $sam = (Get-Param $userData 'samAccountName' '').Trim()
      if (-not $sam) { $sam = ($fn.Substring(0,1) + $ln).ToLower() -replace '[^a-z0-9._-]', '' }
      $pwd = (Get-Param $userData 'password' $defaultPassword).Trim()
      if (-not $pwd) { $pwd = New-RandomPassword -Length 16 }
      $ou = (Get-Param $userData 'targetOU' $defaultOU).Trim()
      $name = "$fn $ln"

      if ($dryRun) {
        $successCount++
        $tableRows += ,@($idx, $name, $sam, 'WOULD CREATE', "OU: $(if ($ou) { $ou } else { '(default)' })")
      } else {
        $upnDomain = (Get-ADDomain).DNSRoot
        $upnVal = (Get-Param $userData 'upn' '').Trim()
        if (-not $upnVal) { $upnVal = "$sam@$upnDomain" }

        $newParams = @{
          Name              = $name
          GivenName         = $fn
          Surname           = $ln
          SamAccountName    = $sam
          UserPrincipalName = $upnVal
          DisplayName       = $name
          AccountPassword   = (ConvertTo-SecureString $pwd -AsPlainText -Force)
          Enabled           = (if ($userData.PSObject.Properties.Name -contains 'enabled') { [bool]$userData.enabled } else { $enableByDefault })
          ChangePasswordAtLogon = $changePasswordAtLogon
        }
        if ($ou) { $newParams.Path = $ou }

        New-ADUser @newParams -ErrorAction Stop

        # Set optional attrs
        $setP = @{}
        $optAttrs = @('department', 'title', 'company', 'office', 'email', 'description', 'phone')
        $adPropMap = @{ 'email' = 'EmailAddress'; 'phone' = 'OfficePhone' }
        foreach ($attr in $optAttrs) {
          $val = (Get-Param $userData $attr '').Trim()
          if ($val) {
            $adProp = if ($adPropMap.ContainsKey($attr)) { $adPropMap[$attr] } else { (Get-Culture).TextInfo.ToTitleCase($attr) }
            $setP[$adProp] = $val
          }
        }
        if ($setP.Count -gt 0) { Set-ADUser -Identity $sam @setP -ErrorAction Stop }

        $mgr = (Get-Param $userData 'manager' '').Trim()
        if ($mgr) { try { Set-ADUser -Identity $sam -Manager $mgr -ErrorAction Stop } catch {} }

        $successCount++
        $tableRows += ,@($idx, $name, $sam, 'CREATED', "OU: $(if ($ou) { $ou } else { '(default)' })")
      }
    } catch {
      $failCount++
      $uname = if ($fn -and $ln) { "$fn $ln" } else { "User $idx" }
      $tableRows += ,@($idx, $uname, $(if ($sam) { $sam } else { '-' }), 'FAILED', $_.Exception.Message)
    }
  }

  $modeText = if ($dryRun) { "DRY-RUN — $successCount would be created, $failCount would fail" } else { "$successCount created, $failCount failed" }
  Write-XY @{ table = @{
    title   = "${label}Bulk Import"
    header  = $displayHeaders
    rows    = $tableRows
    caption = $modeText
  } }

  return [PSCustomObject]@{
    tool = 'Bulk Import'; success = ($failCount -eq 0); dryRun = $dryRun
    totalUsers = $users.Count; successCount = $successCount; failCount = $failCount
    generatedFiles = @()
  }
}

#endregion

#region Account State Tools

function Invoke-EnableAccount {
  param($Params)

  $targetUsersInput = Get-Param $Params 'targetUsers' ''
  $targets = @(Get-MultipleInputs $targetUsersInput 50)
  if ($targets.Count -eq 0) { throw 'No target user(s) specified.' }

  Write-XYProgress 0.10 "Resolving $($targets.Count) user(s)..."
  $resolved = Resolve-ADUsers -Identities $targets

  Write-XYProgress 0.40 'Enabling accounts...'

  $displayHeaders = @('#', 'Name', 'Username', 'Status', 'Detail')
  $tableRows = @()
  $successCount = 0; $failCount = 0; $skippedCount = 0
  $idx = 0

  foreach ($r in $resolved) {
    $idx++
    if (-not $r.Success) {
      $failCount++
      $tableRows += ,@($idx, '-', $r.Identity, 'FAILED', "Not found: $($r.Error)")
      continue
    }

    $user = $r.User
    if ($user.Enabled) {
      $skippedCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'SKIPPED', 'Already enabled')
      continue
    }

    try {
      Enable-ADAccount -Identity $user.DistinguishedName -ErrorAction Stop
      $successCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'ENABLED', 'Account enabled successfully')
    } catch {
      $failCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'FAILED', $_.Exception.Message)
    }
  }

  Write-XY @{ table = @{
    title   = 'Enable Account'
    header  = $displayHeaders
    rows    = $tableRows
    caption = "$successCount enabled, $skippedCount already enabled, $failCount failed"
  } }

  return [PSCustomObject]@{
    tool = 'Enable Account'; success = ($failCount -eq 0)
    totalTargets = $targets.Count; successCount = $successCount
    skippedCount = $skippedCount; failCount = $failCount
    generatedFiles = @()
  }
}

function Invoke-DisableAccount {
  param($Params)

  $dryRun = Get-DryRunFlag $Params
  $label = Get-DryRunLabel $dryRun
  $targetUsersInput = Get-Param $Params 'targetUsers' ''
  $targets = @(Get-MultipleInputs $targetUsersInput 50)
  $removeGroups = if ($Params.PSObject.Properties.Name -contains 'removeGroups') { [bool]$Params.removeGroups } else { $false }

  if ($targets.Count -eq 0) { throw 'No target user(s) specified.' }

  Write-XYProgress 0.10 "${label}Resolving $($targets.Count) user(s)..."
  $resolved = Resolve-ADUsers -Identities $targets

  Write-XYProgress 0.40 "${label}Disabling accounts..."

  $displayHeaders = @('#', 'Name', 'Username', 'Status', 'Detail')
  $tableRows = @()
  $successCount = 0; $failCount = 0; $skippedCount = 0
  $idx = 0

  foreach ($r in $resolved) {
    $idx++
    if (-not $r.Success) {
      $failCount++
      $tableRows += ,@($idx, '-', $r.Identity, 'FAILED', "Not found: $($r.Error)")
      continue
    }

    $user = $r.User
    if (-not $user.Enabled) {
      $skippedCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'SKIPPED', 'Already disabled')
      continue
    }

    if ($dryRun) {
      $groupCount = if ($user.MemberOf) { @($user.MemberOf).Count } else { 0 }
      $detail = "Would disable"
      if ($removeGroups) { $detail += " + remove from $groupCount group(s)" }
      $successCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'WOULD DISABLE', $detail)
    } else {
      try {
        Disable-ADAccount -Identity $user.DistinguishedName -ErrorAction Stop
        $detail = 'Account disabled'

        if ($removeGroups -and $user.MemberOf) {
          $removedCount = 0
          foreach ($groupDN in $user.MemberOf) {
            try {
              Remove-ADGroupMember -Identity $groupDN -Members $user.DistinguishedName -Confirm:$false -ErrorAction Stop
              $removedCount++
            } catch {}
          }
          $detail += " + removed from $removedCount group(s)"
        }

        $successCount++
        $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'DISABLED', $detail)
      } catch {
        $failCount++
        $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'FAILED', $_.Exception.Message)
      }
    }
  }

  $modeText = if ($dryRun) { "DRY-RUN — no changes made" } else { "$successCount disabled, $skippedCount already disabled, $failCount failed" }
  Write-XY @{ table = @{
    title   = "${label}Disable Account"
    header  = $displayHeaders
    rows    = $tableRows
    caption = $modeText
  } }

  return [PSCustomObject]@{
    tool = 'Disable Account'; success = ($failCount -eq 0); dryRun = $dryRun
    totalTargets = $targets.Count; successCount = $successCount
    skippedCount = $skippedCount; failCount = $failCount
    generatedFiles = @()
  }
}

function Invoke-UnlockAccount {
  param($Params)

  $targetUsersInput = Get-Param $Params 'targetUsers' ''
  $targets = @(Get-MultipleInputs $targetUsersInput 50)
  if ($targets.Count -eq 0) { throw 'No target user(s) specified.' }

  Write-XYProgress 0.10 "Resolving $($targets.Count) user(s)..."
  $resolved = Resolve-ADUsers -Identities $targets

  Write-XYProgress 0.40 'Unlocking accounts...'

  $displayHeaders = @('#', 'Name', 'Username', 'Status', 'Detail')
  $tableRows = @()
  $successCount = 0; $failCount = 0; $skippedCount = 0
  $idx = 0

  foreach ($r in $resolved) {
    $idx++
    if (-not $r.Success) {
      $failCount++
      $tableRows += ,@($idx, '-', $r.Identity, 'FAILED', "Not found: $($r.Error)")
      continue
    }

    $user = $r.User
    if (-not $user.LockedOut) {
      $skippedCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'SKIPPED', 'Not locked out')
      continue
    }

    try {
      Unlock-ADAccount -Identity $user.DistinguishedName -ErrorAction Stop
      $successCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'UNLOCKED', 'Account unlocked successfully')
    } catch {
      $failCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'FAILED', $_.Exception.Message)
    }
  }

  Write-XY @{ table = @{
    title   = 'Unlock Account'
    header  = $displayHeaders
    rows    = $tableRows
    caption = "$successCount unlocked, $skippedCount not locked, $failCount failed"
  } }

  return [PSCustomObject]@{
    tool = 'Unlock Account'; success = ($failCount -eq 0)
    totalTargets = $targets.Count; successCount = $successCount
    skippedCount = $skippedCount; failCount = $failCount
    generatedFiles = @()
  }
}

function Invoke-OffboardUser {
  param($Params)

  $dryRun = Get-DryRunFlag $Params
  $label = Get-DryRunLabel $dryRun
  $targetUsersInput = Get-Param $Params 'targetUsers' ''
  $targets = @(Get-MultipleInputs $targetUsersInput 50)
  $disabledOU = (Get-Param $Params 'disabledOU' '').Trim()
  $offboardNote = (Get-Param $Params 'offboardNote' '').Trim()
  $clearManager = if ($Params.PSObject.Properties.Name -contains 'clearManager') { [bool]$Params.clearManager } else { $true }

  if ($targets.Count -eq 0) { throw 'No target user(s) specified.' }

  Write-XYProgress 0.10 "${label}Resolving $($targets.Count) user(s)..."
  $resolved = Resolve-ADUsers -Identities $targets

  Write-XYProgress 0.35 "${label}Processing offboarding..."

  $displayHeaders = @('#', 'Name', 'Username', 'Status', 'Actions')
  $tableRows = @()
  $successCount = 0; $failCount = 0
  $idx = 0

  $dateStamp = (Get-Date).ToString('yyyy-MM-dd')
  $descSuffix = if ($offboardNote) { "Offboarded $dateStamp - $offboardNote" } else { "Offboarded $dateStamp" }

  foreach ($r in $resolved) {
    $idx++
    $pct = 0.35 + (0.50 * $idx / $resolved.Count)
    if (-not $r.Success) {
      $failCount++
      $tableRows += ,@($idx, '-', $r.Identity, 'FAILED', "Not found: $($r.Error)")
      continue
    }

    $user = $r.User
    Write-XYProgress $pct "${label}Offboarding '$($user.SamAccountName)'..."
    $actions = [System.Collections.Generic.List[string]]::new()

    if ($dryRun) {
      if ($user.Enabled) { $actions.Add('Would disable') } else { $actions.Add('Already disabled') }
      $groupCount = if ($user.MemberOf) { @($user.MemberOf).Count } else { 0 }
      if ($groupCount -gt 0) { $actions.Add("Would remove from $groupCount group(s)") }
      if ($clearManager) { $actions.Add('Would clear manager') }
      if ($disabledOU) { $actions.Add("Would move to $disabledOU") }
      $actions.Add("Would set description: $descSuffix")
      $successCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'WOULD OFFBOARD', ($actions -join ' | '))
    } else {
      try {
        # 1. Disable
        if ($user.Enabled) {
          Disable-ADAccount -Identity $user.DistinguishedName -ErrorAction Stop
          $actions.Add('Disabled')
        } else {
          $actions.Add('Already disabled')
        }

        # 2. Remove from all groups (except Domain Users)
        if ($user.MemberOf) {
          $removedCount = 0
          foreach ($groupDN in $user.MemberOf) {
            try {
              Remove-ADGroupMember -Identity $groupDN -Members $user.DistinguishedName -Confirm:$false -ErrorAction Stop
              $removedCount++
            } catch {}
          }
          $actions.Add("Removed from $removedCount group(s)")
        }

        # 3. Clear manager
        if ($clearManager) {
          try {
            Set-ADUser -Identity $user.DistinguishedName -Clear Manager -ErrorAction Stop
            $actions.Add('Manager cleared')
          } catch {}
        }

        # 4. Set description
        $currentDesc = if ($user.Description) { $user.Description } else { '' }
        $newDesc = if ($currentDesc) { "$currentDesc | $descSuffix" } else { $descSuffix }
        Set-ADUser -Identity $user.DistinguishedName -Description $newDesc -ErrorAction Stop
        $actions.Add('Description updated')

        # 5. Move to disabled OU
        if ($disabledOU) {
          Move-ADObject -Identity $user.DistinguishedName -TargetPath $disabledOU -ErrorAction Stop
          $actions.Add("Moved to $disabledOU")
        }

        $successCount++
        $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'OFFBOARDED', ($actions -join ' | '))
      } catch {
        $failCount++
        $partialActions = if ($actions.Count -gt 0) { "Partial: $($actions -join ', ') | " } else { '' }
        $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'FAILED', "${partialActions}Error: $($_.Exception.Message)")
      }
    }
  }

  $modeText = if ($dryRun) { 'DRY-RUN — no changes made' } else { "$successCount offboarded, $failCount failed" }
  Write-XY @{ table = @{
    title   = "${label}Offboard User"
    header  = $displayHeaders
    rows    = $tableRows
    caption = $modeText
  } }

  return [PSCustomObject]@{
    tool = 'Offboard User'; success = ($failCount -eq 0); dryRun = $dryRun
    totalTargets = $targets.Count; successCount = $successCount; failCount = $failCount
    generatedFiles = @()
  }
}

#endregion

#region Password Management Tools

function Invoke-ResetPassword {
  param($Params)

  $targetUsersInput = Get-Param $Params 'targetUsers' ''
  $targets = @(Get-MultipleInputs $targetUsersInput 50)
  $newPassword = (Get-Param $Params 'newPassword' '').Trim()
  $generateRandom = if ($Params.PSObject.Properties.Name -contains 'generateRandom') { [bool]$Params.generateRandom } else { $false }
  $passwordLength = [Math]::Max(8, [Math]::Min(128, [int](Get-Param $Params 'passwordLength' '16')))
  $mustChangeAtLogon = if ($Params.PSObject.Properties.Name -contains 'mustChangeAtLogon') { [bool]$Params.mustChangeAtLogon } else { $true }

  if ($targets.Count -eq 0) { throw 'No target user(s) specified.' }
  if (-not $newPassword -and -not $generateRandom) { $generateRandom = $true }

  Write-XYProgress 0.10 "Resolving $($targets.Count) user(s)..."
  $resolved = Resolve-ADUsers -Identities $targets

  Write-XYProgress 0.40 'Resetting passwords...'

  $displayHeaders = @('#', 'Name', 'Username', 'Status', 'Password', 'Must Change')
  $tableRows = @()
  $successCount = 0; $failCount = 0
  $idx = 0

  foreach ($r in $resolved) {
    $idx++
    if (-not $r.Success) {
      $failCount++
      $tableRows += ,@($idx, '-', $r.Identity, 'FAILED', '-', '-')
      continue
    }

    $user = $r.User
    $pwd = if ($generateRandom) { New-RandomPassword -Length $passwordLength } else { $newPassword }

    try {
      Set-ADAccountPassword -Identity $user.DistinguishedName -Reset `
        -NewPassword (ConvertTo-SecureString $pwd -AsPlainText -Force) -ErrorAction Stop

      if ($mustChangeAtLogon) {
        Set-ADUser -Identity $user.DistinguishedName -ChangePasswordAtLogon $true -ErrorAction Stop
      }

      $pwdDisplay = if ($generateRandom) { $pwd } else { '(as provided)' }
      $successCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'RESET', $pwdDisplay, $(if ($mustChangeAtLogon) { 'Yes' } else { 'No' }))
    } catch {
      $failCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'FAILED', $_.Exception.Message, '-')
    }
  }

  Write-XY @{ table = @{
    title   = 'Reset Password'
    header  = $displayHeaders
    rows    = $tableRows
    caption = "$successCount reset, $failCount failed"
  } }

  return [PSCustomObject]@{
    tool = 'Reset Password'; success = ($failCount -eq 0)
    totalTargets = $targets.Count; successCount = $successCount; failCount = $failCount
    generatedFiles = @()
  }
}

function Invoke-SetPasswordOptions {
  param($Params)

  $targetUsersInput = Get-Param $Params 'targetUsers' ''
  $targets = @(Get-MultipleInputs $targetUsersInput 50)
  if ($targets.Count -eq 0) { throw 'No target user(s) specified.' }

  $hasNeverExpires = $Params.PSObject.Properties.Name -contains 'passwordNeverExpires'
  $hasCannotChange = $Params.PSObject.Properties.Name -contains 'cannotChangePassword'
  $hasMustChange   = $Params.PSObject.Properties.Name -contains 'mustChangePassword'

  if (-not $hasNeverExpires -and -not $hasCannotChange -and -not $hasMustChange) {
    throw 'At least one password option must be specified (passwordNeverExpires, cannotChangePassword, mustChangePassword).'
  }

  Write-XYProgress 0.10 "Resolving $($targets.Count) user(s)..."
  $resolved = Resolve-ADUsers -Identities $targets

  Write-XYProgress 0.40 'Setting password options...'

  $displayHeaders = @('#', 'Name', 'Username', 'Status', 'Changes')
  $tableRows = @()
  $successCount = 0; $failCount = 0
  $idx = 0

  foreach ($r in $resolved) {
    $idx++
    if (-not $r.Success) {
      $failCount++
      $tableRows += ,@($idx, '-', $r.Identity, 'FAILED', "Not found: $($r.Error)")
      continue
    }

    $user = $r.User
    $changes = @()

    try {
      if ($hasNeverExpires) {
        $val = [bool]$Params.passwordNeverExpires
        Set-ADUser -Identity $user.DistinguishedName -PasswordNeverExpires $val -ErrorAction Stop
        $changes += "PasswordNeverExpires=$val"
      }
      if ($hasCannotChange) {
        $val = [bool]$Params.cannotChangePassword
        Set-ADUser -Identity $user.DistinguishedName -CannotChangePassword $val -ErrorAction Stop
        $changes += "CannotChangePassword=$val"
      }
      if ($hasMustChange) {
        $val = [bool]$Params.mustChangePassword
        Set-ADUser -Identity $user.DistinguishedName -ChangePasswordAtLogon $val -ErrorAction Stop
        $changes += "ChangePasswordAtLogon=$val"
      }

      $successCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'UPDATED', ($changes -join ' | '))
    } catch {
      $failCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'FAILED', $_.Exception.Message)
    }
  }

  Write-XY @{ table = @{
    title   = 'Set Password Options'
    header  = $displayHeaders
    rows    = $tableRows
    caption = "$successCount updated, $failCount failed"
  } }

  return [PSCustomObject]@{
    tool = 'Set Password Options'; success = ($failCount -eq 0)
    totalTargets = $targets.Count; successCount = $successCount; failCount = $failCount
    generatedFiles = @()
  }
}

#endregion

#region Group Management Tools

function Invoke-AddToGroup {
  param($Params)

  $targetUsersInput  = Get-Param $Params 'targetUsers' ''
  $targetGroupsInput = Get-Param $Params 'targetGroups' ''
  $users  = @(Get-MultipleInputs $targetUsersInput 50)
  $groups = @(Get-MultipleInputs $targetGroupsInput 50)

  if ($users.Count -eq 0) { throw 'No target user(s) specified.' }
  if ($groups.Count -eq 0) { throw 'No target group(s) specified.' }

  Write-XYProgress 0.10 "Adding $($users.Count) user(s) to $($groups.Count) group(s)..."

  $displayHeaders = @('#', 'User', 'Group', 'Status', 'Detail')
  $tableRows = @()
  $successCount = 0; $failCount = 0; $skippedCount = 0
  $idx = 0

  foreach ($userIdentity in $users) {
    foreach ($groupIdentity in $groups) {
      $idx++
      $pct = 0.10 + (0.80 * $idx / ($users.Count * $groups.Count))
      Write-XYProgress $pct "Adding '$userIdentity' to '$groupIdentity'..."

      try {
        # Check if already a member
        $groupObj = Get-ADGroup -Identity $groupIdentity -Properties Members -ErrorAction Stop
        $userObj = Get-ADUser -Identity $userIdentity -ErrorAction Stop
        $isMember = $groupObj.Members -contains $userObj.DistinguishedName

        if ($isMember) {
          $skippedCount++
          $tableRows += ,@($idx, $userObj.SamAccountName, $groupObj.Name, 'SKIPPED', 'Already a member')
        } else {
          Add-ADGroupMember -Identity $groupObj -Members $userObj -ErrorAction Stop
          $successCount++
          $tableRows += ,@($idx, $userObj.SamAccountName, $groupObj.Name, 'ADDED', 'Successfully added')
        }
      } catch {
        $failCount++
        $tableRows += ,@($idx, $userIdentity, $groupIdentity, 'FAILED', $_.Exception.Message)
      }
    }
  }

  Write-XY @{ table = @{
    title   = 'Add to Group'
    header  = $displayHeaders
    rows    = $tableRows
    caption = "$successCount added, $skippedCount already members, $failCount failed"
  } }

  return [PSCustomObject]@{
    tool = 'Add to Group'; success = ($failCount -eq 0)
    totalOperations = $idx; successCount = $successCount
    skippedCount = $skippedCount; failCount = $failCount
    generatedFiles = @()
  }
}

function Invoke-RemoveFromGroup {
  param($Params)

  $dryRun = Get-DryRunFlag $Params
  $label = Get-DryRunLabel $dryRun
  $targetUsersInput  = Get-Param $Params 'targetUsers' ''
  $targetGroupsInput = Get-Param $Params 'targetGroups' ''
  $users  = @(Get-MultipleInputs $targetUsersInput 50)
  $groups = @(Get-MultipleInputs $targetGroupsInput 50)

  if ($users.Count -eq 0) { throw 'No target user(s) specified.' }
  if ($groups.Count -eq 0) { throw 'No target group(s) specified.' }

  Write-XYProgress 0.10 "${label}Removing $($users.Count) user(s) from $($groups.Count) group(s)..."

  $displayHeaders = @('#', 'User', 'Group', 'Status', 'Detail')
  $tableRows = @()
  $successCount = 0; $failCount = 0; $skippedCount = 0
  $idx = 0

  foreach ($userIdentity in $users) {
    foreach ($groupIdentity in $groups) {
      $idx++
      $pct = 0.10 + (0.80 * $idx / ($users.Count * $groups.Count))
      Write-XYProgress $pct "${label}Processing '$userIdentity' from '$groupIdentity'..."

      try {
        $groupObj = Get-ADGroup -Identity $groupIdentity -Properties Members -ErrorAction Stop
        $userObj = Get-ADUser -Identity $userIdentity -ErrorAction Stop
        $isMember = $groupObj.Members -contains $userObj.DistinguishedName

        if (-not $isMember) {
          $skippedCount++
          $tableRows += ,@($idx, $userObj.SamAccountName, $groupObj.Name, 'SKIPPED', 'Not a member')
        } elseif ($dryRun) {
          $successCount++
          $tableRows += ,@($idx, $userObj.SamAccountName, $groupObj.Name, 'WOULD REMOVE', 'Currently a member')
        } else {
          Remove-ADGroupMember -Identity $groupObj -Members $userObj -Confirm:$false -ErrorAction Stop
          $successCount++
          $tableRows += ,@($idx, $userObj.SamAccountName, $groupObj.Name, 'REMOVED', 'Successfully removed')
        }
      } catch {
        $failCount++
        $tableRows += ,@($idx, $userIdentity, $groupIdentity, 'FAILED', $_.Exception.Message)
      }
    }
  }

  $modeText = if ($dryRun) { 'DRY-RUN — no changes made' } else { "$successCount removed, $skippedCount not members, $failCount failed" }
  Write-XY @{ table = @{
    title   = "${label}Remove from Group"
    header  = $displayHeaders
    rows    = $tableRows
    caption = $modeText
  } }

  return [PSCustomObject]@{
    tool = 'Remove from Group'; success = ($failCount -eq 0); dryRun = $dryRun
    totalOperations = $idx; successCount = $successCount
    skippedCount = $skippedCount; failCount = $failCount
    generatedFiles = @()
  }
}

#endregion

#region Attribute Management Tools

function Invoke-UpdateUser {
  param($Params)

  $targetUser = (Get-Param $Params 'targetUser' '').Trim()
  if (-not $targetUser) { throw 'Target user is required.' }

  Write-XYProgress 0.15 "Loading user '$targetUser'..."
  $user = Get-ADUser -Identity $targetUser -Properties DisplayName, Title, Department, Company,
    Office, Manager, EmailAddress, OfficePhone, Description, StreetAddress,
    City, State, PostalCode, Country -ErrorAction Stop

  Write-XYProgress 0.35 'Preparing attribute changes...'

  $attrMap = @{
    'displayName'   = @{ ADProp = 'DisplayName';   Current = $user.DisplayName }
    'title'         = @{ ADProp = 'Title';          Current = $user.Title }
    'department'    = @{ ADProp = 'Department';     Current = $user.Department }
    'company'       = @{ ADProp = 'Company';        Current = $user.Company }
    'office'        = @{ ADProp = 'Office';         Current = $user.Office }
    'email'         = @{ ADProp = 'EmailAddress';   Current = $user.EmailAddress }
    'phone'         = @{ ADProp = 'OfficePhone';    Current = $user.OfficePhone }
    'description'   = @{ ADProp = 'Description';    Current = $user.Description }
    'streetAddress' = @{ ADProp = 'StreetAddress';  Current = $user.StreetAddress }
    'city'          = @{ ADProp = 'City';           Current = $user.City }
    'state'         = @{ ADProp = 'State';          Current = $user.State }
    'postalCode'    = @{ ADProp = 'PostalCode';     Current = $user.PostalCode }
    'country'       = @{ ADProp = 'Country';        Current = $user.Country }
  }

  $setParams = @{}
  $changes = @()
  $manager = (Get-Param $Params 'manager' '').Trim()
  $clearManager = if ($Params.PSObject.Properties.Name -contains 'clearManager') { [bool]$Params.clearManager } else { $false }

  foreach ($key in $attrMap.Keys) {
    if ($Params.PSObject.Properties.Name -contains $key) {
      $newVal = ([string](Get-Param $Params $key '')).Trim()
      if (-not $newVal) { continue }
      $current = if ($attrMap[$key].Current) { $attrMap[$key].Current } else { '-' }
      if ($newVal -ne $current) {
        $setParams[$attrMap[$key].ADProp] = $newVal
        $changes += ,@($attrMap[$key].ADProp, $current, $newVal)
      }
    }
  }

  if ($manager) {
    $currentManager = Format-ADValue -Value $user.Manager -PropertyName 'Manager'
    $changes += ,@('Manager', $currentManager, $manager)
  }
  if ($clearManager -and $user.Manager) {
    $currentManager = Format-ADValue -Value $user.Manager -PropertyName 'Manager'
    $changes += ,@('Manager', $currentManager, '(cleared)')
  }

  if ($changes.Count -eq 0 -and -not $manager -and -not $clearManager) {
    throw 'No attribute changes specified or all values match current values.'
  }

  Write-XYProgress 0.55 'Applying changes...'

  if ($setParams.Count -gt 0) {
    Set-ADUser -Identity $user.DistinguishedName @setParams -ErrorAction Stop
  }
  if ($manager) {
    Set-ADUser -Identity $user.DistinguishedName -Manager $manager -ErrorAction Stop
  }
  if ($clearManager -and $user.Manager) {
    Set-ADUser -Identity $user.DistinguishedName -Clear Manager -ErrorAction Stop
  }

  Write-XYProgress 0.80 'Building output...'

  $displayHeaders = @('Attribute', 'Previous', 'New')
  $tableRows = @()
  foreach ($c in $changes) {
    $tableRows += ,@($c[0], $c[1], $c[2])
  }

  Write-XY @{ table = @{
    title   = "Update User — $($user.Name)"
    header  = $displayHeaders
    rows    = $tableRows
    caption = "$($changes.Count) attribute(s) updated for '$($user.SamAccountName)'"
  } }

  return [PSCustomObject]@{
    tool = 'Update User'; success = $true
    targetUser = $user.SamAccountName; changesCount = $changes.Count
    generatedFiles = @()
  }
}

function Invoke-SetExpiration {
  param($Params)

  $targetUsersInput = Get-Param $Params 'targetUsers' ''
  $targets = @(Get-MultipleInputs $targetUsersInput 50)
  $expirationDate = (Get-Param $Params 'expirationDate' '').Trim()
  $clearExpiration = if ($Params.PSObject.Properties.Name -contains 'clearExpiration') { [bool]$Params.clearExpiration } else { $false }

  if ($targets.Count -eq 0) { throw 'No target user(s) specified.' }
  if (-not $expirationDate -and -not $clearExpiration) { throw 'Provide an expiration date or set clearExpiration to true.' }

  $parsedDate = $null
  if ($expirationDate -and -not $clearExpiration) {
    # Handle multiple date formats: epoch (seconds), ISO 8601, yyyy-MM-dd, or general
    $parsedDate = $null
    $raw = [string]$expirationDate
    if ($raw -match '^\d{10,13}$') {
      # Epoch seconds (10 digits) or milliseconds (13 digits)
      $epoch = [double]$raw
      if ($epoch -gt 9999999999) { $epoch = $epoch / 1000 }
      $parsedDate = ([System.DateTimeOffset]::FromUnixTimeSeconds([long]$epoch)).DateTime
    } else {
      # Try common formats: yyyy-MM-dd, ISO 8601, then general parse
      $formats = @('yyyy-MM-dd', 'yyyy/MM/dd', 'MM/dd/yyyy', 'dd-MM-yyyy', 'yyyy-MM-ddTHH:mm:ss', 'yyyy-MM-ddTHH:mm:ssZ')
      foreach ($fmt in $formats) {
        try {
          $parsedDate = [datetime]::ParseExact($raw, $fmt, [System.Globalization.CultureInfo]::InvariantCulture)
          break
        } catch { }
      }
      if (-not $parsedDate) {
        # Last resort: general DateTime parse
        try { $parsedDate = [datetime]::Parse($raw, [System.Globalization.CultureInfo]::InvariantCulture) }
        catch { throw "Invalid date format: '$raw'. Use yyyy-MM-dd or select a date from the picker." }
      }
    }
  }

  Write-XYProgress 0.10 "Resolving $($targets.Count) user(s)..."
  $resolved = Resolve-ADUsers -Identities $targets

  Write-XYProgress 0.40 'Setting account expiration...'

  $displayHeaders = @('#', 'Name', 'Username', 'Status', 'Expiration')
  $tableRows = @()
  $successCount = 0; $failCount = 0
  $idx = 0

  foreach ($r in $resolved) {
    $idx++
    if (-not $r.Success) {
      $failCount++
      $tableRows += ,@($idx, '-', $r.Identity, 'FAILED', "Not found: $($r.Error)")
      continue
    }

    $user = $r.User
    try {
      if ($clearExpiration) {
        Clear-ADAccountExpiration -Identity $user.DistinguishedName -ErrorAction Stop
        $successCount++
        $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'CLEARED', 'No expiration')
      } else {
        Set-ADAccountExpiration -Identity $user.DistinguishedName -DateTime $parsedDate -ErrorAction Stop
        $successCount++
        $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'SET', $parsedDate.ToString('yyyy-MM-dd'))
      }
    } catch {
      $failCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'FAILED', $_.Exception.Message)
    }
  }

  $actionText = if ($clearExpiration) { 'cleared' } else { "set to $($parsedDate.ToString('yyyy-MM-dd'))" }
  Write-XY @{ table = @{
    title   = 'Set Expiration'
    header  = $displayHeaders
    rows    = $tableRows
    caption = "$successCount $actionText, $failCount failed"
  } }

  return [PSCustomObject]@{
    tool = 'Set Expiration'; success = ($failCount -eq 0)
    totalTargets = $targets.Count; successCount = $successCount; failCount = $failCount
    generatedFiles = @()
  }
}

function Invoke-MoveUser {
  param($Params)

  $dryRun = Get-DryRunFlag $Params
  $label = Get-DryRunLabel $dryRun
  $targetUsersInput = Get-Param $Params 'targetUsers' ''
  $targets = @(Get-MultipleInputs $targetUsersInput 50)
  $targetOU = (Get-Param $Params 'targetOU' '').Trim()

  if ($targets.Count -eq 0) { throw 'No target user(s) specified.' }
  if (-not $targetOU) { throw 'Target OU is required. Provide a Distinguished Name (e.g., OU=Users,DC=contoso,DC=com).' }

  Write-XYProgress 0.10 "${label}Resolving $($targets.Count) user(s)..."
  $resolved = Resolve-ADUsers -Identities $targets

  Write-XYProgress 0.40 "${label}Moving users..."

  $displayHeaders = @('#', 'Name', 'Username', 'Status', 'From OU', 'To OU')
  $tableRows = @()
  $successCount = 0; $failCount = 0
  $idx = 0

  foreach ($r in $resolved) {
    $idx++
    if (-not $r.Success) {
      $failCount++
      $tableRows += ,@($idx, '-', $r.Identity, 'FAILED', '-', $_.Exception.Message)
      continue
    }

    $user = $r.User
    $currentOU = $user.DistinguishedName -replace '^CN=[^,]+,'

    if ($dryRun) {
      $successCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'WOULD MOVE', $currentOU, $targetOU)
    } else {
      try {
        Move-ADObject -Identity $user.DistinguishedName -TargetPath $targetOU -ErrorAction Stop
        $successCount++
        $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'MOVED', $currentOU, $targetOU)
      } catch {
        $failCount++
        $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'FAILED', $currentOU, $_.Exception.Message)
      }
    }
  }

  $modeText = if ($dryRun) { 'DRY-RUN — no changes made' } else { "$successCount moved, $failCount failed" }
  Write-XY @{ table = @{
    title   = "${label}Move User"
    header  = $displayHeaders
    rows    = $tableRows
    caption = $modeText
  } }

  return [PSCustomObject]@{
    tool = 'Move User'; success = ($failCount -eq 0); dryRun = $dryRun
    totalTargets = $targets.Count; successCount = $successCount; failCount = $failCount
    generatedFiles = @()
  }
}

function Invoke-SetProfile {
  param($Params)

  $targetUsersInput = Get-Param $Params 'targetUsers' ''
  $targets = @(Get-MultipleInputs $targetUsersInput 50)
  if ($targets.Count -eq 0) { throw 'No target user(s) specified.' }

  $homeDirectory = (Get-Param $Params 'homeDirectory' '').Trim()
  $homeDrive     = (Get-Param $Params 'homeDrive' '').Trim()
  $profilePath   = (Get-Param $Params 'profilePath' '').Trim()
  $logonScript   = (Get-Param $Params 'logonScript' '').Trim()
  $clearHome     = if ($Params.PSObject.Properties.Name -contains 'clearHomeDirectory') { [bool]$Params.clearHomeDirectory } else { $false }
  $clearProfile  = if ($Params.PSObject.Properties.Name -contains 'clearProfilePath') { [bool]$Params.clearProfilePath } else { $false }
  $clearScript   = if ($Params.PSObject.Properties.Name -contains 'clearLogonScript') { [bool]$Params.clearLogonScript } else { $false }

  if (-not $homeDirectory -and -not $profilePath -and -not $logonScript -and
      -not $clearHome -and -not $clearProfile -and -not $clearScript) {
    throw 'At least one profile setting must be specified.'
  }

  Write-XYProgress 0.10 "Resolving $($targets.Count) user(s)..."
  $resolved = Resolve-ADUsers -Identities $targets -ProgressStart 0.10 -ProgressEnd 0.30

  Write-XYProgress 0.35 'Setting profile attributes...'

  $displayHeaders = @('#', 'Name', 'Username', 'Status', 'Changes')
  $tableRows = @()
  $successCount = 0; $failCount = 0
  $idx = 0

  foreach ($r in $resolved) {
    $idx++
    if (-not $r.Success) {
      $failCount++
      $tableRows += ,@($idx, '-', $r.Identity, 'FAILED', "Not found: $($r.Error)")
      continue
    }

    $user = $r.User
    $changes = @()
    $clearAttrs = @()

    try {
      # Fetch current profile properties
      $profileUser = Get-ADUser -Identity $user.DistinguishedName -Properties HomeDirectory, HomeDrive, ProfilePath, ScriptPath -ErrorAction Stop

      $setParams = @{}

      # Home directory (supports %username% variable)
      if ($homeDirectory) {
        $expandedHome = $homeDirectory -replace '%username%', $user.SamAccountName
        $setParams.HomeDirectory = $expandedHome
        $changes += "HomeDir=$expandedHome"
      }
      if ($homeDrive) {
        $setParams.HomeDrive = $homeDrive.ToUpper()
        $changes += "HomeDrive=$($homeDrive.ToUpper())"
      }
      if ($profilePath) {
        $expandedProfile = $profilePath -replace '%username%', $user.SamAccountName
        $setParams.ProfilePath = $expandedProfile
        $changes += "ProfilePath=$expandedProfile"
      }
      if ($logonScript) {
        $setParams.ScriptPath = $logonScript
        $changes += "LogonScript=$logonScript"
      }

      if ($clearHome) { $clearAttrs += 'HomeDirectory'; $clearAttrs += 'HomeDrive'; $changes += 'HomeDir=cleared' }
      if ($clearProfile) { $clearAttrs += 'ProfilePath'; $changes += 'ProfilePath=cleared' }
      if ($clearScript) { $clearAttrs += 'ScriptPath'; $changes += 'LogonScript=cleared' }

      if ($setParams.Count -gt 0) {
        Set-ADUser -Identity $user.DistinguishedName @setParams -ErrorAction Stop
      }
      if ($clearAttrs.Count -gt 0) {
        Set-ADUser -Identity $user.DistinguishedName -Clear $clearAttrs -ErrorAction Stop
      }

      $successCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'UPDATED', ($changes -join ' | '))
    } catch {
      $failCount++
      $tableRows += ,@($idx, $user.Name, $user.SamAccountName, 'FAILED', $_.Exception.Message)
    }
  }

  Write-XY @{ table = @{
    title   = 'Set Profile'
    header  = $displayHeaders
    rows    = $tableRows
    caption = "$successCount updated, $failCount failed"
  } }

  return [PSCustomObject]@{
    tool = 'Set Profile'; success = ($failCount -eq 0)
    totalTargets = $targets.Count; successCount = $successCount; failCount = $failCount
    generatedFiles = @()
  }
}

function Invoke-ManageProxyAddresses {
  param($Params)

  $targetUser = (Get-Param $Params 'targetUser' '').Trim()
  if (-not $targetUser) { throw 'Target user is required.' }

  $action = (Get-Param $Params 'proxyAction' 'add').ToLower()
  $addressesInput = Get-Param $Params 'proxyAddresses' ''
  $addresses = @(Get-MultipleInputs $addressesInput 50)
  $setPrimary = (Get-Param $Params 'setPrimary' '').Trim()

  if ($addresses.Count -eq 0 -and -not $setPrimary) { throw 'No proxy addresses specified.' }

  Write-XYProgress 0.15 "Loading user '$targetUser'..."
  $user = Get-ADUser -Identity $targetUser -Properties proxyAddresses -ErrorAction Stop

  $currentProxies = @()
  if ($user.proxyAddresses) { $currentProxies = @($user.proxyAddresses) }

  Write-XYProgress 0.35 "Managing proxy addresses ($action)..."

  $changes = @()
  $displayHeaders = @('#', 'Action', 'Address', 'Status')
  $tableRows = @()
  $idx = 0

  if ($action -eq 'add') {
    foreach ($addr in $addresses) {
      $idx++
      # Prefix with smtp: if not already prefixed
      if ($addr -notmatch '^(smtp|SMTP|SIP|sip|X500|x500):') {
        $addr = "smtp:$addr"
      }
      if ($currentProxies -contains $addr) {
        $tableRows += ,@($idx, 'ADD', $addr, 'SKIPPED — already exists')
      } else {
        Set-ADUser -Identity $user.DistinguishedName -Add @{ proxyAddresses = $addr } -ErrorAction Stop
        $tableRows += ,@($idx, 'ADD', $addr, 'Added')
        $changes += "Added: $addr"
      }
    }
  } elseif ($action -eq 'remove') {
    foreach ($addr in $addresses) {
      $idx++
      # Try to find matching address
      $found = $currentProxies | Where-Object { $_ -like "*$addr*" } | Select-Object -First 1
      if ($found) {
        Set-ADUser -Identity $user.DistinguishedName -Remove @{ proxyAddresses = $found } -ErrorAction Stop
        $tableRows += ,@($idx, 'REMOVE', $found, 'Removed')
        $changes += "Removed: $found"
      } else {
        $tableRows += ,@($idx, 'REMOVE', $addr, 'SKIPPED — not found')
      }
    }
  }

  # Set primary (SMTP: uppercase = primary)
  if ($setPrimary) {
    $idx++
    # Demote current primary
    $currentPrimary = $currentProxies | Where-Object { $_ -cmatch '^SMTP:' } | Select-Object -First 1
    if ($currentPrimary) {
      $demoted = $currentPrimary -replace '^SMTP:', 'smtp:'
      Set-ADUser -Identity $user.DistinguishedName -Remove @{ proxyAddresses = $currentPrimary } -ErrorAction Stop
      Set-ADUser -Identity $user.DistinguishedName -Add @{ proxyAddresses = $demoted } -ErrorAction Stop
    }
    # Promote new primary
    $newPrimary = "SMTP:$setPrimary"
    $existingSmtp = $currentProxies | Where-Object { $_ -eq "smtp:$setPrimary" } | Select-Object -First 1
    if ($existingSmtp) {
      Set-ADUser -Identity $user.DistinguishedName -Remove @{ proxyAddresses = $existingSmtp } -ErrorAction Stop
    }
    Set-ADUser -Identity $user.DistinguishedName -Add @{ proxyAddresses = $newPrimary } -ErrorAction Stop
    $tableRows += ,@($idx, 'PRIMARY', $newPrimary, 'Set as primary')
    $changes += "Primary: $newPrimary"
  }

  Write-XY @{ table = @{
    title   = "Manage Proxy Addresses — $($user.Name)"
    header  = $displayHeaders
    rows    = $tableRows
    caption = "$($changes.Count) change(s) applied to '$($user.SamAccountName)'"
  } }

  return [PSCustomObject]@{
    tool = 'Manage Proxy Addresses'; success = $true
    targetUser = $user.SamAccountName; changesCount = $changes.Count
    generatedFiles = @()
  }
}

#endregion

#region Main Entry Point

try {
  $job = Read-JobFromStdin
  $Params = $job.params
  $tool = if ($Params.PSObject.Properties.Name -contains 'tool') { $Params.tool } else { 'createUser' }
  $Cwd = if ($job.PSObject.Properties.Name -contains 'cwd') { $job.cwd } else { $null }
  if ($Cwd -and (Test-Path $Cwd -PathType Container)) { Set-Location $Cwd }

  Write-XYProgress 0.02 'Starting AD Users...'

  # Check AD module
  Assert-ActiveDirectoryModule

  $result = $null
  switch ($tool) {
    # Account Lifecycle
    'createUser'          { $result = Invoke-CreateUser -Params $Params }
    'deleteUser'          { $result = Invoke-DeleteUser -Params $Params }
    'copyUser'            { $result = Invoke-CopyUser -Params $Params }
    'renameUser'          { $result = Invoke-RenameUser -Params $Params }
    'bulkImport'          { $result = Invoke-BulkImport -Params $Params -JobInput $job }

    # Account State
    'enableAccount'       { $result = Invoke-EnableAccount -Params $Params }
    'disableAccount'      { $result = Invoke-DisableAccount -Params $Params }
    'unlockAccount'       { $result = Invoke-UnlockAccount -Params $Params }
    'offboardUser'        { $result = Invoke-OffboardUser -Params $Params }

    # Password Management
    'resetPassword'       { $result = Invoke-ResetPassword -Params $Params }
    'setPasswordOptions'  { $result = Invoke-SetPasswordOptions -Params $Params }

    # Group Management
    'addToGroup'          { $result = Invoke-AddToGroup -Params $Params }
    'removeFromGroup'     { $result = Invoke-RemoveFromGroup -Params $Params }

    # Attribute Management
    'updateUser'          { $result = Invoke-UpdateUser -Params $Params }
    'setExpiration'       { $result = Invoke-SetExpiration -Params $Params }
    'moveUser'            { $result = Invoke-MoveUser -Params $Params }
    'setProfile'          { $result = Invoke-SetProfile -Params $Params }
    'manageProxyAddresses' { $result = Invoke-ManageProxyAddresses -Params $Params }

    default               { throw "Unknown tool: $tool" }
  }

  # Ensure generatedFiles is an array
  $filesArray = @()
  if ($result.PSObject.Properties['generatedFiles'] -and $result.generatedFiles) {
    $filesArray = @($result.generatedFiles)
  }

  $desc = if ($result.PSObject.Properties['totalTargets']) {
    "$($result.tool): $($result.successCount)/$($result.totalTargets) succeeded"
  } elseif ($result.PSObject.Properties['successCount']) {
    "$($result.tool): $($result.successCount) succeeded"
  } else {
    "$($result.tool) completed successfully"
  }

  Write-XYSuccess -Data $result -Files $filesArray -Description $desc
  exit 0
}
catch {
  Write-XYError -Code 1 -Description $_.Exception.Message
  exit 1
}

#endregion
