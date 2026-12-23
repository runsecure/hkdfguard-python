<#
.SYNOPSIS
    Provisions the KEK the native integration tests use on Windows.

.DESCRIPTION
    Runs the installed HkdfGuard command-line tool's (hkdfguard.exe) "provision" command for the test service name, which creates
    a machine-wide KEK for it in the Platform Crypto Provider (TPM), or re-verifies it if it already
    exists. Safe to run repeatedly. It never wraps a DEK and never touches a key file.

    It also makes the folder the tests write key files in. The library reads a key file only
    beneath a key file root (HKLM\Software\Policies\HkdfGuard\KeyRootPaths; by default
    %SystemDrive%\HkdfGuardKeys), and only an administrator can make a folder there. So the script
    creates <first root>\<test account>-tests - and the default root itself, writable by SYSTEM and
    Administrators only, if it does not exist - with an ACL granting SYSTEM, Administrators and the
    test account full control and nobody else anything. Each is created with that security
    descriptor in place, never left for a moment with inherited permissions. It never changes
    KeyRootPaths, the SecurityModel, or an existing root's ACL: it refuses a root it can't trust -
    one owned by anyone but SYSTEM, Administrators or TrustedInstaller, one anybody else may write
    (beyond the create-only access the admin guide gives HkdfGuardDeployers),
    or one reached through a junction or symbolic link - since any user can make a folder at the
    root of the system drive before an administrator does.

    The test account has full control of its folder, so everything in it is that account's to
    change. Run elevated, the script never follows a link there: it refuses the folder itself if it
    is a junction or symbolic link, sets its ACL with icacls /L, and removes it (-Remove) entry by
    entry, deleting a link as a link rather than what it points to. Before -Remove lists a folder
    it takes the folder from the test account - owned by Administrators, writable by SYSTEM and
    Administrators alone - so nothing in it can be swapped for a link while it is emptied.

    The library trusts the test account's own folders and key files only under the developer
    security model (SecurityModel = 1), or, under the production model (the default), when the
    account is a direct member of HkdfGuardDeployers. Under the production model the script offers
    to add it there, after asking.

    Must run from an elevated PowerShell: creating a machine-wide KEK requires administrator rights.

    Before running the tool, the script checks that it is the signed HkdfGuard tool from the fixed
    install location - the same publisher, pinned root and Artifact Signing profile the library's
    own loader requires - so an elevated session never runs an impostor.

    Once provisioned, the native tests in hkdfguard-native-interop and hkdfguard-native run
    automatically on this machine instead of being reported as skipped:

        uv run pytest

.PARAMETER ServiceName
    The service whose KEK to provision. Defaults to the name the tests use.

.PARAMETER Remove
    Retires (deletes) the test KEK instead of provisioning it, and the legacy test KEK
    com.hkdfguard.native.windows.test too if this machine still has it, removes the test
    account's key file folder, and takes the test account out of HkdfGuardDeployers if it is a
    direct member (asking first). It leaves the key file root and HkdfGuardUsers alone. Each KEK is deleted only
    after "hkdfguard status" reports its fingerprint, which "hkdfguard retire" must match; a key
    status reports as corrupt is retired with --corrupt. Asks before deleting each one (pass
    -Confirm:$false to skip the prompt, or -WhatIf to see what would be deleted).

.PARAMETER TestAccount
    The account that runs the tests, which gets the key file folder. Defaults to the account running
    this script: from an elevated prompt that is still your own account.

.PARAMETER KeepLegacyKey
    Leaves the legacy test KEK com.hkdfguard.native.windows.test in place. By default a provisioning
    run retires it, after asking: every HkdfGuard port now shares com.hkdfguard.integration.test.221,
    so the old one is no longer used.

.EXAMPLE
    # From an elevated PowerShell at the repository root:
    ./scripts/provision-windows-test-key.ps1
.EXAMPLE
    # Remove this machine's test KEKs - the current one and, if present, the legacy one:
    ./provision-windows-test-key.ps1 -Remove

.EXAMPLE
    # Provision without retiring the legacy test KEK:
    ./provision-windows-test-key.ps1 -KeepLegacyKey
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [ValidatePattern('^(?!\.)(?!.*\.\.)[A-Za-z0-9.]{1,128}$')]
    [string] $ServiceName = 'com.hkdfguard.integration.test.221',

    [switch] $Remove,

    [ValidateNotNullOrEmpty()]
    [string] $TestAccount = [Security.Principal.WindowsIdentity]::GetCurrent().Name,

    [switch] $KeepLegacyKey
)

# The per-platform test KEK every port used before they shared com.hkdfguard.integration.test.221.
$LegacyServiceName = 'com.hkdfguard.native.windows.test'

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# The same publisher, root and Artifact Signing profile WindowsNativeLibraryLoader requires of
# HkdfGuard.dll (EXPECTED_PUBLISHER, EXPECTED_ROOT_SHA256, EXPECTED_PROFILE_EKU). Only the root is
# pinned: Artifact Signing reissues the leaf every few days and rotates its intermediates.
$ExpectedPublisher = 'CN=Torin Blair, O=Torin Blair, L=Littleton, S=co, C=US'
$ExpectedRootSha256 = '5367F20C7ADE0E2BCA790915056D086B720C33C1FA2A2661ACF787E3292E1270'
$ExpectedProfileEku = '1.3.6.1.4.1.311.97.492781510.305179978.413069662.611988563'
$CodeSigningEku = '1.3.6.1.5.5.7.3.3'

if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
    throw 'This script provisions a Windows KEK and must run on Windows.'
}

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Creating a machine-wide KEK requires an elevated process. Re-run this script from an elevated PowerShell ("Run as administrator").'
}

# The known-folder location, not the ProgramFiles environment variable, which any process can change.
$programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$tool = Join-Path $programFiles 'HkdfGuard\v1\hkdfguard.exe'
if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) {
    throw "The HkdfGuard command-line tool (hkdfguard.exe) is not installed at '$tool'. Install the HkdfGuard native package first."
}

$signature = Get-AuthenticodeSignature -LiteralPath $tool
if ($signature.Status -ne 'Valid') {
    throw "'$tool' does not carry a valid Authenticode signature (status: $($signature.Status)). Refusing to run it elevated."
}
if ($signature.SignerCertificate.Subject -ne $ExpectedPublisher) {
    throw "'$tool' is signed by '$($signature.SignerCertificate.Subject)', not the HkdfGuard publisher. Refusing to run it elevated."
}

# Get-AuthenticodeSignature has checked the chain is trusted, but any trusted root could issue that
# subject. Rebuild the chain offline from the certificates embedded in the signature to see which
# root it ends at. Expiry is ignored: the leaf lives only days, and the signature's timestamp,
# already verified above, is what keeps it valid.
$embedded = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
$embedded.Import($tool)
$chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
try {
    $policy = $chain.ChainPolicy
    $policy.RevocationMode = 'NoCheck'
    $policy.VerificationFlags = 'IgnoreNotTimeValid'
    $policy.ExtraStore.AddRange($embedded)
    if ($policy.PSObject.Properties['DisableCertificateDownloads']) {
        $policy.DisableCertificateDownloads = $true # not in Windows PowerShell's .NET Framework
    }
    if (-not $chain.Build($signature.SignerCertificate)) {
        throw "'$tool' has no complete, trusted certificate chain ($(($chain.ChainStatus | ForEach-Object Status) -join ', ')). Refusing to run it elevated."
    }
    $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
    $rootSha256 = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($root.RawData)) -replace '-', ''
}
finally {
    $chain.Dispose()
}
if ($rootSha256 -ne $ExpectedRootSha256) {
    throw "'$tool' chains to '$($root.Subject)' (SHA-256 $rootSha256), not the Artifact Signing root HkdfGuard is signed under. Refusing to run it elevated."
}

$ekus = @($signature.SignerCertificate.EnhancedKeyUsageList | ForEach-Object ObjectId)
if ($ekus -cnotcontains $CodeSigningEku -or $ekus -cnotcontains $ExpectedProfileEku) {
    throw "'$tool' is not signed for code signing under HkdfGuard's Artifact Signing profile (EKUs: $($ekus -join ', ')). Refusing to run it elevated."
}

# What "hkdfguard status" reports for a service: State is present, absent, corrupt or unusable,
# and Fingerprint the 64 hex characters retire needs (when the KEK has one). Read-only.
function Get-KekStatus([string] $Service) {
    $output = @(& $tool status --service-name $Service 2>&1 | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0) {
        throw "hkdfguard status could not tell whether '$Service' has a KEK (exit code $LASTEXITCODE):`n$($output -join "`n")"
    }
    $state = ($output | Where-Object { $_ -match '^kek:\s*(\S+)' } | Select-Object -First 1) -replace '^kek:\s*', ''
    $fingerprint = ($output | Where-Object { $_ -match '^fingerprint:\s*[0-9a-fA-F]{64}\s*$' } | Select-Object -First 1) -replace '^fingerprint:\s*', ''
    if (-not $state) {
        throw "Could not read the KEK state for '$Service' from hkdfguard status:`n$($output -join "`n")"
    }
    [pscustomobject]@{ State = $state.Trim(); Fingerprint = "$fingerprint".Trim(); Output = $output }
}

# Retires a service's KEK after checking which key it is, asking first (ShouldProcess). Returns
# whether a KEK was deleted.
function Remove-TestKek([string] $Service) {
    $status = Get-KekStatus $Service
    switch ($status.State) {
        'absent' {
            Write-Host "Service '$Service' has no KEK; nothing to remove."
            return $false
        }
        'corrupt' {
            $arguments = @('retire', '--service-name', $Service, '--corrupt')
            $what = "the corrupt key under '$Service'"
        }
        default {
            if ($status.Fingerprint -notmatch '^[0-9a-fA-F]{64}$') {
                throw "hkdfguard status reported '$Service' as $($status.State) without a fingerprint; retire it by hand:`n$($status.Output -join "`n")"
            }
            $arguments = @('retire', '--service-name', $Service, '--fingerprint', $status.Fingerprint)
            $what = "the KEK for '$Service' (fingerprint $($status.Fingerprint))"
        }
    }

    if (-not $PSCmdlet.ShouldProcess($what, 'Retire (permanently delete)')) {
        return $false
    }
    & $tool @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "hkdfguard retire failed for '$Service' with exit code $LASTEXITCODE. If both key stores hold a key for it, run hkdfguard status and retire it by hand with --provider tpm or --provider software."
    }
    Write-Host "Retired $what."
    return $true
}

$PolicyKey = 'HKLM:\Software\Policies\HkdfGuard'
$DeployersGroup = 'HkdfGuardDeployers'
$UsersGroup = 'HkdfGuardUsers'

# The key file roots the library reads, by the rule TestDirectories.WindowsKeyFileRoots applies:
# KeyRootPaths, each entry trimmed, '/' read as '\' and trailing separators dropped; or, when the
# value is absent, %SystemDrive%\HkdfGuardKeys, the drive taken from the Windows folder.
function Get-KeyFileRoots {
    $key = Get-Item -LiteralPath $PolicyKey -ErrorAction SilentlyContinue
    if ($null -eq $key -or $key.GetValueNames() -notcontains 'KeyRootPaths') {
        $windows = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
        return $windows.Substring(0, 3).ToUpperInvariant() + 'HkdfGuardKeys'
    }
    if ($key.GetValueKind('KeyRootPaths') -ne [Microsoft.Win32.RegistryValueKind]::MultiString) {
        throw "$PolicyKey\KeyRootPaths is not a REG_MULTI_SZ, so the library refuses every key file. Fix it first."
    }
    $roots = @($key.GetValue('KeyRootPaths', $null, 'DoNotExpandEnvironmentNames') |
        ForEach-Object { $_.Trim().Replace('/', '\').TrimEnd('\') } | Where-Object { $_ })
    if ($roots.Count -eq 0) {
        throw "$PolicyKey\KeyRootPaths lists no folder, so the library refuses every key file. Fix it first."
    }
    return $roots
}

# SYSTEM, Administrators and TrustedInstaller: the principals the library itself always trusts with
# a key file root, and the only ones the script accepts as a root's owner or writer.
$TrustedSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')

# Rights that let a principal change a folder or what is in it: add, replace, rename or delete an
# entry, or change who may. GENERIC_WRITE and GENERIC_ALL, which an inherit-only ACE may hold raw,
# are counted too.
$WriteRights = [long][Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership' -bor 0x40000000 -bor 0x10000000

# The attributes of the entry at $Path itself - a link, not what it points to - or $null if there is
# no entry. (Test-Path follows a link, so it calls a junction to nowhere missing.)
function Get-EntryAttributes([string] $Path) {
    try { return [IO.File]::GetAttributes($Path) }
    catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { return $null }
}

# Refuses $Path if it, or any folder between its drive root and it, is a reparse point (a junction,
# a symbolic link, a mount point), even one to nowhere: an elevated run must act on the folder
# named, not on wherever a link points.
function Assert-NoReparsePoint([string] $Path) {
    $current = $Path
    while ($current -and $current -ne [IO.Path]::GetPathRoot($current)) {
        $attributes = Get-EntryAttributes $current
        if ($null -ne $attributes) {
            if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "'$current' is a junction, symbolic link or mount point. Refusing to act through it elevated; remove it, or point $PolicyKey\KeyRootPaths at a real folder."
            }
        }
        $current = [IO.Path]::GetDirectoryName($current)
    }
}

# Refuses a key file root the script didn't make unless it can be trusted as one it had: no link on
# the way to it, owned by SYSTEM, Administrators or TrustedInstaller, and no one else allowed to
# write it. Anyone may create a folder at the root of the system drive, so finding one there proves
# nothing.
function Assert-TrustedKeyRoot([string] $Root) {
    Assert-NoReparsePoint $Root
    $acl = Get-Acl -LiteralPath $Root
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($TrustedSids -notcontains $owner) {
        throw "The key file root '$Root' is owned by $owner, not SYSTEM, Administrators or TrustedInstaller, so whoever made it controls every key file in it. Refusing to use it. Remove it (after checking what is in it) and rerun, or make it as the native library's admin guide describes."
    }
    # The admin guide's root lets HkdfGuardDeployers create files and folders in it (WD, AD) but not
    # delete, rename or re-permission anything; that, and nothing more, is accepted from that group.
    $deployers = $null
    try { $deployers = ([Security.Principal.NTAccount]::new($DeployersGroup)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
    $createOnly = [long][Security.AccessControl.FileSystemRights]'ReadAndExecute, WriteData, AppendData, Synchronize'
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $sid = $rule.IdentityReference.Value
        $rights = [long]$rule.FileSystemRights
        if ($rule.AccessControlType -ne 'Allow' -or $TrustedSids -contains $sid -or -not ($rights -band $WriteRights)) { continue }
        if ($sid -eq $deployers -and -not ($rights -band -bnot $createOnly)) { continue }
        # CREATOR OWNER, inherit-only, gives each new entry's creator rights on that entry; since only
        # the accounts accepted above can create entries here, that is one of them.
        if ($sid -eq 'S-1-3-0' -and ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        throw "The key file root '$Root' lets $sid write it ($($rule.FileSystemRights)), so that account could replace any key file in it. Refusing to use it. Give write access to SYSTEM and Administrators only (and create-only access to $DeployersGroup, as the admin guide does)."
    }
}

# Creates the folder $Path, if it doesn't exist, with its security descriptor in place from the
# start: owned by Administrators, no inherited permissions, and $Grants (SID = rights, inherited by
# everything beneath). There is no moment when it has the parent's permissions.
function New-ProtectedFolder([string] $Path, [hashtable] $Grants) {
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true, $false)
    $security.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($sid in $Grants.Keys) {
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), [Security.AccessControl.FileSystemRights]$Grants[$sid],
            [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit', [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow))
    }
    if ('System.IO.FileSystemAclExtensions' -as [type]) {
        # PowerShell 7 (.NET): creates it with the descriptor, or does nothing if it exists.
        [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Path), $security)
    }
    else {
        # Windows PowerShell (.NET Framework): the same.
        $null = [IO.Directory]::CreateDirectory($Path, $security)
    }
}

# Makes the entry $Path itself - a folder, or a link, never what a link points to (/L) - owned by
# Administrators and writable by SYSTEM and Administrators alone: ownership first, since an owner
# may always rewrite an ACL, then no inherited entries and no explicit one for anyone else. After
# that no one else may add an entry to a folder, so nothing in it can be swapped for a link while it
# is emptied; an entry whose owner can still delete it can only disappear.
function Lock-Entry([string] $Path) {
    Invoke-Icacls $Path /L /setowner '*S-1-5-32-544'
    Invoke-Icacls $Path /L /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
    foreach ($rule in (Get-Acl -LiteralPath $Path).GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier])) {
        $sid = $rule.IdentityReference.Value
        if ($sid -ne 'S-1-5-18' -and $sid -ne 'S-1-5-32-544') {
            Invoke-Icacls $Path /L /remove "*$sid"
        }
    }
}

# Deletes $Path and everything beneath it without following a link: a junction or symbolic link is
# deleted as the link, never descended into, so a link the test account planted in its folder can't
# turn an elevated delete onto what it points to. (Remove-Item -Recurse in Windows PowerShell
# follows directory junctions.) Each folder is locked (Lock-Entry) before what is in it is listed,
# so the test account, which had full control of everything here, can't replace an entry with a
# link between its check and its deletion. Lock $Path itself before calling this: the folder above
# it may let the test account create entries.
function Remove-TreeWithoutFollowingLinks([string] $Path) {
    $attributes = [IO.File]::GetAttributes($Path)
    $isDirectory = [bool]($attributes -band [IO.FileAttributes]::Directory)
    if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
        if ($isDirectory) { [IO.Directory]::Delete($Path, $false) } else { [IO.File]::Delete($Path) }
        return
    }
    if ($isDirectory) {
        Lock-Entry $Path
    }
    # Read-only or hidden entries delete as any other, as Remove-Item -Force deleted them.
    [IO.File]::SetAttributes($Path, [IO.FileAttributes]::Normal)
    if ($isDirectory) {
        foreach ($entry in @([IO.Directory]::EnumerateFileSystemEntries($Path))) {
            Remove-TreeWithoutFollowingLinks $entry
        }
        [IO.Directory]::Delete($Path, $false)
    }
    else {
        [IO.File]::Delete($Path)
    }
}

# Runs icacls, failing on a non-zero exit.
function Invoke-Icacls {
    $output = & icacls @args 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "icacls $($args -join ' ') failed with exit code ${LASTEXITCODE}:`n$($output -join "`n")"
    }
}

# Whether $Sid is a direct member of the local group $Group (false if the group doesn't exist).
function Test-DirectMember([string] $Group, [Security.Principal.SecurityIdentifier] $Sid) {
    try {
        $members = @(Get-LocalGroupMember -Group $Group -ErrorAction Stop)
    }
    catch {
        return $false
    }
    return [bool]($members | Where-Object { $_.SID -eq $Sid })
}

$testSid = ([Security.Principal.NTAccount] $TestAccount).Translate([Security.Principal.SecurityIdentifier])
# Environment.UserName, which TestDirectories names the folder after: the name without its domain.
$testUserName = ($TestAccount -split '\\')[-1]
# @() keeps a single root a one-element array: PowerShell unrolls what a function returns, and
# indexing a lone string would give its first character.
$keyRoots = @(Get-KeyFileRoots)
# The library accepts only local drive paths; anything else here would make the script create
# folders relative to the current directory.
foreach ($keyRoot in $keyRoots) {
    if ($keyRoot -notmatch '^[A-Za-z]:\\.') {
        throw "Key file root '$keyRoot' is not a full local path (like C:\HkdfGuardKeys). Fix $PolicyKey\KeyRootPaths first."
    }
}
$testFolder = Join-Path $keyRoots[0] "$testUserName-tests"

if ($Remove) {
    $null = Remove-TestKek $ServiceName
    if ($ServiceName -ne $LegacyServiceName) {
        $null = Remove-TestKek $LegacyServiceName
    }
    if ($null -ne (Get-EntryAttributes $testFolder)) {
        # The folder itself must be the real one under a trusted root; what is in it is the test
        # account's, and is deleted without following any link.
        Assert-TrustedKeyRoot $keyRoots[0]
        Assert-NoReparsePoint $testFolder
        if ($PSCmdlet.ShouldProcess($testFolder, 'Remove the test key file folder and everything in it')) {
            # The test account may delete its folder and, as a deployer, create entries in the root,
            # so it could swap a junction in after the check above. Locked first - the folder, or a
            # junction swapped in, itself - it can do neither, and the delete sees what is there.
            Lock-Entry $testFolder
            Remove-TreeWithoutFollowingLinks $testFolder
            Write-Host "Removed $testFolder."
        }
    }
    if ((Test-DirectMember $DeployersGroup $testSid) -and
        $PSCmdlet.ShouldProcess($TestAccount, "Remove from the local group $DeployersGroup (added for the tests under the production security model)")) {
        Remove-LocalGroupMember -Group $DeployersGroup -Member $testSid.Value
        Write-Host "Removed $TestAccount from $DeployersGroup."
    }
    return
}

Write-Host "Provisioning the KEK for service '$ServiceName'..."
& $tool provision --service-name $ServiceName
if ($LASTEXITCODE -ne 0) {
    throw "hkdfguard provision failed with exit code $LASTEXITCODE."
}

# The key file folder. A missing root is made as docs/admin-guide.md of the native library makes
# one: no inherited permissions (a folder under C:\ would inherit Authenticated Users: Modify),
# owned by Administrators, writable by SYSTEM and Administrators only, readable by Users. Made or
# found, it is then checked: if someone else made it first, between the test and the creation,
# the creation does nothing and the check refuses it.
$root = $keyRoots[0]
Assert-NoReparsePoint $root
if ($null -eq (Get-EntryAttributes $root)) {
    Write-Host "Creating the key file root $root (SYSTEM and Administrators may write in it)..."
    New-ProtectedFolder $root @{ 'S-1-5-18' = 'FullControl'; 'S-1-5-32-544' = 'FullControl'; 'S-1-5-32-545' = 'ReadAndExecute' }
}
Assert-TrustedKeyRoot $root

# A member of HkdfGuardDeployers - the test account, under the production security model - can
# create entries in the root, so it could have made its folder a junction to somewhere else before
# this run. That is refused before anything is done to the folder, and icacls acts on the folder
# named (/L), never through a link.
Assert-NoReparsePoint $testFolder
$testGrants = @{ 'S-1-5-18' = 'FullControl'; 'S-1-5-32-544' = 'FullControl'; $testSid.Value = 'FullControl' }
if ($null -eq (Get-EntryAttributes $testFolder)) {
    New-ProtectedFolder $testFolder $testGrants
}
# Every run, so a folder from an older run gets the current ACL: SYSTEM, Administrators and the
# test account, full control, inherited by what the tests create in it; nobody else anything.
Invoke-Icacls $testFolder /L /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*$($testSid.Value):(OI)(CI)F"
Invoke-Icacls $testFolder /L /setowner '*S-1-5-32-544'
Write-Host "The tests write key files in $testFolder."

# Who the library trusts to own a key file and the folders above it, besides SYSTEM,
# Administrators and TrustedInstaller: under the developer model the calling account, under the
# production model only a direct member of a deployer group.
$securityModel = (Get-ItemProperty -LiteralPath $PolicyKey -Name SecurityModel -ErrorAction SilentlyContinue).SecurityModel
if ($securityModel -eq 1) {
    Write-Host 'SecurityModel is 1 (developer): the library trusts the test account''s own key files.'
}
elseif (Test-DirectMember $DeployersGroup $testSid) {
    Write-Host "$TestAccount is a direct member of ${DeployersGroup}: the library trusts its key files under the production security model."
}
else {
    Write-Host ''
    Write-Host "Under the production security model the library trusts the key files $TestAccount writes only if it is a direct member of $DeployersGroup; otherwise every key file test fails with FILE_UNTRUSTED (-39)."
    if ($PSCmdlet.ShouldProcess($TestAccount, "Add to the local group $DeployersGroup (it may then wrap under every KEK that grants the group)")) {
        # The SID as a string: Windows PowerShell 5.1 can't convert a SecurityIdentifier to a
        # LocalPrincipal, but converts a SID string.
        Add-LocalGroupMember -Group $DeployersGroup -Member $testSid.Value
        Write-Host "Added $TestAccount to $DeployersGroup."
    }
    else {
        Write-Warning "Not added. Add it yourself (net localgroup $DeployersGroup `"$TestAccount`" /add), or set $PolicyKey\SecurityModel to 1 on a development machine."
    }
}

# Using the KEK from an unelevated test host needs a group the KEK grants.
if (-not (Test-DirectMember $UsersGroup $testSid) -and -not (Test-DirectMember $DeployersGroup $testSid)) {
    Write-Warning "$TestAccount is in neither $UsersGroup nor $DeployersGroup, so unelevated tests can't use the KEK: net localgroup $UsersGroup `"$TestAccount`" /add, then sign out and in."
}

Write-Host ''
Write-Host "Service '$ServiceName' is provisioned. The native integration tests now run on this machine:"
Write-Host '    uv run pytest'

# Every port now shares one test KEK; retire the per-platform one an earlier version of this script
# provisioned, unless asked to keep it. Nothing is said when it isn't there.
if (-not $KeepLegacyKey -and $ServiceName -ne $LegacyServiceName -and (Get-KekStatus $LegacyServiceName).State -ne 'absent') {
    Write-Host ''
    Write-Host "This machine still has the legacy test KEK '$LegacyServiceName', which no test uses any more."
    $null = Remove-TestKek $LegacyServiceName
}
