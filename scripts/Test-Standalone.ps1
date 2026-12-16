#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Demo,
    [Parameter(Mandatory)][string]$Output,
    [Parameter(Mandatory)][string]$Python
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
$exe=(Resolve-Path -LiteralPath $Executable).Path
$source=(Resolve-Path -LiteralPath $Demo).Path
$sha=(Get-FileHash -LiteralPath $exe).Hash
$check=Join-Path $PSScriptRoot '../validation'
if(Test-Path -LiteralPath $Output){throw 'Use a fresh output directory.'}
$result=(New-Item -ItemType Directory -Path $Output).FullName
$repo=[IO.Path]::GetFullPath("$PSScriptRoot/..")+'\'
$temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
if($temp.StartsWith($repo,[StringComparison]::OrdinalIgnoreCase)){throw 'Choose a temporary location outside the repository.'}
$id='Nexora-Portable-'+[guid]::NewGuid().ToString('N')
$folder=New-Item -ItemType Directory -Path $temp -Name $id
$bin=$folder.FullName
if($folder.LinkType -or $folder.Name -ne $id -or $folder.Parent.FullName.TrimEnd('\') -ne $temp.TrimEnd('\')){
    throw 'Unexpected temporary location.'
}
$copy=Join-Path $bin 'Nexora.exe'
Copy-Item -LiteralPath $exe -Destination $copy
if((Get-FileHash -LiteralPath $copy).Hash -ne $sha){throw 'Executable copy failed.'}
$original=Get-Acl -LiteralPath $bin
$modified=Get-Acl -LiteralPath $bin
$who=[Security.Principal.WindowsIdentity]::GetCurrent().User
$ace=[Security.AccessControl.FileSystemAccessRule]::new(
    $who,[Security.AccessControl.FileSystemRights]'CreateDirectories,CreateFiles',
    [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
    [Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Deny)
$modified.AddAccessRule($ace)
$prior=$env:Path
$denied=$false
$isolated=$false
$demoRun=Join-Path $result 'library'
$quickRun=Join-Path $result 'quick'
Push-Location -LiteralPath $bin
try{
    Set-Acl -LiteralPath $bin -AclObject $modified
    try{
        $file=[IO.File]::Open((Join-Path $bin 'permission-check'),'CreateNew','Write','None')
        $file.Dispose()
    }catch{
        $denied=$_.Exception.GetBaseException() -is [UnauthorizedAccessException]
        if(!$denied){throw}
    }
    if(!$denied){throw 'Write access was not denied.'}
    $env:Path="$env:SystemRoot\System32;$env:SystemRoot"
    Invoke-NexoraScenario -Executable $copy -Output $demoRun -Scenario fresh
    $inputs=New-Item -ItemType Directory -Path "$demoRun/Inputs"
    Copy-Item -LiteralPath $source -Destination "$inputs/DEMO.nexora"
    foreach($name in 'open_demo','open_demo_again'){
        Invoke-NexoraScenario -Executable $copy -Output $demoRun -Scenario $name
    }
    foreach($name in 'profile_quick','verify_profile'){
        Invoke-NexoraScenario -Executable $copy -Output $quickRun -Scenario $name
    }
    $isolated=@(Get-ChildItem -LiteralPath $bin -Force).Count -eq 1
    if(!$isolated -or (Get-FileHash -LiteralPath $copy).Hash -ne $sha){throw 'Portable folder changed.'}
}finally{
    Pop-Location
    $env:Path=$prior
    Set-Acl -LiteralPath $bin -AclObject $original
    if($original.Sddl -ne (Get-Acl -LiteralPath $bin).Sddl){throw 'Temporary folder permissions changed.'}
    $tempCopy=Get-Item -LiteralPath $copy
    if($tempCopy.DirectoryName -eq $bin -and !$tempCopy.LinkType -and (Get-FileHash -LiteralPath $copy).Hash -eq $sha){
        Remove-Item -LiteralPath $copy
    }
    if(!(Get-ChildItem -LiteralPath $bin -Force)){ $folder.Delete($false) }
}
& $Python "$check/standalone.py" $source $demoRun
if($LASTEXITCODE){throw 'Report or project mismatch.'}
& $Python "$check/profiles.py" $quickRun
if($LASTEXITCODE){throw 'Reopened quick profile did not match.'}
$summary=[ordered]@{
    exe=$sha; single_file=$isolated; access_denied=$denied; system_path_only=$true
    external_folder=$true; training=$true; profiles=1; exported=2
}
$summary|ConvertTo-Json|Set-Content -LiteralPath "$result/standalone.json" -Encoding utf8NoBOM
$summary|ConvertTo-Json
