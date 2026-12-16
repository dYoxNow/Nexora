#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Build,
    [Parameter(Mandatory)][string]$Demo,
    [Parameter(Mandatory)][string]$Python,
    [string]$Output=(Join-Path $PSScriptRoot '../dist'),
    [switch]$VerifyOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$tool=(Resolve-Path -LiteralPath "$PSScriptRoot/../validation/bundle.py").Path
$buildDir=(Resolve-Path -LiteralPath $Build).Path
$demoDir=(Resolve-Path -LiteralPath $Demo).Path
$out=[IO.Path]::GetFullPath($Output,(Get-Location).Path)
if([bool](Test-Path -LiteralPath $out) -ne [bool]$VerifyOnly){
    throw 'Packaging needs a new directory. Verification needs an existing bundle.'
}
$arguments=@($tool,$buildDir,$demoDir,$out)
if($VerifyOnly){$arguments+='--verify-only'}
$report=& $Python @arguments
if($LASTEXITCODE){throw 'Portable bundle checks failed.'}
$info=$report|ConvertFrom-Json
if($info.binary_sha256 -ne (Get-FileHash -LiteralPath "$out/Nexora.exe").Hash){throw 'EXE hash mismatch.'}
if($info.zip_sha256 -ne (Get-FileHash -LiteralPath "$out/Nexora-Portable.zip").Hash){throw 'ZIP hash mismatch.'}
$report
