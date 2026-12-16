#requires -Version 7.4
# Integration test for native Windows file dialogs, limited to a newly launched
# Release GUI and its own DEMO files. No simulated global input or clipboard.

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Output
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Nexora.ps1"
# The controls expose Win32 identifiers independently of UI Automation providers.
if(!('Nexora.Validation.OwnedDialog' -as [type])){
    Add-Type -Path "$PSScriptRoot/../validation/OwnedDialog.cs"
}
$exe=(Resolve-Path -LiteralPath $Executable).Path
$out=[IO.Path]::GetFullPath($Output,(Get-Location).Path)
if((Test-Path -LiteralPath $out) -or $out.StartsWith('\\')){throw 'Use a new local directory.'}
$tests=(Resolve-Path -LiteralPath "$PSScriptRoot/../validation/ui").Path
Invoke-Nexora -Executable $exe -Arguments '--verify-ui',"$tests/fresh.json",'--out',$out
$inputDir=Join-Path $out 'Przykład ąę ü'
Invoke-Nexora -Executable $exe -Arguments '--demo','--out',$inputDir
$file=Join-Path $inputDir 'DEMO-PV-05.nexora'
$folder=(New-Item -ItemType Directory -Path (Join-Path $out 'Rejestry Łódź ä 例')).FullName
$destination=Join-Path $folder 'Kontrola Łódź 例.csv'
$hash=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
$records=[Collections.Generic.List[object]]::new()
function Invoke-OwnedPicker {
    param([string]$Caption,[string]$Value='')
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $buttonId=if($Value){'1'}else{'2'}
    $editId=''
    $observed='window'
    do{
        if($proc.HasExited -or $clock.Elapsed.TotalSeconds -gt 12){throw "Missing $observed in $Caption."}
        Start-Sleep -Milliseconds 80
        $h=[Nexora.Validation.OwnedDialog]::Find($proc,$Caption)
        if($h -eq [IntPtr]::Zero){continue}
        # The shell fills the initial Save As name after creating the window.
        # Let that complete before entering the selected absolute path.
        Start-Sleep -Milliseconds 650
        if($Value -and !$Value.StartsWith($out+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){throw 'Only isolated fixtures are allowed.'}
        $editId=[Nexora.Validation.OwnedDialog]::Choose($proc,$h,$Caption,$Value)
        if(!$editId -or $editId.StartsWith('edit-ids ')){
            $observed="button or name control $editId"
            continue
        }
        while([Nexora.Validation.OwnedDialog]::Matches($proc,$h,$Caption) -and $clock.Elapsed.TotalSeconds -lt 21){Start-Sleep -Milliseconds 55}
        if([Nexora.Validation.OwnedDialog]::Matches($proc,$h,$Caption)){throw "Dialog not closed after Invoke in $Caption."}
        $records.Add([ordered]@{Caption=$Caption;Action=$buttonId;EditId=$editId;File=[IO.Path]::GetFileName($Value);Elapsed=$clock.ElapsedMilliseconds})
        Write-Output "Handled $Caption ($buttonId) in $($clock.ElapsedMilliseconds) ms"
        break
    }while($true)
}
$start=[Diagnostics.ProcessStartInfo]::new($exe)
$start.UseShellExecute=$false
$start.CreateNoWindow=$true
$start.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden
foreach($part in @('--verify-ui',"$tests/dialogs.json",'--out',$out)){ $start.ArgumentList.Add($part) }
$proc=[Diagnostics.Process]::Start($start)
try{
    Invoke-OwnedPicker 'Otwórz projekt'
    Invoke-OwnedPicker 'Otwórz projekt' $file
    Invoke-OwnedPicker 'Zapis dokumentacji' $destination
    Invoke-OwnedPicker 'Wybierz folder dokumentacji' $folder
    if(!$proc.WaitForExit(30000) -or $proc.ExitCode -ne 0){throw 'UI steps after last picker failed.'}
}finally{
    if(!$proc.HasExited){$proc.Kill();$proc.WaitForExit()}
    $proc.Dispose()
    $records|ConvertTo-Json -AsArray|Set-Content -LiteralPath (Join-Path $out 'controls.json') -Encoding utf8NoBOM
}
if(!(Test-Path -LiteralPath $destination)){throw 'Selected CSV was not written.'}
Invoke-Nexora -Executable $exe -Arguments '--verify-ui',"$tests/dialogs_check.json",'--out',$out
if((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $hash){throw 'Source project changed.'}
Write-Output "Processed $($records.Count) native dialogs. Source project is unchanged."
