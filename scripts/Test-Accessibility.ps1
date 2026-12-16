#requires -Version 7.4
# Read Windows UI Automation on the exact new process. No desktop enumeration,
# pointer injection, clipboard, keyboard simulation in Windows or screen reader.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Output
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
if(!('Nexora.Validation.OwnedDialog' -as [type])){
    Add-Type -Path "$PSScriptRoot/../validation/OwnedDialog.cs"
}
$exe=(Resolve-Path -LiteralPath $Executable).Path
$out=[IO.Path]::GetFullPath($Output,(Get-Location).Path)
if((Test-Path -LiteralPath $out) -or $out.StartsWith('\\')){throw 'Use a new local directory.'}
$scenario=(Resolve-Path -LiteralPath "$PSScriptRoot/../validation/ui/accessibility.json").Path
$spec=[Diagnostics.ProcessStartInfo]::new($exe)
$spec.UseShellExecute=$false
$spec.CreateNoWindow=$true
$spec.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden
foreach($part in @('--verify-ui',$scenario,'--out',$out)){$spec.ArgumentList.Add($part)}
$process=[Diagnostics.Process]::Start($spec)
$root=$null
$rows=[ordered]@{}
$watch=[Diagnostics.Stopwatch]::StartNew()
function Read-NexoraAccessibility([string]$Part) {
    $controls=[Collections.Generic.List[object]]::new()
    $root=[Windows.Automation.AutomationElement]::FromHandle($win)
    if($root.Current.ProcessId -ne $process.Id){throw 'Window handle changed.'}
    $description=$root.Current.ControlType.ProgrammaticName
    Write-Output ("{0} {1} {2} {3}" -f $root.Current.ClassName,$root.Current.Name,$root.Current.FrameworkId,$description)
    $nodes=$root.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)
    foreach($node in $nodes){
        $x=$node.Current
        if($x.ProcessId -ne $process.Id){continue}
        $role=$x.ControlType.ProgrammaticName.Replace('ControlType.','')
        $focus=$x.IsKeyboardFocusable
        $name=$x.Name
        if($name -like '*ochrona-tylko-*'){throw 'UIA contains the password test string.'}
        if(!$focus -and $role -notin @('Button','Edit','ComboBox','CheckBox','TabItem','RadioButton','Spinner')){continue}
        $values=[ordered]@{}
        if($x.IsPassword){
            foreach($kind in 'Value','Text'){
                $pattern=if($kind -eq 'Value'){[Windows.Automation.ValuePattern]::Pattern}else{[Windows.Automation.TextPattern]::Pattern}
                $api=$null
                $values[$kind]='unsupported'
                if(!$node.TryGetCurrentPattern($pattern,[ref]$api)){continue}
                try {
                    $visible=if($kind -eq 'Value'){$api.Current.Value}else{$api.DocumentRange.GetText(-1)}
                } catch [System.InvalidOperationException] {
                    $values[$kind]='denied'
                    continue
                }
                if($visible -match '[^•*\s]'){throw 'UIA password field returned non-mask characters.'}
                $values[$kind]=if($visible){'masked'}else{'empty'}
            }
        }
        $controls.Add([ordered]@{role=$role;name=$name;focus=$focus;secret=$x.IsPassword;enabled=$x.IsEnabled;patterns=$values})
    }
    $rows[$Part]=$controls.ToArray()
    Write-Output ("{0} {1} {2}" -f $Part,$nodes.Count,$controls.Count)
}
try{
    do{
        Start-Sleep -Milliseconds 85
        $process.Refresh()
        if($process.HasExited -or $watch.Elapsed.TotalSeconds -gt 14){throw 'Release window missing.'}
        $win=[Nexora.Validation.OwnedDialog]::Frame($process)
    }until($win -ne [IntPtr]::Zero)
    $root=[Windows.Automation.AutomationElement]::FromHandle($win)
    if($root.Current.ProcessId -ne $process.Id){throw 'This is not the test window.'}
    foreach($part in @('projects','form','start','centre','search','table')){
        while(!(Test-Path -LiteralPath "$out/$part.png")){
            if($process.HasExited -or $watch.Elapsed.TotalSeconds -gt 70){throw "Missing capture $part"}
            Start-Sleep -Milliseconds 90
        }
        Start-Sleep -Milliseconds 350
        Read-NexoraAccessibility $part
        if($part -eq 'projects'){
            $match=[Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::NameProperty,'Nowy projekt')
            $btn=$root.FindFirst([Windows.Automation.TreeScope]::Descendants,$match)
            if(!$btn -or $btn.Current.ProcessId -ne $process.Id -or $btn.Current.ControlType -ne [Windows.Automation.ControlType]::Button){throw 'Missing UIA button.'}
            # The scenario stops at the initial screen unless UI Automation
            # really invokes the button to open the form.
            $action=$btn.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern)
            $action.Invoke()
            Write-Output 'Invoked the native accessible New project action.'
        }
    }
    if(!$process.WaitForExit(18000)){throw 'UI did not close.'}
    if($process.ExitCode){throw 'Process failed.'}
    if((Get-Content -LiteralPath "$out/result.json" -Raw|ConvertFrom-Json).error){throw 'Scenario failed.'}
    $expected=@{
        projects=@('Nowy projekt','Otwórz projekt','Importuj dokumentację','Szukaj projektu','Zmień motyw','Ustawienia')
        form=@('Nazwa projektu','Obiekt','Autor dokumentacji','Hasło','Powtórz hasło','Utwórz projekt')
        start=@('Wyszukaj w projekcie','Rozpocznij audyt','Przełącz projekt','Interfejsy Windows • DEMO','Urządzenia  /  82')
        centre=@('Tytuł, numer, obiekt lub autor','Typ dokumentu','Status','Filtry','Utwórz raport')
        search=@('Układ','Grupowanie','Szukaj węzła','Prezentacja','Tabela')
        table=@('Szukaj relacji','Diagram','Filtry')
    }
    foreach($part in $expected.Keys){
        if(!$rows[$part].Count){throw "No UIA nodes in $part"}
        $names=@($rows[$part]|ForEach-Object {$_.name})
        if(@($names|Where-Object{[string]::IsNullOrWhiteSpace($_)}).Count){throw "Missing accessible name in $part"}
        foreach($key in $expected[$part]){
            if($key -notin $names){throw "Missing $key in $part"}
        }
    }
    $secrets=@($rows.form|Where-Object {$_.secret -and $_.role -eq 'Edit'}|ForEach-Object {$_.name})
    if($secrets.Count -ne 2 -or 'Hasło' -notin $secrets -or 'Powtórz hasło' -notin $secrets){throw 'The two password boxes must be marked private.'}
    $reports=@($rows.centre|Where-Object {$_.name -like 'Zapisz oryginał PDF*'}|ForEach-Object {$_.name}|Sort-Object -Unique)
    if($reports.Count -ne 7){throw 'All seven PDF download buttons must be individually named.'}
    if(!@($rows.table|Where-Object {$_.name -match '[↔→]'}).Count){throw 'No relation in accessible table.'}
    Write-Output "PASS $($rows.Keys.Count) scenes, $($reports.Count) PDF labels, $($secrets.Count) password boxes"
    [ordered]@{exe=(Get-FileHash -LiteralPath $exe).Hash;scenario=(Get-FileHash -LiteralPath $scenario).Hash;ui=$rows}|ConvertTo-Json -Depth 7|Set-Content -LiteralPath "$out/accessible.json" -Encoding utf8NoBOM
}finally{
    if(!$process.HasExited){$process.Kill(); $process.WaitForExit()}
    $process.Dispose()
}
