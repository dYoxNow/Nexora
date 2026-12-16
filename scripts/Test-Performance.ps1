#requires -Version 7.4
[CmdletBinding()]
param(
    [string]$GlowExe,
    [string]$Dx12Exe,
    [switch]$IncludeIntegrated,
    [int[]]$Sizes=@(0,10,50,100,500,1000,5000,10000),
    [ValidateRange(1,50)][int]$Trials=5,
    [ValidateRange(45,1000)][int]$Frames=136,
    [ValidateRange(1000,90000)][int]$IdleMilliseconds=4000,
    [Parameter(Mandatory)][string]$Output,
    [switch]$Resume
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Nexora.ps1"
foreach($n in $Sizes){if($n -lt 0 -or $n -gt 10000){throw 'Asset count exceeds test range.'}}
if(@($Sizes|Sort-Object -Unique).Count -ne $Sizes.Count){throw 'Duplicate sizes.'}
$exe=@{}
if($GlowExe){$exe['glow']=(Resolve-Path -LiteralPath $GlowExe).Path}
if($Dx12Exe){$exe['dx12']=(Resolve-Path -LiteralPath $Dx12Exe).Path}
if($IncludeIntegrated -and $Dx12Exe){$exe['igpu']=$exe['dx12']}
if($exe.Count -lt 1 -or ($IncludeIntegrated -and !$Dx12Exe)){throw 'Choose at least one renderer. iGPU selection requires D3D12.'}
$variants=@($exe.Keys|Sort-Object)
$bin=@{}
foreach($name in $variants){
    $item=Get-Item -LiteralPath $exe[$name]
    $bin[$name]=[ordered]@{sha256=(Get-FileHash -LiteralPath $item.FullName).Hash.ToLowerInvariant();bytes=$item.Length}
}
$config=[ordered]@{
    binaries=$bin;counts=$Sizes;trials=$Trials;frames=$Frames;idle_ms=$IdleMilliseconds
    viewport=@(1366,724);schema=1;order=$variants;group_above=500
}
$out=[IO.Path]::GetFullPath($Output,(Get-Location).Path)
if(Test-Path -LiteralPath $out){
    if(!$Resume){throw 'Use a new folder for the series or specify -Resume for a matching series.'}
    $prior=Get-Content -LiteralPath "$out/config.json" -Raw|ConvertFrom-Json -AsHashtable
    foreach($part in $config.Keys){
        if($part -ne 'binaries' -and ($prior[$part]|ConvertTo-Json -Compress) -ne ($config[$part]|ConvertTo-Json -Compress)){throw "Changed parameter $part"}
    }
    foreach($name in $variants){if($prior.binaries[$name].sha256 -ne $bin[$name].sha256){throw 'Changed executable.'}}
}else{
    $null=New-Item -Path $out -ItemType Directory
    $config|ConvertTo-Json -Depth 6|Set-Content -LiteralPath "$out/config.json" -Encoding utf8NoBOM
    [ordered]@{
        utc=[datetime]::UtcNow.ToString('o')
        processor=@(Get-CimInstance Win32_Processor|Select-Object Name,NumberOfCores,NumberOfLogicalProcessors)
        memory=(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
        os=(Get-CimInstance Win32_OperatingSystem|Select-Object Caption,Version,BuildNumber)
        revision=Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR
        graphics=@(Get-CimInstance Win32_VideoController|Sort-Object Name|Select-Object Name,DriverVersion,CurrentHorizontalResolution,CurrentVerticalResolution,CurrentRefreshRate)
        remote=[bool]($env:SESSIONNAME -like 'RDP*')
    }|ConvertTo-Json -Depth 6|Set-Content -LiteralPath "$out/system.json" -Encoding utf8NoBOM
}
function Invoke-PerformancePair([string]$folder,[string]$renderer,[int]$n,[int]$trial){
    $current=$exe[$renderer]
    if((Get-FileHash -LiteralPath $current).Hash -ne $bin[$renderer].sha256){throw 'Build was replaced.'}
    $batch=Join-Path $folder 'batch'
    $time=[ordered]@{when=[DateTime]::UtcNow.ToString('o');trial=$trial;renderer=$renderer;size=$n;sha256=$bin[$renderer].sha256}
    $time.batch=Invoke-Nexora -Executable $current -Arguments '--verify-performance',"$n",'--out',$batch -Measure -TimeoutSeconds 300
    $stats=Get-Content -LiteralPath "$batch/performance.json" -Raw|ConvertFrom-Json
    if($stats.assets -ne $n -or $stats.links -ne [Math]::Max(0,$n-1)){throw 'Unexpected workload.'}
    $steps=@(@{expect='Mapa';quiet=$true},@{ms=750;quiet=$true;idle_ms=$IdleMilliseconds})
    if($n -gt 0){
        $steps+=@(@{click='Mapa'},@{expect='Widok grafu';quiet=$true})
        if($n -le 500){$steps+=@(@{click='Grupowanie'},@{click='Bez grup'})}
        $steps+=@{ms=425;quiet=$true;pan_frames=$Frames}
    }
    $scriptFile=Join-Path $folder 'scenario.json'
    [ordered]@{size=$config.viewport;workload=$true;lang='pl';theme='light';restart=$true;integrated=($renderer -eq 'igpu');timeout=240;steps=$steps}|
        ConvertTo-Json -Depth 6|Set-Content -LiteralPath $scriptFile -Encoding utf8NoBOM
    $ui=(New-Item -Path "$folder/window" -ItemType Directory).FullName
    [IO.File]::WriteAllText("$ui/.isolation",'ui-regression-1')
    $null=New-Item -ItemType Directory -Path "$ui/Machine"
    $null=New-Item -ItemType Directory -Path "$ui/Inputs"
    $project="$ui/Inputs/Workload-DEMO.nexora"
    Copy-Item -LiteralPath "$batch/Workload-DEMO.nexora" -Destination $project
    $before=(Get-FileHash -LiteralPath $project).Hash
    # Fresh and warm starts use separate processes. No machine cache flush or
    # power manipulation. Cold OS boot is intentionally not inferred here.
    $seen=@{}
    foreach($mode in @('fresh','warm')){
        $time[$mode]=Invoke-Nexora -Executable $current -Arguments '--verify-ui',$scriptFile,'--out',$ui -Measure -TimeoutSeconds 300
        $result=@(Get-ChildItem -LiteralPath $ui -Directory -Filter 'Restart-*'|Where-Object{!$seen.ContainsKey($_.Name)})
        if($result.Count -ne 1){throw 'Missing UI run'}
        $seen[$result[0].Name]=$true
        $source=Join-Path $result[0].FullName 'result.json'
        $gui=Get-Content -LiteralPath $source -Raw|ConvertFrom-Json
        if($gui.error){throw $gui.error}
        if($gui.metrics.home_assets -ne $n -or $gui.metrics.idle.Count -ne 1){throw 'Wrong project at launch.'}
        if($renderer -eq 'igpu' -and $gui.renderer -notmatch 'IntegratedGpu'){throw 'Integrated graphics unavailable.'}
        if($renderer -eq 'glow' -and $gui.renderer -notmatch 'OpenGL'){throw 'Wrong renderer.'}
        if($renderer -eq 'dx12' -and $gui.renderer -notmatch 'Dx12'){throw 'Wrong renderer.'}
        if($n -gt 0){
            $shown=if($n -le 500){$n}else{$stats.grouped_nodes}
            $pan=$gui.metrics.pan[0]
            if($pan.begin.displayed_nodes -ne $shown -or $pan.begin.original_nodes -ne $n -or $pan.moves -lt $Frames-3){throw 'Wrong projection during motion.'}
        }
        Copy-Item -LiteralPath $source -Destination "$folder/$mode.json"
        if($before -ne (Get-FileHash -LiteralPath $project).Hash){throw 'Panning changed project bytes.'}
    }
    $time|ConvertTo-Json -Depth 6|Set-Content -LiteralPath "$folder/run.json" -Encoding utf8NoBOM
}
for($trial=1;$trial -le $Trials;$trial++){
    for($i=0;$i -lt $Sizes.Count;$i++){
        $n=$Sizes[($i+$trial-1)%$Sizes.Count]
        for($k=0;$k -lt $variants.Count;$k++){
            $renderer=$variants[($k+$trial+$i-1)%$variants.Count]
            $key='{0:D2}-{1:D5}-{2}' -f $trial,$n,$renderer
            $folder=Join-Path $out $key
            if($Resume -and (Test-Path -LiteralPath "$folder/run.json")){continue}
            if(Test-Path -LiteralPath $folder){throw "Incomplete pair at $key. Keep it as evidence and use a new destination."}
            $null=New-Item -Path $folder -ItemType Directory
            Write-Output "$([datetime]::UtcNow.ToString('s')) $key"
            Invoke-PerformancePair $folder $renderer $n $trial
        }
    }
}
