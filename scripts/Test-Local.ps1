#requires -Version 7.5
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Exe,[Parameter(Mandatory)][string]$Output,[ValidateRange(1,3600)][int]$Seconds=60,[ValidateSet("all","active","ethernet","two","vpn")][string]$Scope="all",[string]$RepeatFrom,[ValidateSet("Unspecified","Reported")][string]$VpnContext="Unspecified")
$ErrorActionPreference="Stop"
$root=Split-Path -Parent $PSScriptRoot
$exePath=(Resolve-Path -LiteralPath $Exe).Path
$out=[IO.Path]::GetFullPath($Output, $PWD.Path)
$dist=[IO.Path]::GetFullPath((Join-Path $root 'dist'))
if($out.StartsWith($dist,[StringComparison]::OrdinalIgnoreCase)){throw "Do not put private evidence in dist."}
if(Test-Path -LiteralPath $out){throw 'Use a new private directory.'}
$os=Get-CimInstance Win32_OperatingSystem
$build=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR).UBR
$admin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$exeHash=(Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash
$errors=[System.Collections.Generic.List[string]]::new()
function Read-WindowsTable([string]$Kind,[scriptblock]$Action) {
    try{& $Action}catch{$errors.Add("$Kind | $($_.Exception.GetType().Name)")}
}
# Load modules before measuring. No traffic is generated or captured.
foreach($n in 'NetAdapter','NetTCPIP'){
    try{Import-Module -Name $n -ErrorAction Stop}catch{$errors.Add("$n | import unavailable")}
}
if ($Scope -eq 'vpn') {
    . (Join-Path $PSScriptRoot 'Vpn-Reference.ps1')
    $vpnBefore = @(Get-ActiveTunnelReference)
    if (!$vpnBefore.Count) { throw 'BLOCKED. No active addressed tunnel identified by Windows .NET.' }
}
$begin=Get-Date
$start=[Diagnostics.ProcessStartInfo]::new()
$start.FileName=$exePath
$start.UseShellExecute=$false
$start.CreateNoWindow=$true
$start.WindowStyle='Hidden'
foreach($s in @('--local-audit','--out',$out,'--scope',$Scope,'--seconds',"$Seconds")){$start.ArgumentList.Add($s)}
if($RepeatFrom){$start.ArgumentList.Add('--repeat-from');$start.ArgumentList.Add((Resolve-Path -LiteralPath $RepeatFrom).Path)}
$job=[Diagnostics.Process]::Start($start)
$stamp1=Get-Date
$net=@(Read-WindowsTable 'Get-NetAdapter' { Get-NetAdapter -IncludeHidden -ErrorAction Stop })
$addresses=@(Read-WindowsTable 'Get-NetIPAddress' { Get-NetIPAddress -ErrorAction Stop })
$interfaces=@(Read-WindowsTable 'Get-NetIPInterface' { Get-NetIPInterface -ErrorAction Stop })
$neighbors=@(Read-WindowsTable 'Get-NetNeighbor' { Get-NetNeighbor -ErrorAction Stop })
$routes=@(Read-WindowsTable 'Get-NetRoute' { Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop })
$tcp=@(Read-WindowsTable 'Get-NetTCPConnection' { Get-NetTCPConnection -ErrorAction Stop })
$udp=@(Read-WindowsTable 'Get-NetUDPEndpoint' { Get-NetUDPEndpoint -ErrorAction Stop })
$netProps=[Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
$dotUdp=@(Read-WindowsTable "UDP .NET" { $netProps.GetActiveUdpListeners() | ForEach-Object {[PSCustomObject]@{LocalAddress=$_.Address.ToString();LocalPort=$_.Port}} })
$dotTcp=@(Read-WindowsTable "TCP .NET" { $netProps.GetActiveTcpConnections() | ForEach-Object {[PSCustomObject]@{LocalAddress=$_.LocalEndPoint.Address.ToString();LocalPort=$_.LocalEndPoint.Port}}; $netProps.GetActiveTcpListeners() | ForEach-Object {[PSCustomObject]@{LocalAddress=$_.Address.ToString();LocalPort=$_.Port}} })
$bound=@($tcp|Where-Object State -eq 'Bound').Count
$stamp2=Get-Date
if(!$job.WaitForExit(($Seconds+150)*1000)){throw "Time limit exceeded. Check process."}
if($job.ExitCode -ne 0){throw "Local test EXE returned $($job.ExitCode)."}
$elapsed=((Get-Date)-$begin).TotalSeconds
$d=Get-Content -LiteralPath (Join-Path $out "LocalAudit.json") -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable -DateKind String
$loc=$d.local
$ending=Get-Content -LiteralPath (Join-Path $out 'Process.json') -Raw|ConvertFrom-Json -AsHashtable
$reopen=Get-Content -LiteralPath (Join-Path $out 'Reopen.json') -Raw|ConvertFrom-Json -AsHashtable
if(!$reopen.matching_layout_on_reopen -or !$reopen.matching_topology_on_reopen -or $reopen.duplicate_link_ids -ne 0){throw 'Inconsistent layout or duplicate links after reopening.'}
if($Scope -eq 'two' -and $loc.cards.Count -ne 2){throw 'Expected two cards.'}
if($Scope -eq 'ethernet' -and $loc.cards.Count -ne 1){throw 'Expected one active Ethernet card.'}
if($d.project -ne 'Test lokalny' -or $d.register.sources.Count -ne 0 -or $d.register.assets.Count -ne 0){throw 'The passive project contains unrelated data.'}
if($ending.peak_working_set -lt $d.peak_working_set){throw 'Invalid working set measurement.'}
if((Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash -ne $exeHash){throw 'The executable changed during the test.'}
$job.Dispose()
$cardIds=@($loc.cards | ForEach-Object {$_.index})
$fresh=@($neighbors | Where-Object {$_.InterfaceIndex -in $cardIds})
$rTable=@($routes | Where-Object {$_.InterfaceIndex -in $cardIds})
function ConvertTo-PlainAddress([string]$Address){
    return ($Address -replace '%[0-9]+(?=/|$)','').ToLowerInvariant()
}
function ConvertTo-ScopedEndpoint([string]$Address) {
    $ip = [Net.IPAddress]::Parse($Address)
    if ($ip.IsIPv6LinkLocal) {return $ip.ToString().ToLowerInvariant()}
    return ConvertTo-PlainAddress $Address
}
function Get-DiffSummary([object[]]$A,[object[]]$B){
    $left=@($A|Sort-Object -Unique)
    $right=@($B|Sort-Object -Unique)
    $diff=@(Compare-Object -ReferenceObject $left -DifferenceObject $right)
    return [ordered]@{exe=$A.Count;windows=$B.Count;exe_only=@($diff|Where-Object SideIndicator -eq '<=').Count;windows_only=@($diff|Where-Object SideIndicator -eq '=>').Count}
}
$byIndex=@{}
foreach($card in $loc.cards){$byIndex[$card.guid]=$card.index}
$checks=[ordered]@{}
if ($Scope -eq 'vpn') {
    $before = @($vpnBefore | ForEach-Object {"$($_.Identifier)|$($_.Index)"})
    $after = @(Get-ActiveTunnelReference | ForEach-Object {"$($_.Identifier)|$($_.Index)"})
    $observed = @($loc.cards | ForEach-Object {"$($_.guid)|$($_.index)"})
    if (!$observed.Count -or !$after.Count) { throw 'BLOCKED. A tunnel was disconnected.' }
    $checks['VPN .NET begin']=Get-DiffSummary $observed $before
    $checks['VPN .NET end']=Get-DiffSummary $observed $after
    if ((Compare-Object $observed $after) -or (Compare-Object $observed $before)) {
        throw 'Tunnel scope differs from the independent local Windows observation.'
    }
}
$checks['Adresy kart']=Get-DiffSummary @($loc.cards|ForEach-Object {$i=$_.index;foreach($ip in $_.ips){$pair=$ip -split '/';"$i|$(ConvertTo-PlainAddress $pair[0])/$($pair[1])"}}) @($addresses|Where-Object InterfaceIndex -in $cardIds|ForEach-Object {"$($_.InterfaceIndex)|$(ConvertTo-PlainAddress $_.IPAddress)/$($_.PrefixLength)"})
foreach($family in 4,6){
    $checks["Sąsiedzi IPv$family"]=Get-DiffSummary @($loc.neighbors | Where-Object {$_.ip.Contains(':') -eq ($family -eq 6)} | ForEach-Object {"$($byIndex[$_.guid])|$(ConvertTo-PlainAddress $_.ip)"}) @($fresh|Where-Object {$_.IPAddress.Contains(':') -eq ($family -eq 6)}|ForEach-Object {"$($_.InterfaceIndex)|$(ConvertTo-PlainAddress $_.IPAddress)"})
    $checks["Trasy IPv$family"]=Get-DiffSummary @($loc.routes|Where-Object {$_.prefix.Contains(':') -eq ($family -eq 6)}|ForEach-Object {"$($byIndex[$_.guid])|$(ConvertTo-PlainAddress $_.prefix)|$(ConvertTo-PlainAddress $_.next_hop)"}) @($rTable|Where-Object {$_.DestinationPrefix.Contains(':') -eq ($family -eq 6)}|ForEach-Object {"$($_.InterfaceIndex)|$(ConvertTo-PlainAddress $_.DestinationPrefix)|$(ConvertTo-PlainAddress $_.NextHop)"})
}
$ips=@($loc.cards|ForEach-Object {foreach($ip in $_.ips){ConvertTo-ScopedEndpoint ($ip -split '/')[0]}})
$numbers=@($ips|ForEach-Object {ConvertTo-PlainAddress $_})
$allSockets=@($loc.sockets)+@($loc.review)
foreach($source in 'TCP CIM','UDP CIM','TCP .NET','UDP .NET'){
    $p=$source.Substring(0,3)
    $baseline=switch($source){'TCP CIM'{$tcp | Where-Object State -ne 'Bound'} 'UDP CIM'{$udp} 'TCP .NET'{$dotTcp} 'UDP .NET'{$dotUdp}}
    $keys=@($allSockets|Where-Object proto -eq $p|ForEach-Object {"$(ConvertTo-ScopedEndpoint $_.ip)|$($_.port)"})
    $external=@($baseline | Where-Object { (ConvertTo-ScopedEndpoint $_.LocalAddress) -in $ips -or $_.LocalAddress -in @('0.0.0.0','::') }|ForEach-Object {"$(ConvertTo-ScopedEndpoint $_.LocalAddress)|$($_.LocalPort)"})
    if($source -eq 'UDP CIM'){$keys=@($keys|Sort-Object -Unique);$external=@($external|Sort-Object -Unique)}
    $checks[$source]=Get-DiffSummary $keys $external
    # Keep IPv4 and IPv6 distinct even when the port number is the same.
    $missing=@($keys|Sort-Object -Unique|Where-Object {$_ -notin $external})
    $matched=0
    $specific=0
    foreach($row in $missing){
        $address,$port=$row -split '\|',2
        if($address -eq '0.0.0.0'){
            if("::|$port" -in $external){$matched++}
        }elseif($address -eq '::'){
            if("0.0.0.0|$port" -in $external){$matched++}
        }else{$specific++}
    }
    $checks[$source].otherZone=@($baseline|Where-Object{
        (ConvertTo-PlainAddress $_.LocalAddress) -in $numbers -and
        (ConvertTo-ScopedEndpoint $_.LocalAddress) -notin $ips
    }).Count
    $checks[$source].wildcardAlternative=$matched
    $checks[$source].specificMissing=$specific
    $checks[$source].wildcardUnpaired=$missing.Count-$specific-$matched
    if($missing.Count -ne $checks[$source].exe_only){throw 'Mismatch in endpoint comparison.'}
}
$summary=[ordered]@{os=$os.Caption;build="$($os.Version).$build";elevated=$admin;session=if([Environment]::GetEnvironmentVariable('SESSIONNAME') -like 'RDP*'){'RDP'}else{'lokalna lub nierozstrzygnięta'};version=$d.version;sha256=$exeHash;start=$begin.ToString("o");referenceStart=$stamp1.ToString("o");referenceEnd=$stamp2.ToString("o");seconds=[Math]::Round($elapsed,2);workingSetMiB=[Math]::Round($ending.peak_working_set/1MB,2);privateEndMiB=[Math]::Round($ending.private_bytes/1MB,2);cpuMs=[Math]::Round($ending.cpu_ms,1);reopen=$reopen;scope=$Scope;windowSeconds=$Seconds;program=$loc.nmap.state;cards=$loc.cards.Count;netAdapter=$net.Count;netIpInterface=@($interfaces.InterfaceIndex|Sort-Object -Unique).Count;lost=$loc.lost.Count;issues=$loc.issues.Count;unknown=$loc.unassigned;wildcard=$loc.review.Count;listeners=@($loc.sockets|Where-Object state -eq 'Listen').Count;udp=@($loc.sockets|Where-Object proto -eq 'UDP').Count;importedServices=0;observedHosts=$d.register.assets.Count;totalCache=$loc.neighbors.Count;stale=@($loc.neighbors|Where-Object state -eq 'Stale').Count;uniqueIp=@($loc.neighbors.ip|Where-Object {$_}|Sort-Object -Unique).Count;uniqueMac=@($loc.neighbors.mac|Where-Object {$_ -and $_ -notmatch '^(00:)+00$'}|Sort-Object -Unique).Count;routes=$loc.routes.Count;gateways=@($loc.cards | ForEach-Object {$_.gateways}).Count;boundCim=$bound;checks=$checks;errors=$errors.ToArray();interfaces=@();strength=[ordered]@{}}
foreach($c in 'Field','Strong','Probable','Unknown','Conflict'){$summary.strength[$c]=@($d.topology.links|Where-Object confidence -eq $c).Count}
$summary.valid=0
$summary.intervals=0
$summary.duplicatesIp=$summary.totalCache-$summary.uniqueIp
$summary.duplicateKeys=$summary.totalCache-@($loc.neighbors | ForEach-Object {"$($_.guid)|$($_.ip)"} | Sort-Object -Unique).Count
$summary.wildcardListeners=@($loc.review | Where-Object state -eq 'Listen').Count
$summary.totalIp=@($ips|Sort-Object -Unique).Count
$summary.uniqueGateways=@($loc.cards|ForEach-Object {$_.gateways}|Where-Object {$_}|Sort-Object -Unique).Count
$summary.partial=[bool]$loc.incomplete
$summary.vpnContext=$VpnContext
$summary.ethernetUp=@($loc.cards|Where-Object {$_.kind -eq 'Ethernet' -and $_.status -eq 1 -and $_.physical}).Count
$summary.relations=@($d.topology.links|Group-Object -Property layer,confidence|ForEach-Object {[ordered]@{layer=$_.Group[0].layer;strength=$_.Group[0].confidence;n=$_.Count}})
$lines=[System.Collections.Generic.List[string]]::new()
$lines.Add("# Test lokalny • walidacja prywatna")
$lines.Add("")
$lines.Add("Badanie $($summary.start), $($summary.os) $($summary.build), sesja $($summary.session), podwyższone uprawnienia procesu $admin. Wersja $($d.version), SHA-256 $exeHash.")
$lines.Add("")
if($VpnContext -eq 'Reported'){
    $lines.Add("Przed pomiarem zgłoszono korzystanie z VPN. Nie badano trasy rzeczywistych połączeń ani ciągłości sesji. Zestawienie dotyczy interfejsów lokalnych. Pomiary łącza fizycznego i wirtualnego mogą się pokrywać, a stan tras i gniazd może zmieniać się podczas pracy.")
    $lines.Add("")
}
$lines.Add("Profil Własny z wydaniami SUM i TECH, zakres $Scope, okno $Seconds s, czas procesu z ponownym odczytem $($summary.seconds) s, szczyt working set po zapisaniu JSON $($summary.workingSetMiB) MiB, prywatne na końcu $($summary.privateEndMiB) MiB, CPU $($summary.cpuMs) ms. Stan Nmap $($loc.nmap.state), brak folderu importu, brak raportu XML. Dostępne źródła to lokalne tabele i liczniki. Nie wykonano rejestracji, prób sieciowych ani kontroli online.")
$lines.Add("")
$lines.Add("| Karta | Stan | GUID zgodny z Get-NetAdapter | IP | Bramy | Sąsiedzi | Unik. IP / MAC z cache | Trasy | TCP / nasłuchy / UDP | Poprawne / wszystkie odstępy | Status pomiaru |")
$lines.Add("|---|---|---|---:|---:|---:|---|---:|---|---:|---|")
foreach($a in $loc.cards){
    $nb=@($loc.neighbors | Where-Object guid -eq $a.guid)
    $rt=@($loc.routes | Where-Object guid -eq $a.guid)
    $so=@($loc.sockets | Where-Object guid -eq $a.guid)
    $guidok=@($net | Where-Object { "$($_.InterfaceGuid)".Trim('{}') -eq $a.guid -and $_.ifIndex -eq $a.index}).Count -gt 0
    $s=[ordered]@{id="K{0:d2}" -f ($summary.interfaces.Count+1);kind=$a.kind;status=$a.status;confirmed=$guidok;prefixes=@($a.ips|ForEach-Object {($_ -split '/')[-1]});ip=$a.ips.Count;gateways=$a.gateways.Count;neighbors=$nb.Count;uniqueIp=@($nb|ForEach-Object ip|Sort-Object -Unique).Count;uniqueMac=@($nb|ForEach-Object mac|Where-Object {$_ -and $_ -notmatch '^(00:)+00$'}|Sort-Object -Unique).Count;routes=$rt.Count;tcp=@($so|Where-Object proto -eq 'TCP').Count;listeners=@($so|Where-Object state -eq 'Listen').Count;udp=@($so|Where-Object proto -eq 'UDP').Count;samples=@($loc.rates[$a.guid]|Where-Object {$_}).Count}
    $s.valid=@($loc.rates[$a.guid]|Where-Object {$_ -and !$_.event}).Count
    $s.sampleState=$loc.states[$a.guid]
    $s.visible=$a.addresses_ok
    $s.stale=@($nb|Where-Object state -eq 'Stale').Count
    $s.physical=$a.physical
    $s.routesWindows=@($rTable|Where-Object InterfaceIndex -eq $a.index).Count
    $s.neighborsWindows=@($fresh|Where-Object InterfaceIndex -eq $a.index).Count
    $s.ipWindows=@($addresses|Where-Object InterfaceIndex -eq $a.index).Count
    $summary.valid+=$s.valid
    $summary.intervals+=$s.samples
    $summary.interfaces+=$s
    $lines.Add("| $($s.id) · $($s.kind) | $($s.status) | $guidok | $($s.ip) | $($s.gateways) | $($s.neighbors) | $($s.uniqueIp) / $($s.uniqueMac) | $($s.routes) | $($s.tcp) / $($s.listeners) / $($s.udp) | $($s.valid) / $($s.samples) | $($s.sampleState) |")
}
$lines.Add("")
$lines.Add("Stan operacyjny 1 oznacza łącze aktywne, 2 nieaktywne, 5 uśpione, 6 nieobecne, 7 brak niższej warstwy. Get-NetAdapter zgłosił $($summary.netAdapter) pozycji. Get-NetIPInterface obejmuje $($summary.netIpInterface) różnych indeksów. Dostawcy CIM i IP Helper mogą inaczej uwzględniać interfejsy ukryte, systemowe i bez IP.")
$lines.Add("")
$lines.Add("Pomiary porównawcze $($summary.referenceStart) – $($summary.referenceEnd). Odczyty wykonano oddzielnie. Trasy porównano po interfejsie, prefiksie i następnym skoku, sąsiadów po indeksie i adresie, gniazda po protokole i lokalnym punkcie końcowym. Dwie pierwsze kolumny zawierają rekordy, dwie następne różnice zbiorów kluczy. Zmiany sesji i wpisów cache pomiędzy odczytami są możliwe.")
$lines.Add("")
$lines.Add("Porównanie TCP CIM pomija $bound gniazd Bound bez stanu połączenia w tabeli IP Helper. UDP CIM liczy różne lokalne punkty, .NET zachowuje powtórzenia. Te zestawienia są osobne, surowych wierszy EXE nie usunięto.")
$lines.Add("")
$lines.Add("| Źródło | EXE | Windows | Tylko EXE | Tylko Windows |")
$lines.Add("|---|---:|---:|---:|---:|")
foreach($k in $checks.Keys){$m=$checks[$k];$lines.Add("| $k | $($m.exe) | $($m.windows) | $($m.exe_only) | $($m.windows_only) |")}
$lines.Add("")
$lines.Add("Dodatkowe punkty EXE względem osobnych odczytów poniżej. Zgodność numeru portu na adresie dowolnym w drugiej rodzinie nie rozstrzyga tożsamości gniazda ani dostępności usługi. Różnice zachowano w tabeli powyżej.")
$lines.Add("")
$lines.Add("| Odczyt | Adres konkretnej karty | Adres dowolny z tym samym portem drugiej rodziny | Pozostałe adresy dowolne |")
$lines.Add("|---|---:|---:|---:|")
foreach($source in 'TCP CIM','UDP CIM','TCP .NET','UDP .NET'){
    $m=$checks[$source]
    $lines.Add("| $source | $($m.specificMissing) | $($m.wildcardAlternative) | $($m.wildcardUnpaired) |")
}
$lines.Add("")
$lines.Add("Wpisy Stale $($summary.stale), nieprzypisane $($summary.unknown), wildcard $($summary.wildcard), w tym TCP Listen $(@($loc.review|Where-Object state -eq 'Listen').Count). Lokalnych nasłuchów przypisanych do kart $($summary.listeners), UDP $($summary.udp). Usługi z importu i skorelowane urządzenia obiektu — brak danych. Przypisanie portów przełączników i fizyczne sąsiedztwo — brak danych. Domyślna trasa nie dowodzi dostępu do Internetu.")
$lines.Add("")
$lines.Add("Cache zawiera $($summary.totalCache) pozycji i $($summary.uniqueIp) różnych adresów IP, w tym adresy grupowe i powtórzenia między domenami. Różnych niezerowych adresów łącza $($summary.uniqueMac), również multicast i broadcast. Adresy nie są tożsame z urządzeniami. Relacje dotyczą wyłącznie badanych projekcji.")
$lines.Add("")
$lines.Add("Adresy IP na interfejsach po normalizacji strefy $($summary.totalIp). Powtórzenia IP w cache między interfejsami lub na tej samej karcie $($summary.duplicatesIp). Powtórzenia pary karta–IP $($summary.duplicateKeys). Wpisy bram $($summary.gateways), różne adresy $($summary.uniqueGateways).")
$lines.Add("")
$lines.Add("Poprawne przedziały z liczników $($summary.valid) z $($summary.intervals). Liczniki dotyczą oddzielnych interfejsów, w tym wirtualnych. Nie wolno ich sumować jako unikalnego ruchu.")
$lines.Add("")
$lines.Add("| Warstwa | Siła dowodu | Relacje |")
$lines.Add("|---|---|---:|")
foreach($group in $summary.relations){$lines.Add("| $($group.layer) | $($group.strength) | $($group.n) |")}
$lines.Add("")
$lines.Add("Wszystkie projekcje tego widoku. Terenowe $($summary.strength.Field), silne $($summary.strength.Strong), prawdopodobne $($summary.strength.Probable), nieustalone $($summary.strength.Unknown), konflikt $($summary.strength.Conflict). Mocny dowód trasy systemowej określa tylko wpis tablicy. Żaden z tych wpisów nie potwierdza kabla ani dostępu do Internetu.")
$lines.Add("")
$lines.Add("Po ponownym otwarciu zgodność układu $($reopen.matching_layout_on_reopen), grafu $($reopen.matching_topology_on_reopen), duplikaty UUID relacji $($reopen.duplicate_link_ids), migawek $($reopen.snapshot_count), dokumentów $($reopen.reports_verified).")
if($RepeatFrom){$lines.Add("Identyfikatory węzłów wspólne z poprzednim pomiarem $($reopen.shared_node_ids_vs_prior).")}
$lines.Add("")
$lines.Add("Suma kontrolna SHA-256 każdego lokalnego wyniku")
$lines.Add("")
foreach($name in 'LocalAudit.pdf','LocalAudit.json','LocalTopology.svg','Test lokalny.nexora','Reopen.json','Process.json'){
    $digest=(Get-FileHash -LiteralPath (Join-Path $out $name)).Hash
    $lines.Add("* $name • $digest")
}
foreach($err in ($errors.ToArray()+@($loc.issues))){$lines.Add("* $err")}
$lines | Set-Content -LiteralPath (Join-Path $out 'LocalValidation.md') -Encoding utf8
$summary | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $out 'summary.json') -Encoding utf8
[pscustomobject]$summary | Select-Object os,build,cards,seconds,workingSetMiB,program,totalCache,routes,listeners,udp,wildcard,unknown,issues | Format-List

