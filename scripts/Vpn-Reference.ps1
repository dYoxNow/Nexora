# Local evidence only. No lookup of servers, connection files or RAS profiles.
function Get-ActiveTunnelReference {
    $items = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
    foreach ($item in $items) {
        $type = [int]$item.NetworkInterfaceType
        if ($item.OperationalStatus -ne 'Up' -or $type -eq 24) {continue}
        $description = $item.Description + ' ' + $item.Name
        if ($description -match 'isatap|6to4|teredo|ip-https') {continue}
        if ($type -notin 23,131 -and $description -notmatch 'vpn|tunnel|tunel|fortinet|forti.?client|ip.?sec|l2tp|sstp|tap-win|wintun|wireguard|ikev2|ovpn.dco') {continue}
        $props = $item.GetIPProperties()
        $addresses = @($props.UnicastAddresses | Where-Object {
            $ip=$_.Address
            ($ip.ToString()) -notmatch '^(169\.254\.|0\.0\.0\.0$|255\.255\.255\.255$|::$)' -and
            -not [Net.IPAddress]::IsLoopback($ip) -and -not $ip.IsIPv6LinkLocal -and -not $ip.IsIPv6Multicast -and -not $ip.IsIPv4MappedToIPv6
        })
        if ($addresses.Count -lt 1) {continue}
        $ifindex = if ($item.Supports([Net.NetworkInformation.NetworkInterfaceComponent]::IPv4)) {
            $props.GetIPv4Properties().Index
        } else {
            $props.GetIPv6Properties().Index
        }
        [PSCustomObject]@{Identifier=([guid]$item.Id).ToString('D');Index=$ifindex;Family=$type;Usable=$addresses.Count}
    }
}

