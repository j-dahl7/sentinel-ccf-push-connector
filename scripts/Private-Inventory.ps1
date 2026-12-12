# Resolve only the initial resource ID against public ARM. Every continuation
# must preserve this origin and exact collection path.
function Get-PagedAzRestValues {
    param([Parameter(Mandatory)][string]$InitialUrl)
    $origin = 'https://management.azure.com'
    if (-not $InitialUrl.StartsWith("/subscriptions/$subscriptionId/", [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Inventory is outside the verified subscription.'
    }
    $nextUrl = $origin + $InitialUrl
    $collection = ([uri]$nextUrl).AbsolutePath
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    while ($null -ne $nextUrl) {
        $parsed = $null
        if (-not [uri]::TryCreate($nextUrl, [UriKind]::Absolute, [ref]$parsed) -or
            $parsed.Scheme -ne 'https' -or $parsed.Host -ne 'management.azure.com' -or
            -not $parsed.IsDefaultPort -or $parsed.UserInfo -or $parsed.Fragment -or
            $parsed.AbsolutePath -cne $collection -or $nextUrl.Contains('\')) {
            throw 'Azure returned an untrusted pagination URL.'
        }
        if ($seen.Count -ge 100 -or -not $seen.Add($parsed.AbsoluteUri)) {
            throw 'Azure inventory repeated or exceeded the page bound.'
        }
        $page = az rest --method GET --subscription $subscriptionId --url $parsed.AbsoluteUri --output json | ConvertFrom-Json -NoEnumerate
        if ($LASTEXITCODE -ne 0 -or $page -isnot [pscustomobject] -or $page.value -isnot [array]) {
            throw 'Invalid Azure inventory value array.'
        }
        foreach ($item in $page.value) {
            if ($item.name -isnot [string] -or [string]::IsNullOrWhiteSpace($item.name) -or
                $item.name -match '[/\\%?#]' -or -not $names.Add($item.name) -or
                ($null -ne $item.id -and ($item.id -isnot [string] -or $item.id -ne "$collection/$($item.name)"))) {
                throw 'Missing, duplicate or mismatched Azure inventory identity.'
            }
            $item
        }
        $nextUrl = $page.nextLink
        if ($null -ne $nextUrl -and ($nextUrl -isnot [string] -or [string]::IsNullOrWhiteSpace($nextUrl))) {
            throw 'Invalid Azure inventory continuation.'
        }
    }
}

function Get-GroupInventory {
    param([string]$ResourceType)
    $filter = @()
    if ($ResourceType) { $filter = @('--resource-type', $ResourceType) }
    $resources = az resource list --resource-group $ResourceGroup --subscription $subscriptionId @filter --output json | ConvertFrom-Json -NoEnumerate
    if ($LASTEXITCODE -ne 0 -or $resources -isnot [array]) { throw 'Invalid resource group inventory.' }
    $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($resource in $resources) {
        if ($resource.id -isnot [string] -or -not $resource.id.StartsWith("$groupId/providers/", [StringComparison]::OrdinalIgnoreCase) -or
            $resource.id -match '[\\?#]|\.\.' -or -not $ids.Add($resource.id) -or
            ($ResourceType -and ($resource.type -ne $ResourceType -or $resource.name -isnot [string] -or
                $resource.name -match '[/\\%?#]' -or $resource.id -ne "$groupId/providers/$ResourceType/$($resource.name)"))) {
            throw 'Unexpected, ambiguous or out-of-scope resource inventory.'
        }
        $resource
    }
}
