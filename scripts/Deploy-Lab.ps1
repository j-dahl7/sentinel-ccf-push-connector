#Requires -Version 7.6

<#
.SYNOPSIS
    Deploys the CCF Push Connector Lab.

.DESCRIPTION
    Validates a CCF Push artifact set and deploys its owned Sentinel sandbox:
    1. Infrastructure (Bicep: Log Analytics workspace + Sentinel onboarding)
    2. Sentinel onboarding state
    3. Local CCF Push artifacts (validated, not packaged or installed)
    4. Sentinel analytics rules (5 scheduled rules for botnet C2 detection)
    5. Sentinel workbook (Threat Intelligence Dashboard)

    The four connector artifacts must be packaged and deployed with Microsoft's
    current Azure-Sentinel solution tooling before the portal deployment button
    can provision the DCE, DCR, custom table, and Entra app. This script does
    not download or execute that external tooling.

    Then run Send-ThreatIntel.py with the provided credentials.

.PARAMETER Location
    Azure region (default: eastus).

.PARAMETER ProjectName
    Resource naming prefix (default: ccf-push-lab).

.PARAMETER SkipSentinel
    Skip deploying analytics rules and workbook.

.PARAMETER EnableSentinelRules
    Deploy analytics rules enabled. Rules are disabled by default so the lab
    cannot create incidents until an operator has reviewed the queries.

.PARAMETER Destroy
    Tear down all lab resources.

.PARAMETER WhatIf
    Preview the target resource group operation without changing Azure.

.EXAMPLE
    ./scripts/Deploy-Lab.ps1 -Location "eastus" -WhatIf

    Previews the deployment from the checkout root without changing Azure
    resources or local state.

.EXAMPLE
    ./scripts/Deploy-Lab.ps1 -Location "eastus"

    After reading the preview, deploys the owned sandbox with the analytics
    rules disabled.

.EXAMPLE
    ./scripts/Deploy-Lab.ps1 -Destroy -WhatIf

    Previews the cleanup; no resources are deleted.

.EXAMPLE
    ./scripts/Deploy-Lab.ps1 -Destroy

    After reviewing the cleanup preview, deletes the exact owner-tagged
    resource group and verifies that it is gone.
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()]
    [string]$Location = 'eastus',

    [Parameter()]
    [string]$ProjectName = 'ccf-push-lab',

    [Parameter()]
    [switch]$SkipSentinel,

    [Parameter()]
    [switch]$EnableSentinelRules,

    [Parameter()]
    [switch]$Destroy
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LabRoot = Split-Path -Parent $ScriptDir
$StatePath = Join-Path $LabRoot ".ccf-push-lab-state-$ProjectName.json"
$ResourceGroup = "$ProjectName-rg"
$WorkspaceName = "$ProjectName-law"
$ConnectorDefinitionName = 'FeodotrackerCCFPush'
$WorkbookDisplayName = 'Threat Intelligence Dashboard'

if ($ProjectName -notmatch '^[a-z0-9][a-z0-9-]{2,30}[a-z0-9]$') {
    throw 'ProjectName must be 4-32 lowercase letters, numbers, or hyphens, and cannot begin or end with a hyphen.'
}

function Write-JsonAtomic {
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [object]$Value
    )

    $temporaryPath = "$Path.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        [System.IO.File]::WriteAllText(
            $temporaryPath,
            ($Value | ConvertTo-Json -Depth 12),
            [System.Text.UTF8Encoding]::new($false)
        )
        Move-Item -LiteralPath $temporaryPath -Destination $Path -Force
    }
    finally {
        if (Test-Path -LiteralPath $temporaryPath) {
            Remove-Item -LiteralPath $temporaryPath -Force
        }
    }
}

function Get-AzureResourceGroup {
    param([Parameter(Mandatory)] [string]$Name)

    $previousPreference = $PSNativeCommandUseErrorActionPreference
    try {
        $PSNativeCommandUseErrorActionPreference = $false
        $existsOutput = az group exists --name $Name --subscription $subscriptionId --output tsv
        if ($LASTEXITCODE -ne 0) {
            throw "Azure group existence lookup failed for '$Name'; refusing to treat a failed read as absence."
        }
        $exists = ($existsOutput -join "`n").Trim()
        if ($exists -ceq 'false') { return $null }
        if ($exists -cne 'true') {
            throw "Azure returned an unexpected group-existence response for '$Name'."
        }
        $json = az group show --name $Name --subscription $subscriptionId --output json
        if ($LASTEXITCODE -ne 0) {
            throw "Azure group state lookup failed for '$Name'; refusing to continue with incomplete state."
        }
        try { $group = ($json -join "`n") | ConvertFrom-Json }
        catch { throw "Azure returned invalid group state for '$Name'." }
        if ($group -isnot [pscustomobject] -or $group.name -isnot [string] -or $group.name -ne $Name) {
            throw "Azure returned invalid group state for '$Name'."
        }
        return $group
    }
    finally {
        $PSNativeCommandUseErrorActionPreference = $previousPreference
    }
}

function Get-LabResourceGuid {
    param([Parameter(Mandatory)] [string]$ResourceKey)

    $seed = "$($script:state.ownerToken)|$ResourceKey"
    $hash = [System.Security.Cryptography.SHA256]::HashData(
        [System.Text.Encoding]::UTF8.GetBytes($seed)
    )
    return [guid]::new([byte[]]$hash[0..15]).ToString()
}

. (Join-Path $ScriptDir 'Private-Inventory.ps1')

function Assert-StateMatchesAccount {
    param(
        [Parameter(Mandatory)] [object]$State,
        [Parameter(Mandatory)] [object]$Account
    )

    if ($State -isnot [pscustomobject] -or $State.subscriptionId -isnot [string] -or $State.tenantId -isnot [string] -or
        $State.ownerToken -isnot [string] -or $State.schemaVersion -ne 1 -or
        $State.projectName -ne $ProjectName -or
        $State.resourceGroup -ne $ResourceGroup -or
        $State.workspaceName -ne $WorkspaceName -or
        $State.subscriptionId -ne $Account.id -or
        $State.tenantId -ne $Account.tenantId -or
        $State.ownerToken -notmatch '^[0-9a-fA-F-]{36}$') {
        throw "State file '$StatePath' does not match this project, subscription, tenant, or ownership schema. Refusing to continue."
    }
}

function Assert-OwnedResourceGroup {
    param(
        [Parameter(Mandatory)] [object]$Group,
        [Parameter(Mandatory)] [object]$State
    )

    if ($Group.id -isnot [string] -or $Group.id -ne $groupId -or $Group.tags.'nlzt-owner' -isnot [string] -or
        $Group.name -ne $State.resourceGroup -or $Group.tags.'nlzt-owner' -ne $State.ownerToken) {
        throw "Resource group '$ResourceGroup' exists without this lab's exact ownership token. Refusing to adopt, overwrite, or delete it."
    }
}

function Assert-CleanupInventory {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Inventory)
    $workbookId = Get-LabResourceGuid -ResourceKey 'workbook'
    $expectedWorkbookId = "$groupId/providers/Microsoft.Insights/workbooks/$workbookId"
    foreach ($resource in $Inventory) {
        # Only these two top-level identities are created and tagged by this deployer.
        # Portal-created objects need separate ownership review before group cleanup.
        if ($resource.name -isnot [string] -or $resource.type -isnot [string] -or
            $resource.tags.'nlzt-owner' -isnot [string] -or $resource.tags.'nlzt-owner' -cne $state.ownerToken -or
            $resource.tags.'nlzt-lab' -isnot [string] -or $resource.tags.'nlzt-lab' -cne 'sentinel-ccf-push') {
            throw 'Unverified resource in group. Review portal artifacts and other resources separately. State retained.'
        }
        if ($resource.id -eq $expectedWorkspaceId -and $resource.name -eq $WorkspaceName -and
            $resource.type -eq 'Microsoft.OperationalInsights/workspaces') { continue }
        if ($resource.id -eq $expectedWorkbookId -and $resource.name -eq $workbookId -and
            $state.workbookId -is [string] -and $state.workbookId -eq $workbookId -and
            $resource.type -eq 'Microsoft.Insights/workbooks' -and
            $resource.tags.'hidden-title' -is [string] -and $resource.tags.'hidden-title' -ceq $WorkbookDisplayName) { continue }
        throw 'Unrecognized resource in group. Ownership tags alone are insufficient. State retained.'
    }
}

function Assert-ConnectorArtifacts {
    $connectorRoot = Join-Path $LabRoot 'connector'
    try {
        $definition = Get-Content -LiteralPath (Join-Path $connectorRoot 'connectorDefinition.json') -Raw | ConvertFrom-Json
        $table = Get-Content -LiteralPath (Join-Path $connectorRoot 'table.json') -Raw | ConvertFrom-Json
        $dcr = Get-Content -LiteralPath (Join-Path $connectorRoot 'dcr.json') -Raw | ConvertFrom-Json
        $dataConnector = Get-Content -LiteralPath (Join-Path $connectorRoot 'dataConnector.json') -Raw | ConvertFrom-Json
    }
    catch {
        throw "A required CCF connector artifact is missing or invalid JSON: $($_.Exception.Message)"
    }

    $streamName = 'Custom-FeodoTrackerStream'
    if ($definition -isnot [pscustomobject] -or $table -isnot [pscustomobject] -or
        $dcr -isnot [pscustomobject] -or $dataConnector -isnot [pscustomobject] -or
        $definition.type -ne 'Microsoft.SecurityInsights/dataConnectorDefinitions' -or
        $definition.name -ne $ConnectorDefinitionName -or
        $definition.properties.connectorUiConfig.id -ne $ConnectorDefinitionName -or
        $table.type -ne 'Microsoft.OperationalInsights/workspaces/tables' -or
        $table.name -ne 'FeodoTracker_CL' -or $table.apiVersion -ne '2025-07-01' -or
        $table.properties.schema.name -ne 'FeodoTracker_CL' -or
        @($table.properties.schema.columns | Where-Object { $_.name -eq 'TimeGenerated' -and $_.type -eq 'datetime' }).Count -ne 1 -or
        $dcr.type -ne 'Microsoft.Insights/dataCollectionRules' -or
        -not $dcr.properties.streamDeclarations.$streamName -or
        $dcr.properties.dataFlows[0].outputStream -ne 'Custom-FeodoTracker_CL' -or
        $dataConnector.type -ne 'Microsoft.SecurityInsights/dataConnectors' -or
        $dataConnector.kind -ne 'Push' -or
        $dataConnector.properties.connectorDefinitionName -ne $ConnectorDefinitionName -or
        $dataConnector.properties.dcrConfig.streamName -ne $streamName -or
        $dataConnector.properties.dcrConfig.dataCollectionEndpoint -ne "[[parameters('dcrConfig').dataCollectionEndpoint]" -or
        $dataConnector.properties.dcrConfig.dataCollectionRuleImmutableId -ne "[[parameters('dcrConfig').dataCollectionRuleImmutableId]" -or
        $dataConnector.properties.auth.appId -ne "[[parameters('auth').appId]" -or
        $dataConnector.properties.auth.servicePrincipalId -ne "[[parameters('auth').servicePrincipalId]") {
        throw 'CCF packaging requires matching bare resources and documented escaped runtime expressions, not ARM wrappers or literal placeholders.'
    }
}

function Assert-ConnectorInventory {
    param([string]$WorkspaceResourceId)
    $connectorDefinitions = Get-PagedAzRestValues `
        -InitialUrl "$workspaceResourceId/providers/Microsoft.SecurityInsights/dataConnectorDefinitions?api-version=2022-09-01-preview"
    $expectedConnectorTitle = 'Feodotracker Botnet C2 Feed (CCF Push)'
    $sameTitleConnectors = @($connectorDefinitions | Where-Object {
        $_.properties.connectorUiConfig.title -eq $expectedConnectorTitle
    })
    $exactConnectors = @($connectorDefinitions | Where-Object { $_.name -eq $ConnectorDefinitionName })
    if ($sameTitleConnectors.Count -gt 1) {
        throw "Multiple connector definitions already use title '$expectedConnectorTitle'. Refusing an ambiguous deployment."
    }
    if ($sameTitleConnectors.Count -eq 1 -and $sameTitleConnectors[0].name -ne $ConnectorDefinitionName) {
        throw "A non-lab connector definition already uses title '$expectedConnectorTitle'. Refusing to adopt or overwrite it."
    }
    if ($exactConnectors.Count -gt 1) {
        throw "Multiple connector definitions returned ID '$ConnectorDefinitionName'. Refusing to continue."
    }
    if ($exactConnectors.Count -eq 1 -and (
        $exactConnectors[0].properties.connectorUiConfig.id -ne $ConnectorDefinitionName -or
        $exactConnectors[0].properties.connectorUiConfig.publisher -ne 'Nine Lives, Zero Trust (Lab)' -or
        $exactConnectors[0].properties.connectorUiConfig.title -ne $expectedConnectorTitle
    )) {
        throw "Connector definition '$ConnectorDefinitionName' exists without this lab's exact provenance. Refusing to overwrite it."
    }
    Write-Host "  Connector definition collision check passed" -ForegroundColor Green
    Write-Host '  Local artifacts were validated; this script does not package or install the connector solution.' -ForegroundColor DarkGray

}

function Get-LabRuleDefinitions {
    return @(
        @{
            displayName = "LAB - New Feed Malware Label Observed"
            description = "Selects a malware label present in the last hour but absent from the preceding 14-day workspace lookback. Ingestion gaps and label changes can produce the same result."
            severity    = "High"
            query       = @"
let KnownFamilies = FeodoTracker_CL
    | where TimeGenerated > ago(14d) and TimeGenerated < ago(1h)
    | where isnotempty(malware)
    | distinct malware;
FeodoTracker_CL
| where TimeGenerated > ago(1h)
| summarize arg_max(TimeGenerated, *) by ip_address
| where malware !in (KnownFamilies)
| summarize IndicatorCount = dcount(ip_address), FirstIP = min(ip_address), Countries = make_set(country, 10) by malware
| project TimeGenerated = now(), malware, IndicatorCount, FirstIP, Countries
"@
            queryPeriod    = "P14D"
            tactics        = @()
            techniques     = @()
        },
        @{
            displayName = "LAB - Feed Indicator Count Increase"
            description = "Selects a greater than 50 percent increase in distinct online feed IPs between adjacent 24-hour windows. Feed coverage changes can produce the same result."
            severity    = "Medium"
            query       = @"
let Current = FeodoTracker_CL
    | where TimeGenerated > ago(1d)
    | where status == "online"
    | summarize CurrentCount = dcount(ip_address)
    | extend _key = 1;
let Previous = FeodoTracker_CL
    | where TimeGenerated between (ago(2d) .. ago(1d))
    | where status == "online"
    | summarize PreviousCount = dcount(ip_address)
    | extend _key = 1;
Current | join kind=inner (Previous) on _key
| where PreviousCount > 0
| extend ChangePercent = round(100.0 * (CurrentCount - PreviousCount) / PreviousCount, 1)
| where ChangePercent > 50
| project TimeGenerated = now(), CurrentCount, PreviousCount, ChangePercent
"@
            queryPeriod    = "P2D"
            tactics        = @()
            techniques     = @()
        },
        @{
            displayName = "LAB - Recent Feed Indicators on 443 or 8443"
            description = "Selects recent online feed indicators on ports commonly associated with TLS. Port alone does not prove encryption, evasion, or current compromise."
            severity    = "High"
            query       = @"
FeodoTracker_CL
| where TimeGenerated > ago(1h)
| summarize arg_max(TimeGenerated, *) by ip_address
| where status == "online"
| where port in (443, 8443)
| where last_seen > ago(7d)
| project TimeGenerated, ip_address, port, malware, country, first_seen, last_seen
"@
            tactics        = @()
            techniques     = @()
        },
        @{
            displayName = "LAB - Feed Country Concentration"
            description = "Selects countries associated with at least 10 distinct feed IPs in the last hour. It is a geographic aggregation, not attribution."
            severity    = "Medium"
            query       = @"
FeodoTracker_CL
| where TimeGenerated > ago(1h)
| summarize C2Count = dcount(ip_address), Families = make_set(malware, 10), Ports = make_set(port, 10), SampleIPs = make_set(ip_address, 5) by country
| where C2Count >= 10
| project TimeGenerated = now(), country, C2Count, Families, Ports, SampleIPs
"@
            tactics        = @()
            techniques     = @()
        },
        @{
            displayName = "LAB - Network Traffic Match to Feed Indicator"
            description = "Correlates Feodotracker IPs that the feed labels online and last reported online within seven days with supported network-log fields. A match is a triage lead, not proof of compromise."
            severity    = "High"
            query       = @"
let ActiveC2 = FeodoTracker_CL
    | where TimeGenerated > ago(7d)
    | where status == "online"
    | where last_seen > ago(7d)
    | distinct ip_address, malware;
union isfuzzy=true
    (datatable(TimeGenerated:datetime, SourceIP:string, DestinationIP:string, LogSource:string, Details:string)[]),
    (CommonSecurityLog | where TimeGenerated > ago(1d) | where ingestion_time() > ago(1h) | where isnotempty(DestinationIP) | project TimeGenerated, SourceIP, DestinationIP, LogSource = DeviceProduct, Details = Activity)
| join kind=inner ActiveC2 on `$left.DestinationIP == `$right.ip_address
| project TimeGenerated, SourceIP, DestinationIP, malware, LogSource, Details
"@
            queryPeriod    = "P7D"
            tactics        = @()
            techniques     = @()
        }
    )
}

function Get-CheckedContentInventory {
    param([string]$WorkspaceResourceId, [object[]]$Rules, [bool]$WorkspaceExists)
    $ownerMarker = "[nlzt-owner:$($state.ownerToken)]"
    $existingRules = @()
    if ($WorkspaceExists) {
        $existingRules = @(Get-PagedAzRestValues `
            -InitialUrl "$workspaceResourceId/providers/Microsoft.SecurityInsights/alertRules?api-version=2024-03-01")
    }
    $deprecatedRuleNames = @(
        'LAB - New Botnet Family Detected',
        'LAB - C2 Infrastructure Surge',
        'LAB - High-Confidence Active C2',
        'LAB - Geographic C2 Concentration',
        'LAB - Network Traffic to Known Botnet C2'
    )
    foreach ($deprecatedRuleName in $deprecatedRuleNames) {
        $deprecatedId = Get-LabResourceGuid -ResourceKey "rule:$deprecatedRuleName"
        $deprecatedMatches = @($existingRules | Where-Object { $_.name -eq $deprecatedId })
        if ($deprecatedMatches.Count -eq 1 -and
            ([string]$deprecatedMatches[0].properties.description).Contains($ownerMarker)) {
            throw "An owned rule from the earlier overstated detection set still exists ('$deprecatedRuleName'). Run the exact manifest-bound -Destroy flow, then redeploy; this script will not leave or silently delete it."
        }
    }
    foreach ($rule in $rules) {
        $rule.ruleId = Get-LabResourceGuid -ResourceKey "rule:$($rule.displayName)"
        $sameName = @($existingRules | Where-Object { $_.properties.displayName -eq $rule.displayName })
        $exactId = @($existingRules | Where-Object { $_.name -eq $rule.ruleId })

        if ($sameName.Count -gt 1) {
            throw "Multiple analytics rules already use display name '$($rule.displayName)'. Refusing an ambiguous deployment."
        }
        if ($sameName.Count -eq 1 -and $sameName[0].name -ne $rule.ruleId) {
            throw "A non-lab analytics rule already uses display name '$($rule.displayName)'. Refusing to adopt or overwrite it."
        }
        if ($exactId.Count -gt 1) {
            throw "Multiple analytics rules returned the deterministic ID '$($rule.ruleId)'. Refusing to continue."
        }
        if ($exactId.Count -eq 1) {
            $existingDescription = [string]$exactId[0].properties.description
            if ($exactId[0].properties.displayName -ne $rule.displayName -or -not $existingDescription.Contains($ownerMarker)) {
                throw "Analytics rule '$($rule.ruleId)' exists but its ownership marker does not match this lab. Refusing to overwrite it."
            }
        }
    }

    # Generic inventory includes every category but omits displayName. Hydrate
    # each exact resource, preserving the foreign-ID/category ownership check.
    $workbookInventory = @(Get-GroupInventory -ResourceType 'Microsoft.Insights/workbooks')
    $existingWorkbooks = @(foreach ($item in $workbookInventory) {
        if (-not $item.id -or $item.type -ne 'Microsoft.Insights/workbooks') { throw 'Unexpected workbook inventory shape.' }
        $detail = az rest --method GET --subscription $subscriptionId --url "$($item.id)?api-version=2022-04-01" | ConvertFrom-Json
        if ($detail.id -ne $item.id -or $detail.name -ne $item.name) { throw 'Workbook detail did not match its exact inventoried resource.' }
        $detail
    })
    $sameTitleWorkbooks = @($existingWorkbooks | Where-Object {
        $_.properties.displayName -eq $WorkbookDisplayName -or $_.tags.'hidden-title' -eq $WorkbookDisplayName
    })
    $exactWorkbook = @($existingWorkbooks | Where-Object { $_.name -eq $state.workbookId })
    if ($sameTitleWorkbooks.Count -gt 1) {
        throw "Multiple workbooks already use title '$WorkbookDisplayName'. Refusing an ambiguous deployment."
    }
    if ($sameTitleWorkbooks.Count -eq 1 -and $sameTitleWorkbooks[0].name -ne $state.workbookId) {
        throw "A non-lab workbook already uses title '$WorkbookDisplayName'. Refusing to adopt or overwrite it."
    }
    if ($exactWorkbook.Count -gt 1) {
        throw "Multiple workbooks returned the deterministic ID '$($state.workbookId)'. Refusing to continue."
    }
    if ($exactWorkbook.Count -eq 1 -and (
        $exactWorkbook[0].tags.'nlzt-owner' -ne $state.ownerToken -or
        $exactWorkbook[0].tags.'hidden-title' -ne $WorkbookDisplayName
    )) {
        throw "Workbook '$($state.workbookId)' exists but its ownership marker does not match this lab. Refusing to overwrite it."
    }

    return @{ Rules=$existingRules; Workbook=$exactWorkbook }
}

Write-Host "`n=== CCF Push Connector Lab ===" -ForegroundColor Cyan
Write-Host "Project:        $ProjectName"
Write-Host "Resource Group: $ResourceGroup"
Write-Host "Location:       $Location"
Write-Host ""

# --- Pre-flight checks ---
Write-Host "[0/6] Pre-flight checks..." -ForegroundColor Yellow

$account = az account show --output json | ConvertFrom-Json -NoEnumerate
if ($LASTEXITCODE -ne 0 -or $account.id -isnot [string] -or $account.id -notmatch '^[a-z0-9-]+$' -or
    $account.tenantId -isnot [string] -or [string]::IsNullOrWhiteSpace($account.tenantId)) {
    Write-Error "Not logged in. Run 'az login' first."
}
Write-Host "  Subscription: $($account.name) ($($account.id))" -ForegroundColor DarkGray

$state = $null
if (Test-Path -LiteralPath $StatePath) {
    try {
        $state = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json -NoEnumerate
    }
    catch {
        throw "State file '$StatePath' is unreadable or invalid JSON. Refusing to continue."
    }
    Assert-StateMatchesAccount -State $state -Account $account
}

$subscriptionId = if ($state) { $state.subscriptionId } else { $account.id }
$groupId = "/subscriptions/$subscriptionId/resourceGroups/$ResourceGroup"
$expectedWorkspaceId = "$groupId/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName"
$resourceGroupObject = Get-AzureResourceGroup -Name $ResourceGroup

# --- Destroy ---
if ($Destroy) {
    if (-not $state) {
        throw "Ownership state '$StatePath' is missing. Refusing to delete '$ResourceGroup'."
    }
    if ($resourceGroupObject) {
        Assert-OwnedResourceGroup -Group $resourceGroupObject -State $state
    }

    Write-Host "Cleanup scope $groupId"
    if ($resourceGroupObject) {
        $inventory = @(Get-GroupInventory)
        Write-Host "Top-level inventory count $($inventory.Count)."
        foreach ($resource in $inventory) { Write-Host "  $($resource.id)" }
        try { Assert-CleanupInventory -Inventory $inventory }
        catch {
            if (-not $WhatIfPreference) { throw }
            Write-Warning "Cleanup blocked. $($_.Exception.Message)"
        }
    }
    if (-not $PSCmdlet.ShouldProcess($groupId, 'Delete the exact owner-tagged resource group and wait for completion')) {
        Write-Host "`nCleanup preview complete; no resources were deleted." -ForegroundColor Yellow
        return
    }

    if ($resourceGroupObject) {
        Write-Host "  Deleting owner-tagged resource group: $ResourceGroup"
        $freshGroup = Get-AzureResourceGroup -Name $ResourceGroup
        if (-not $freshGroup) { throw 'Resource group disappeared. State retained for investigation.' }
        Assert-OwnedResourceGroup -Group $freshGroup -State $state
        $currentInventory = @(Get-GroupInventory)
        Assert-CleanupInventory -Inventory $currentInventory
        if ($inventory.Count -ne $currentInventory.Count -or
            @($currentInventory | Where-Object { $_.id -notin $inventory.id }).Count) {
            throw 'Resource group membership changed after review. State retained.'
        }
        az group delete --name $ResourceGroup --subscription $subscriptionId --yes --output none
        if ($LASTEXITCODE -ne 0) { throw 'Group deletion failed. State retained.' }
        az group wait --name $ResourceGroup --deleted --subscription $subscriptionId
        if ($LASTEXITCODE -ne 0) { throw 'Group deletion wait failed. State retained.' }
        if (Get-AzureResourceGroup -Name $ResourceGroup) {
            throw "Azure still reports resource group '$ResourceGroup' after the deletion wait completed. State was retained."
        }
    }
    Remove-Item -LiteralPath $StatePath -Force
    Write-Host "`nCleanup complete. The exact owner-tagged resource group was removed and verified." -ForegroundColor Green
    Write-Host 'Portal-generated tenant objects and GitHub secrets remain manual cleanup items.' -ForegroundColor Yellow
    return
}

Assert-ConnectorArtifacts
Write-Host '  Local CCF artifact consistency: passed' -ForegroundColor DarkGray

if ($resourceGroupObject -and -not $state) {
    throw "Resource group '$ResourceGroup' already exists but ownership state '$StatePath' is missing. Refusing to adopt, overwrite, or delete it."
}
if ($resourceGroupObject) {
    Assert-OwnedResourceGroup -Group $resourceGroupObject -State $state
}

# Enabling is a second deployment phase, after the generated package creates the table.
if ($EnableSentinelRules -and -not $SkipSentinel) {
    if (-not $resourceGroupObject) {
        throw 'Deploy with rules disabled first, package/activate the connector, validate ingestion, then rerun with -EnableSentinelRules.'
    }
    $tables = @(Get-PagedAzRestValues -InitialUrl "$expectedWorkspaceId/tables?api-version=2025-07-01")
    if (@($tables | Where-Object { $_.name -eq 'FeodoTracker_CL' }).Count -ne 1) {
        throw 'FeodoTracker_CL is absent or ambiguous. Activate and validate the packaged connector before enabling rules.'
    }
}

$workspaceExists = $false
if ($resourceGroupObject) {
    $workspaceMatches = @(Get-GroupInventory -ResourceType 'Microsoft.OperationalInsights/workspaces' |
        Where-Object { $_.id -eq $expectedWorkspaceId })
    $workspaceExists = $workspaceMatches.Count -eq 1
    if ($workspaceExists) {
        if ($workspaceMatches[0].tags.'nlzt-owner' -ne $state.ownerToken) {
            throw 'Workspace lacks the verified ownership marker. Refusing to redeploy.'
        }
        Assert-ConnectorInventory -WorkspaceResourceId $expectedWorkspaceId
    }
    if (-not $SkipSentinel) {
        $null = Get-CheckedContentInventory -WorkspaceResourceId $expectedWorkspaceId -Rules @(Get-LabRuleDefinitions) -WorkspaceExists $workspaceExists
    }
}
if (-not $workspaceExists) {
    Write-Host 'New workspace. Connector and rule checks must wait until after provisioning. New group inventory is unavailable before creation.'
}

# Check the interpreter that the printed sender steps (step 6 of the summary) use,
# without making the optional sender prerequisite fatal to Azure preview. On
# Windows, python3 and python can be the Microsoft Store alias, which exits with
# an error when given arguments, so those steps prefer the py launcher.
$sysPy = if (-not $IsWindows) { 'python3' } elseif (Get-Command py -ErrorAction SilentlyContinue) { 'py' } else { 'python' }
if ($sysPy -eq 'py' -and -not (& { $PSNativeCommandUseErrorActionPreference = $false; $null = py --version 2>$null; $LASTEXITCODE -eq 0 })) { $sysPy = 'python' }
$pythonVersion = $null
if (Get-Command $sysPy -ErrorAction SilentlyContinue) {
    $previousPreference = $PSNativeCommandUseErrorActionPreference
    try {
        $PSNativeCommandUseErrorActionPreference = $false
        $candidateVersion = & $sysPy --version
        if ($LASTEXITCODE -eq 0 -and $candidateVersion) {
            $pythonVersion = $candidateVersion
        }
    }
    finally {
        $PSNativeCommandUseErrorActionPreference = $previousPreference
    }
}
if (-not $pythonVersion) {
    Write-Host "  Warning: Python 3 not found as '$sysPy', which the sender steps at the end use. Send-ThreatIntel.py requires Python 3.12+" -ForegroundColor Yellow
} else {
    Write-Host "  Python ($sysPy): $pythonVersion" -ForegroundColor DarkGray
}

if (-not $PSCmdlet.ShouldProcess($ResourceGroup, 'Create or update the exact owner-tagged CCF Push lab')) {
    Write-Host "`nDeployment preview complete; no Azure resources or local state were changed." -ForegroundColor Green
    return
}

if (-not $state) {
    $state = [ordered]@{
        schemaVersion           = 1
        projectName             = $ProjectName
        subscriptionId          = $account.id
        tenantId                = $account.tenantId
        resourceGroup           = $ResourceGroup
        workspaceName           = $WorkspaceName
        ownerToken              = [guid]::NewGuid().ToString()
        connectorDefinitionName = $ConnectorDefinitionName
        workbookId              = $null
        sentinelRulesEnabled    = $null
    }
    $state.workbookId = Get-LabResourceGuid -ResourceKey 'workbook'
    Write-JsonAtomic -Path $StatePath -Value $state
    Write-Host "  Created local ownership state: $StatePath" -ForegroundColor DarkGray
}

# --- Step 1: Deploy infrastructure ---
Write-Host "`n[1/6] Deploying infrastructure (Bicep)..." -ForegroundColor Yellow

if (-not $resourceGroupObject) {
    az group create --subscription $subscriptionId `
        --name $ResourceGroup `
        --location $Location `
        --tags "nlzt-owner=$($state.ownerToken)" 'nlzt-lab=sentinel-ccf-push' `
        --output none
    $resourceGroupObject = Get-AzureResourceGroup -Name $ResourceGroup
    if (-not $resourceGroupObject) {
        throw "Resource group '$ResourceGroup' was not readable after creation."
    }
}
Assert-OwnedResourceGroup -Group $resourceGroupObject -State $state
Write-Host "  Resource group: $ResourceGroup"

$bicepPath = Join-Path $LabRoot 'bicep' 'main.bicep'
$deployment = az deployment group create --subscription $subscriptionId `
    --resource-group $ResourceGroup `
    --template-file $bicepPath `
    --parameters location=$Location projectName=$ProjectName ownerToken=$($state.ownerToken) `
    --output json | ConvertFrom-Json

if (-not $deployment.properties.outputs.workspaceName.value) {
    Write-Error "Bicep deployment failed"
}

$workspaceName = $deployment.properties.outputs.workspaceName.value
$workspaceResourceId = $deployment.properties.outputs.workspaceResourceId.value
if ($workspaceResourceId -isnot [string] -or $workspaceResourceId -ne $expectedWorkspaceId -or $workspaceName -ne $state.workspaceName) {
    throw 'Bicep returned a workspace outside the verified scope.'
}
$workspaceCustomerId = $deployment.properties.outputs.workspaceCustomerId.value
Write-Host "  Workspace: $workspaceName ($workspaceCustomerId)" -ForegroundColor Green

# --- Step 2: Verify Sentinel onboarding from the owned Bicep deployment ---
Write-Host "`n[2/6] Verifying Microsoft Sentinel onboarding..." -ForegroundColor Yellow
$onboardingState = az rest --method GET --subscription $subscriptionId `
    --url "$workspaceResourceId/providers/Microsoft.SecurityInsights/onboardingStates/default?api-version=2024-03-01" `
    | ConvertFrom-Json
if ($onboardingState.name -ne 'default') {
    throw 'The owned Bicep deployment did not return the exact Sentinel onboarding state.'
}
Write-Host "  Sentinel onboarding verified" -ForegroundColor Green

# --- Step 3: Preflight any separately packaged CCF Push connector ---
Write-Host "`n[3/6] Preflighting packaged CCF Push connector state..." -ForegroundColor Yellow
Assert-ConnectorInventory -WorkspaceResourceId $workspaceResourceId

# --- Step 4: Deploy analytics rules ---
if (-not $SkipSentinel) {
    Write-Host "`n[4/6] Deploying Sentinel analytics rules..." -ForegroundColor Yellow

    $rules = @(Get-LabRuleDefinitions)
    $ownerMarker = "[nlzt-owner:$($state.ownerToken)]"
    $inventory = Get-CheckedContentInventory -WorkspaceResourceId $workspaceResourceId -Rules $rules -WorkspaceExists $true
    $existingRules = $inventory.Rules
    $exactWorkbook = $inventory.Workbook

    # Do not leave a stale all-rules verdict if a later PUT or readback fails.
    $state.sentinelRulesEnabled = $null
    Write-JsonAtomic -Path $StatePath -Value $state

    foreach ($rule in $rules) {
        Write-Host "  Deploying: $($rule.displayName)"

        $ruleBody = @{
            kind       = "Scheduled"
            properties = @{
                displayName           = $rule.displayName
                description           = "$($rule.description)`n`nOwnership: $ownerMarker"
                severity              = $rule.severity
                query                 = $rule.query
                queryFrequency        = "PT1H"
                # A scheduled rule only evaluates records whose TimeGenerated falls
                # inside queryPeriod, so any rule whose query reaches further back
                # than one day must widen it or its baseline subquery silently
                # resolves to an empty set. Sentinel caps the lookback at 14 days.
                queryPeriod           = if ($rule.queryPeriod) { $rule.queryPeriod } else { "P1D" }
                triggerOperator       = "GreaterThan"
                triggerThreshold      = 0
                suppressionDuration   = "PT5H"
                suppressionEnabled    = $false
                tactics               = $rule.tactics
                techniques            = $rule.techniques
                enabled               = [bool]$EnableSentinelRules
                incidentConfiguration = @{
                    createIncident        = $true
                    groupingConfiguration = @{
                        enabled               = $true
                        reopenClosedIncident  = $false
                        lookbackDuration      = "PT5H"
                        matchingMethod        = "AllEntities"
                    }
                }
            }
        } | ConvertTo-Json -Depth 10

        $bodyFile = New-TemporaryFile
        try {
            [System.IO.File]::WriteAllText($bodyFile.FullName, $ruleBody, [System.Text.UTF8Encoding]::new($false))
            $ruleAction = if (@($existingRules | Where-Object { $_.name -eq $rule.ruleId }).Count -eq 1) { 'Updated' } else { 'Created' }
            $result = az rest --method PUT --subscription $subscriptionId `
                --url "$workspaceResourceId/providers/Microsoft.SecurityInsights/alertRules/$($rule.ruleId)?api-version=2024-03-01" `
                --body "@$($bodyFile.FullName)" `
                --headers 'Content-Type=application/json' | ConvertFrom-Json
            if ($result.name -ne $rule.ruleId) {
                throw "Azure did not confirm analytics rule '$($rule.ruleId)'."
            }
            if ($null -eq $result.properties.enabled) {
                $result = az rest --method GET --subscription $subscriptionId `
                    --url "$workspaceResourceId/providers/Microsoft.SecurityInsights/alertRules/$($rule.ruleId)?api-version=2024-03-01" `
                    --output json | ConvertFrom-Json -NoEnumerate
            }
            if ($result.name -ne $rule.ruleId -or $result.properties.enabled -isnot [bool] -or
                $result.properties.enabled -ne [bool]$EnableSentinelRules) {
                throw "Azure did not confirm the requested Boolean enabled state for '$($rule.ruleId)'."
            }
            Write-Host "    ${ruleAction}: $($result.name) (enabled=$([bool]$EnableSentinelRules))" -ForegroundColor Green
        }
        finally {
            Remove-Item -LiteralPath $bodyFile.FullName -Force -ErrorAction SilentlyContinue
        }
    }
} else {
    Write-Host "`n[4/6] Skipping analytics rules (-SkipSentinel)" -ForegroundColor DarkGray
}

# --- Step 5: Deploy workbook ---
if (-not $SkipSentinel) {
    Write-Host "`n[5/6] Deploying Sentinel workbook..." -ForegroundColor Yellow

    $workbookContent = Get-Content -Raw (Join-Path $LabRoot 'workbook' 'ccf-push-threat-intel-workbook.json')

    $workbookAction = if ($exactWorkbook.Count -eq 1) { 'Updated' } else { 'Created' }

    $workspace = az monitor log-analytics workspace show --subscription $subscriptionId `
        --resource-group $ResourceGroup `
        --workspace-name $workspaceName | ConvertFrom-Json

    $workbookBody = @{
        location   = $workspace.location
        kind       = "shared"
        tags       = @{
            'hidden-title' = $WorkbookDisplayName
            'nlzt-owner'   = $state.ownerToken
            'nlzt-lab'     = 'sentinel-ccf-push'
        }
        properties = @{
            displayName    = $WorkbookDisplayName
            serializedData = $workbookContent
            category       = "sentinel"
            sourceId       = $workspaceResourceId
        }
    } | ConvertTo-Json -Depth 10

    $bodyFile = New-TemporaryFile
    try {
        [System.IO.File]::WriteAllText($bodyFile.FullName, $workbookBody, [System.Text.UTF8Encoding]::new($false))
        $wbResult = az rest --method PUT --subscription $subscriptionId `
            --url "/subscriptions/$subscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Insights/workbooks/$($state.workbookId)?api-version=2022-04-01" `
            --body "@$($bodyFile.FullName)" `
            --headers 'Content-Type=application/json' | ConvertFrom-Json
        if ($wbResult.name -ne $state.workbookId -or $wbResult.tags.'nlzt-owner' -ne $state.ownerToken) {
            throw "Azure did not confirm the exact owned workbook '$($state.workbookId)'."
        }
        Write-Host "  Workbook $($workbookAction.ToLower()): $($wbResult.properties.displayName)" -ForegroundColor Green
    }
    finally {
        Remove-Item -LiteralPath $bodyFile.FullName -Force -ErrorAction SilentlyContinue
    }

    $state.sentinelRulesEnabled = $result.properties.enabled
    Write-JsonAtomic -Path $StatePath -Value $state
} else {
    Write-Host "`n[5/6] Skipping workbook (-SkipSentinel)" -ForegroundColor DarkGray
}

# --- Step 6: Summary ---
Write-Host "`n[6/6] Deployment complete!" -ForegroundColor Green
Write-Host ""
Write-Host "=== Deployed Resources ===" -ForegroundColor Cyan
Write-Host "  Resource Group:    $ResourceGroup"
Write-Host "  Workspace:         $workspaceName ($workspaceCustomerId)"
Write-Host "  Connector artifacts: validated locally (not packaged or installed)"
if (-not $SkipSentinel) {
    Write-Host "  Analytics Rules:   5 scheduled rules (enabled=$([bool]$EnableSentinelRules))"
    Write-Host "  Workbook:          Threat Intelligence Dashboard"
}
Write-Host ""
Write-Host "=== IMPORTANT: Manual Step Required ===" -ForegroundColor Yellow
# Step 6 runs the README's sender commands from the checkout root, so the virtual
# environment lands beside the checkout. Quote that path for a PowerShell literal.
$quotedLabRoot = [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($LabRoot)
Write-Host @"
  1. Package the four files under connector/ as a Microsoft Sentinel solution
     with Microsoft's current Azure-Sentinel Create-Azure-Sentinel-Solution tooling.
  2. Deploy that generated package to this exact owned resource group/workspace.
  3. In the Azure portal, open Microsoft Sentinel > Data Connectors, find the Feodotracker connector,
     and click "Deploy Push Connector Resources".
  4. Copy the connection credentials (shown once) and store them securely.
  5. Set environment variables:
       `$env:CCF_TENANT_ID = "<tenant-id>"
       `$env:CCF_CLIENT_ID = "<client-id>"
       `$env:CCF_DCE_URI = "<dce-uri>"
       `$env:CCF_DCR_ID = "<dcr-immutable-id>"
  6. Install the sender into a virtual environment beside the checkout, run the offline
     tests, then run the sender. On Windows, python3 can be the Microsoft Store alias;
     Debian, Ubuntu and Homebrew Python refuse a global pip install.
       Push-Location -LiteralPath '$quotedLabRoot' -ErrorAction Stop
       `$ErrorActionPreference = 'Stop'
       Remove-Item Env:CCF_CLIENT_SECRET -ErrorAction SilentlyContinue
       `$sysPy = if (-not `$IsWindows) { 'python3' } elseif (Get-Command py -ErrorAction SilentlyContinue) { 'py' } else { 'python' }
       if (`$sysPy -eq 'py' -and -not (& { `$PSNativeCommandUseErrorActionPreference = `$false; `$null = py --version 2>`$null; `$LASTEXITCODE -eq 0 })) { `$sysPy = 'python' }
       & `$sysPy -m venv ../ccf-sender-venv
       if (`$LASTEXITCODE -ne 0) { throw 'Creating the sender virtual environment failed.' }
       `$py = if (`$IsWindows) { '../ccf-sender-venv/Scripts/python.exe' } else { '../ccf-sender-venv/bin/python' }
       & `$py -m pip install --require-hashes -r ./scripts/requirements.txt
       if (`$LASTEXITCODE -ne 0) { throw 'Installing sender dependencies failed.' }
       & `$py -m unittest discover -s ./tests -v
       if (`$LASTEXITCODE -ne 0) { throw 'Sender offline tests failed; ingestion was not attempted.' }
       try {
           `$env:CCF_CLIENT_SECRET = Read-Host "CCF client secret" -MaskInput
           & `$py ./scripts/Send-ThreatIntel.py
           if (`$LASTEXITCODE -ne 0) { throw 'Threat-intelligence ingestion failed.' }
       } finally {
           Remove-Item Env:CCF_CLIENT_SECRET -ErrorAction SilentlyContinue
       }
       Pop-Location
  7. Allow for ingestion latency, then run Test-CCFPush.ps1.
  8. After table/query validation, enable portal-edited rules on Analytics > Active rules.
     To redeploy with -EnableSentinelRules, first save any query edits in
     scripts/Deploy-Lab.ps1 and detection/analytics-rules.kql. Every rerun rewrites
     the rules from the script; a rerun without -EnableSentinelRules disables them.
     Portal provisioning creates tenant objects; retain their exact IDs for manual cleanup.

  Official guide:
  https://learn.microsoft.com/azure/sentinel/isv/create-push-codeless-connector
"@
Write-Host ""
# As in the README, the cleanup preview comes first and the cleanup has its own line.
# The quoted full path runs this checkout's script, and so its ownership manifest,
# from any directory.
$quotedDeployScript = [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent((Join-Path $ScriptDir 'Deploy-Lab.ps1'))
Write-Host "Cleanup:" -ForegroundColor Yellow
Write-Host @"
  Preview the cleanup first:
    & '$quotedDeployScript' -ProjectName '$ProjectName' -Destroy -WhatIf
  After reviewing the preview, run the cleanup:
    & '$quotedDeployScript' -ProjectName '$ProjectName' -Destroy
"@
Write-Host ""
