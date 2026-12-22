<p align="center">
  <a href="https://nineliveszerotrust.com/"><img src="https://raw.githubusercontent.com/j-dahl7/j-dahl7/7f740e91fb563554111dc37f13e59f8d0e969581/assets/nine-lives-banner.png" width="100%" alt="Nine Lives, Zero Trust — Curiosity Verified." /></a>
</p>

# Sentinel CCF Push Connector Lab

## September 25, 2026 source repair

The four `connector/*.json` files are **bare CCF resources**, not independently deployable ARM wrappers. The Push resource carries escaped runtime expressions for the DCE/DCR and Entra identities. The reviewed Microsoft packager is pinned in `packaging/tooling.lock.json`.

Use PowerShell 7.6 and Python 3.12 or later. Python direct inputs are in `scripts/requirements.in`; the conventional hash-locked `scripts/requirements.txt` is the installed transitive dependency set. Regenerate it with pip-compile and review changes together.

### Build the package without Azure

Use an isolated tooling checkout. The helper refuses a different commit, modified tools, or an existing output directory:

```powershell
git clone --filter=blob:none --sparse https://github.com/Azure/Azure-Sentinel.git ../azure-sentinel-tooling
if ($LASTEXITCODE -ne 0) { throw 'Tooling checkout failed.' }
git -C ../azure-sentinel-tooling sparse-checkout set Tools/Create-Azure-Sentinel-Solution Solutions/Templates
if ($LASTEXITCODE -ne 0) { throw 'Tooling checkout failed.' }
git -C ../azure-sentinel-tooling checkout f6cc4352c34b84d781735967808cfc953376e7f2
if ($LASTEXITCODE -ne 0) { throw 'Tooling checkout failed.' }
./scripts/Build-CCFPackage.ps1 -AzureSentinelRoot ../azure-sentinel-tooling
```

The output is under the tooling checkout's `Solutions/NineLivesFeodoTrackerLab/Package`. The helper uses the provider's offline/local version mode, includes Metadata after Data Connectors to preserve its resource-array contract, and checks the generated JSON for the required nested resources. Microsoft's tooling may download its checksum-pinned ARM-TTK archive. It currently emits ARM-TTK errors for old API versions in provider-generated templates; Microsoft's CCF guide documents that this validation stage can fail. **JSON generation and structural checks are not a successful ARM-TTK certification or an Azure deployment.** Review the entire generated package and the current [CCF Push guide](https://learn.microsoft.com/en-us/azure/sentinel/isv/create-push-codeless-connector) before deployment. Do not ignore unrelated generation failures.

### Deploy and enable in separate phases

1. Deploy the owner-bound sandbox with rules disabled (the default).
2. Build, inspect and deploy the generated package to that exact sandbox. Current CCF provisioning requires the Azure-portal Sentinel experience; use the current provider guide before the March 2027 portal transition.
3. Activate the connector, retain exact tenant-object IDs and protect the one-time client secret. `-Destroy` removes only the exact owner-tagged resource group; it does not delete tenant applications or repository secrets.
4. Install the read-only query prerequisite explicitly: `az extension add --name log-analytics`. Run `Test-CCFPush.ps1` and validate the intended queries/data source.
5. Only then enable the reviewed rules. Enable portal-edited rules individually, or save edits in the source before rerunning `Deploy-Lab.ps1 -EnableSentinelRules` as described in [Quick Start](#quick-start). Missing `FeodoTracker_CL` blocks that redeployment before any Azure mutation.

The workspace disables local/shared-key authentication and uses modern Sentinel onboarding. Cleanup does not depend on local packaging validity. Native CLI stderr remains visible for failed reads/writes. Workbook title checks hydrate each exact inventoried resource instead of assuming generic inventory includes display names.

### Detection and source freshness

Feodo currently reports empty datasets and may retain old indicator rows. A legitimate empty list exits successfully **without authentication or ingestion**; a nonempty feed with no valid rows still fails. No fixed arrival latency is promised. Verify `last_seen` and the upstream source before treating a match as current threat evidence.

Rule 5 correlates `CommonSecurityLog` only and restricts fresh source ingestion to its one-hour schedule before the join. The seven-day indicator lookback remains. Since November 13, 2026 the indicator side also requires `last_seen` within seven days; see [Indicator recency](#indicator-recency). The default query and workbook no longer assume retired `DnsEvents` collection; map modern DNS/ASIM data into the documented canonical columns and test it separately. Statistical/baseline rules intentionally retain their full windows; they can repeat observations. An IP match is a triage lead, not proof of compromise.

The configured schedule targets minute 17 every six hours when the workflow is enabled. A dispatch can ingest only from the repository's default branch with its explicit boolean enabled. GitHub scheduling is best-effort. Repository writers remain a credential trust boundary; use protected environments and reviewed federation where appropriate before production use. No account settings, secrets, live feeds, or cloud resources were changed by this source repair.


Build a custom Microsoft Sentinel connector using the Codeless Connector Framework (CCF) Push mode. Ingests real botnet C2 threat intelligence from [abuse.ch Feodotracker](https://feodotracker.abuse.ch/).

## Validation Boundary

The July 25 hardened baseline passed offline Python/PowerShell checks, JSON
parsing, Bicep compilation, workflow/dependency review, and credential-pattern
scanning. After the August 13, 2026 lookback and cloud-scope corrections, all 19
Python contract tests passed again. The November 13, 2026
[indicator-recency](#indicator-recency) change had offline checks only: all 35
tests in the offline suite passed with none skipped, `bicep/main.bicep`
compiled, and the scripts and JSON files parsed. Its KQL was not run against a
Log Analytics workspace. `Build-CCFPackage.ps1` was not rerun, because the
package holds only the four `connector/*.json` files and this change does not
touch them. The November 14, 2026 change splits the Quick Start and Cleanup
command blocks and installs the sender in a virtual environment.
`Deploy-Lab.ps1` now checks the same Python command as its printed sender steps,
and the cleanup it prints shows the `-WhatIf` preview first. The change had
offline checks only: all 48 tests in the offline suite passed with none skipped,
`bicep/main.bicep` compiled, and the scripts and JSON files parsed. On Windows 11
with PowerShell 7.6.10 and Python 3.12.10, where `python3` is the Microsoft Store
alias, the Quick Start's sender commands chose `py`, created the virtual
environment beside the checkout, installed the hash-locked requirements and
passed the offline suite. The `& $py ./scripts/Send-ThreatIntel.py` line was not
run; the offline tests exercise the sender with synthetic responses and a
loopback server instead. The Linux and macOS branch (`python3`, `bin/python`)
was not run locally; the suite's virtual-environment test takes that branch
when the suite runs on Linux or macOS. `Build-CCFPackage.ps1` was not rerun,
because this change does not touch `connector/*.json` either. The current
revision was not deployed to a
live CCF preview environment and no indicator was ingested into Sentinel.
Portal-generated resources, schemas, permissions, supported regions, and
ingestion behavior must be confirmed in the target tenant.
`Deploy-Lab.ps1` deliberately does not pretend that deploying a raw connector
definition is equivalent to a packaged Microsoft Sentinel solution. It validates
the four local CCF artifacts and deploys the owned sandbox, rules, and workbook;
the connector must then be packaged with Microsoft's current tooling.

For the current offline suite, create the virtual environment as in the
[Quick Start](#quick-start) and run `& $py -m unittest discover -s ./tests -v`
from the checkout root.
It reports the actual run/pass/skip totals for your environment: sender tests
mock HTTP traffic, and the deployment/API-contract cases use PowerShell Azure
mocks. Those PowerShell cases are skipped if `pwsh` is unavailable. The dated
test totals above are historical observations, not a claim about today's suite
size or a substitute for the current run output.
The separate `validate.yml` pull-request workflow compiles Bicep and runs the
offline suite without cloud credentials or an ingestion step. It does not
enable or change the independently controlled ingestion workflow.

## Prerequisites and Permissions

- Azure CLI authenticated to the intended subscription and tenant
- PowerShell 7.6+ (stable native-command failure propagation), and
  Python 3.12+ with `pip` and the `venv` module (on Debian and Ubuntu, install
  `python3-venv`)
- Access to the official Azure-Sentinel repository and its current
  `Create-Azure-Sentinel-Solution` packaging tooling
- Permission to create the resource group plus Contributor and Microsoft
  Sentinel Contributor on the target scope
- Entra permission to create an application and client secret (typically
  Application Developer or higher)
- Owner or User Access Administrator on the target scope, or equivalent exact
  permission to assign Monitoring Metrics Publisher on the generated DCR

The provided sender is intentionally scoped to **Azure public cloud**. Its token
audience, Microsoft identity endpoint, and allowed DCE hostname suffix are not
parameterized for Azure Government, Azure operated by 21Vianet, or other cloud
environments. Adapt and revalidate those endpoints before using it elsewhere.

The fixed Feodotracker download is streamed with a **4 MiB body cap** and a
**20,000-indicator cap**. Redirects and compressed responses are refused (the
request asks for identity encoding). Connect and individual reads time out at
10 seconds; after headers arrive the body has a 60-second budget, checked around
non-filling reads so keepalive trickles cannot indefinitely fill a large chunk.
A read already in progress can last up to its 10-second timeout.

Consumed fields have UTF-8 byte limits: IP/date fields 64, port 5, status 32,
malware 128 and country 8. An overflow or unsupported nested field aborts the
whole feed before token acquisition or ingestion; the valid-looking prefix is
not sent. Ordinary malformed IP/port rows retain their documented skip behavior.
Batches are also limited to 100 records and 512 KiB. These are conservative lab
limits; investigate a rejected feed/schema change before deliberately changing
them. Tests use synthetic responses and a loopback trickle server, without live
Sentinel ingestion. Partial delivery on an unrelated later ingestion failure
still requires review; this is not transactional ingestion.

Use a disposable lab subscription. Log Analytics ingestion/retention and
Sentinel usage can incur charges; the Feodotracker feed itself is free. CCF
Push is a preview surface, so validate current platform behavior before any
production use.

## What's Included

| Component | Description |
|-----------|-------------|
| **Bicep templates** | Log Analytics workspace + Sentinel onboarding |
| **CCF Push artifacts** | Table, DCR, connector definition, and push-connector configuration for official solution packaging |
| **Python sender** | Fetches abuse.ch → transforms → POSTs to DCE via OAuth |
| **Analytics rules** | 5 KQL detection rules (4 feed analysis + 1 network TI correlation) |
| **Hunting queries** | 5 proactive threat hunting queries |
| **GitHub Actions** | Ingestion workflow configured for a six-hour schedule |
| **Workbook** | Threat Intelligence Dashboard (5 panels) |

## Quick Start

For an existing workspace the preview checks connector, rule and workbook
collisions before deployment. For new workspaces the workspace collections
are unavailable until deployment. Review the subsequent checks before
relying on the resources. Each rule must return its requested Boolean state.

Preview the deployment:

```powershell
# Preview the Azure resource-group deployment. This still performs read-only
# local/account checks but does not write Azure resources.
./scripts/Deploy-Lab.ps1 -Location "eastus" -ProjectName "ccf-push-lab" -WhatIf
```

Read the preview output, then deploy:

```powershell
# Live owned sandbox deployment. This does not package or install the connector.
# The five analytics rules are created disabled for review.
./scripts/Deploy-Lab.ps1 -Location "eastus" -ProjectName "ccf-push-lab"
```

Follow Microsoft's CCF Push guide to build a solution from the four connector
files, deploy the generated package to the verified workspace, and activate
it in the portal. Store the one-time credentials securely before proceeding.
The connector requests workspace read, write and delete permissions. Review
each grant. Run setup and tests in a clean PowerShell session. Enter only
nonsecret values below. Use the tenant GUID, never a domain name.

```powershell
$env:CCF_TENANT_ID = "<tenant-id>"
$env:CCF_CLIENT_ID = "<client-id>"
$env:CCF_DCE_URI = "<dce-uri>"
$env:CCF_DCR_ID = "<dcr-immutable-id>"

# Push threat intelligence
# Install into a virtual environment beside the checkout. On Windows, python3 can be
# the Microsoft Store alias; Debian, Ubuntu and Homebrew Python refuse a global pip install.
$ErrorActionPreference = 'Stop'
Remove-Item Env:CCF_CLIENT_SECRET -ErrorAction SilentlyContinue
$sysPy = if (-not $IsWindows) { 'python3' } elseif (Get-Command py -ErrorAction SilentlyContinue) { 'py' } else { 'python' }
if ($sysPy -eq 'py' -and -not (& { $PSNativeCommandUseErrorActionPreference = $false; $null = py --version 2>$null; $LASTEXITCODE -eq 0 })) { $sysPy = 'python' }
& $sysPy -m venv ../ccf-sender-venv
if ($LASTEXITCODE -ne 0) { throw 'Creating the sender virtual environment failed.' }
$py = if ($IsWindows) { '../ccf-sender-venv/Scripts/python.exe' } else { '../ccf-sender-venv/bin/python' }
& $py -m pip install --require-hashes -r ./scripts/requirements.txt
if ($LASTEXITCODE -ne 0) { throw 'Installing sender dependencies failed.' }
& $py -m unittest discover -s ./tests -v
if ($LASTEXITCODE -ne 0) { throw 'Sender offline tests failed; ingestion was not attempted.' }
try {
    $env:CCF_CLIENT_SECRET = Read-Host "CCF client secret" -MaskInput
    & $py ./scripts/Send-ThreatIntel.py
    if ($LASTEXITCODE -ne 0) { throw 'Threat-intelligence ingestion failed.' }
} finally {
    Remove-Item Env:CCF_CLIENT_SECRET -ErrorAction SilentlyContinue
}
```

After ingestion, validate using the same verified subscription.

```powershell
# Validate
az extension add --name log-analytics
if ($LASTEXITCODE -ne 0) { throw 'Extension installation failed.' }
./scripts/Test-CCFPush.ps1 -ProjectName "ccf-push-lab"
```

Review and tune the queries before enabling the rules. If you edited a rule in
the portal, enable it individually on Sentinel's **Analytics > Active rules**
tab. To enable by redeploying, first save the same edits in
`scripts/Deploy-Lab.ps1` and `detection/analytics-rules.kql`, then run:

```powershell
# Only after the connector/table and intended queries have been validated:
./scripts/Deploy-Lab.ps1 -Location "eastus" -ProjectName "ccf-push-lab" -EnableSentinelRules
```

Every deployer run rewrites the lab rules from `scripts/Deploy-Lab.ps1`, including
their queries and enabled state. A later run without `-EnableSentinelRules`
disables the rules again, including rules previously enabled in the portal.

The `-WhatIf` switch performs read-only account and collision checks but does
not create Azure resources, temporary request bodies, or the local ownership
manifest. It does not preview the portal button, tenant-level Entra
application/service-principal creation, role assignment, sender network calls,
data ingestion, GitHub secret creation, or scheduled runs. The test script
exits nonzero when an end-to-end check fails; passing local unit tests is not a
substitute for live validation.

## Connector Packaging Boundary

The `connector/` directory contains the four mutually validated CCF Push
artifacts. A raw resource-group deployment of `connectorDefinition.json` lacks
the packaged table, DCR, and push-connector context required by the portal
workflow, so `Deploy-Lab.ps1` does not perform that misleading partial install.
Use Microsoft's current [CCF Push connector guide](https://learn.microsoft.com/azure/sentinel/isv/create-push-codeless-connector),
copy these artifacts into the prescribed Azure-Sentinel solution structure,
run the official packaging checks, inspect the generated template, and deploy
that package to the exact owned workspace. Do not run packaging code from an
unreviewed fork or assume a locally valid JSON file proves live preview support.

Deployment parameters are `-Location`, `-ProjectName`, `-SkipSentinel`,
`-EnableSentinelRules`, `-Destroy`, and PowerShell's common `-WhatIf` switch.
The script stores an ignored `.ccf-push-lab-state-<project>.json` ownership
manifest before its first Azure write. Keep that file private and intact: rerun,
validation, and cleanup refuse ambiguous or foreign resources without it.

## Scheduled Ingestion Safety

The workflow validates pull requests and default manual runs without ingesting.
Check the workflow status and recent successful runs before relying on the six-hour schedule. An empty source poll can succeed without sending any rows. A manual run pushes only when
`perform_ingest` is explicitly enabled. Tests run before the sender, repository
permissions are read-only, and terminal authentication, validation, ingestion,
or rate-limit failure exits the job nonzero. Store all five `CCF_*` values as
GitHub Actions secrets, restrict repository administration, rotate the client
secret, and never commit connector credentials. Prefer workload-identity
federation when the CCF flow in your tenant supports it.

## Analytics Rules

All five rules are deployed **disabled by default**. Inspect the KQL, confirm
the custom table schema and source tables in your workspace, and tune the
thresholds in the source before using `-EnableSentinelRules`; enable portal-only
edits individually instead. These are lab examples, not
production-ready detections or proof that a host is compromised.

| Rule | Example severity | Evidence boundary |
|------|----------|-------|
| New Feed Malware Label Observed | High | No ATT&CK technique asserted from feed metadata alone |
| Feed Indicator Count Increase | Medium | No ATT&CK technique asserted from feed-volume change alone |
| Recent Feed Indicators on 443 or 8443 | High | Port alone does not establish T1071 or T1573 |
| Feed Country Concentration | Medium | Geography alone does not establish T1583 |
| Network Traffic Match to Feed Indicator | High | IP matching alone does not establish T1071 or T1102 |

The first rule compares the latest hour with every malware label observed in
the preceding **14-day** workspace lookback, matching the query period deployed
by `Deploy-Lab.ps1`. It retains all prior labels even when one IP changes labels
over time; `tests/fixtures/new-malware-family-baseline.kql` captures the
`A -> B -> A` regression and should return zero rows.

### Indicator recency

The DCR sets `TimeGenerated = now()` on every row it ingests, so that column
shows when the lab ingested the row, not when abuse.ch last observed the
server. A row the provider has stopped updating is ingested again on every run
and always looks new by `TimeGenerated`. The provider's own observation is
`last_online`, which the sender stores as `last_seen`.

Rule 3, Rule 5 (`ActiveC2`) and the workbook's **Network Log Matches to Feed
IPs** panel (`FeedIPs`) therefore keep an `online` row only when
`last_seen > ago(7d)`. Rule 5 and the panel gained this filter on November 13,
2026. Until then they tested only `TimeGenerated` and `status`. The feed file
served that day (last modified June 30, 2026) still held a row labeled `online`
whose `last_online` was 2026-03-12, although abuse.ch's own
[notice](https://feodotracker.abuse.ch/faq/) says its Feodo Tracker datasets
are empty. Both queries would have used that row as an active indicator.

The window is seven days because that is what Rule 5 already meant by recent:

- Rule 5 reads seven days of ingested rows. While the feed was maintained, the
  `last_online` of an `online` row was the current date: all 166 `online` rows
  in an
  [archived copy from October 13, 2022](https://web.archive.org/web/20221013210701/https://feodotracker.abuse.ch/downloads/ipblocklist.json)
  carry that date. An indicator therefore stayed eligible for about seven days
  after the provider last saw it online. Seven days on `last_seen` keeps that
  behavior to within a day and matches Rule 3.
- abuse.ch [describes this dataset](https://feodotracker.abuse.ch/blocklist/)
  as also holding addresses that acted as a botnet C2 within the past 30 days,
  and no `offline` row in either archived copy cited in this section has a
  `last_online` more than 30 days before its capture. That window describes
  how long a row stays listed. As a recency test it would keep a stale `online`
  label eligible for a month.

Limits of the filter:

- `last_online` is a calendar date with no time of day, so the seven days are
  accurate to about a day.
- A row with an empty `last_seen` never matches, because KQL
  [treats a comparison with a null value as false](https://learn.microsoft.com/kusto/query/where-operator?view=microsoft-sentinel).
  The sender stores an empty value when `last_online` is missing or cannot be
  parsed, and the provider has published new rows as `online` before recording
  that date (two rows in an
  [archived copy from March 16, 2023](https://web.archive.org/web/20230316183210/https://feodotracker.abuse.ch/downloads/ipblocklist.json)).
  A new indicator in that state is not used until a later run brings the date.
- Hunt 5 reports `NewestRecord = max(last_seen)` for each six-hour bin. When
  that value is empty or more than seven days old, Rule 3, Rule 5 and the
  panel have nothing to match. That is the intended result for a stale feed
  and a fault to investigate for a maintained one. Check it after the first
  ingestion into a new workspace, because this revision was not ingested into
  one.
- In the workbook, the time range picker sets the ingestion and network-log
  window. The seven days always count back from the time the query runs, so a
  longer range only adds older network-log rows and a custom range that ends
  more than seven days ago returns no matches.
- The other rules, panels and hunting queries describe the feed as published
  and do not apply this test. The **Online Feed IPs by Malware Label** and
  **Recent Indicators** panels and Hunt 5 show `last_seen`, which keeps a stale
  feed visible. Hunt 4 counts `DaysActive` from `first_seen` to the query
  time, so a stale `online` row can appear there as long-lived.

## Cleanup

Preview the cleanup first:

```powershell
./scripts/Deploy-Lab.ps1 -ProjectName "ccf-push-lab" -Destroy -WhatIf
```

After reviewing the preview, run the cleanup:

```powershell
./scripts/Deploy-Lab.ps1 -ProjectName "ccf-push-lab" -Destroy
```

**Deletion covers the entire group.** Use an exclusive sandbox. Cleanup
accepts only the exact workspace and deterministic workbook with matching
ownership tags in the top-level inventory. It refuses other listed resources,
including unrecorded portal or package artifacts. Review those separately
against the original deployment records and dependencies. Keep the manifest
until you can verify a new preview. Never retag an unrelated resource.

The script rechecks group ownership and membership immediately before deletion.
The top-level inventory cannot verify every child inside the workspace or rule
out concurrent changes after the final read. Review those separately before
proceeding.

`-Destroy -WhatIf` makes read-only checks and deletes nothing. The live command
requires the local manifest plus an exact subscription, tenant, group name, and
`nlzt-owner` tag match. It refuses resource-group adoption, waits for Azure to
finish deletion, verifies absence, and only then removes the manifest. It does
not remove the tenant-level Entra application and service principal created by
the portal button. After proving no other connector uses them, remove those
exact tenant objects separately and delete the five GitHub Actions secrets.
Rotating or removing a secret does not erase it from prior logs or repository
history.

## Troubleshooting

- **No rows:** run the sender, allow for ingestion delay, then query
  `FeodoTracker_CL | take 10`.
- **401/403 response:** confirm tenant/client IDs, secret validity, DCR
  immutable ID, DCE URI, and Monitoring Metrics Publisher assignment.
- **Sender reports no valid indicators:** verify the abuse.ch JSON schema and
  network access; malformed IP/port records are deliberately skipped.
- **Rule 3, Rule 5, or the network-match panel returns nothing:** they require
  `last_seen` within seven days, so a stale feed produces no results by
  design. See [Indicator recency](#indicator-recency).
- **Connector absent:** confirm the complete generated solution package—not the
  raw definition alone—was deployed, then check CCF Push availability in the
  selected Sentinel experience and region.

## Blog Post

[Building Custom Sentinel Connectors with CCF Push](https://nineliveszerotrust.com/blog/sentinel-ccf-push-connector/)

## License

MIT. See [LICENSE](LICENSE).
