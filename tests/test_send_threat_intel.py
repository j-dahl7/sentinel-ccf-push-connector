import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch


MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "Send-ThreatIntel.py"
SPEC = importlib.util.spec_from_file_location("send_threat_intel", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class _Response:
    def __init__(self, status_code=204, headers=None):
        self.status_code = status_code
        self.headers = headers or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise MODULE.requests.exceptions.HTTPError(
                f"HTTP {self.status_code}", response=self
            )


class SenderTests(unittest.TestCase):
    @patch.object(MODULE.requests, "post")
    def test_token_requires_guid_nonredirect_success_and_token(self, post):
        for tenant in ("not-a-guid", "00000000-0000-0000-0000-000000000000"):
            with self.assertRaises(ValueError):
                MODULE.get_oauth_token(tenant, "client", "synthetic")
        post.assert_not_called()
        tenant = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        for status, token in ((307, "ignored"), (401, "ignored"), (200, None), (200, " ")):
            post.return_value.status_code = status
            post.return_value.json.return_value = {"access_token": token}
            with self.assertRaises(ValueError):
                MODULE.get_oauth_token(tenant, "client", "synthetic")
            self.assertIs(post.call_args.kwargs["allow_redirects"],False)
        post.return_value.json.return_value = {"access_token": "ok"}
        self.assertEqual(MODULE.get_oauth_token(tenant, "client", "synthetic"),"ok")

    @patch.object(MODULE.time, "sleep")
    def test_permanent_and_excessive_retry_after_stop_without_sleep(self, sleep):
        for status in (403, 429):
            with patch.object(MODULE.requests, "post", return_value=_Response(status, {"Retry-After":"7200"})) as post:
                with self.assertRaises(MODULE.requests.exceptions.HTTPError):
                    MODULE.send_batch([], "https://example.ingest.monitor.azure.com", "dcr-example", "Custom-Feed", "fixture")
                self.assertEqual(post.call_count,1)
        sleep.assert_not_called()

    def test_network_match_deduplicates_feed_ports(self):
        rows = [("192.0.2.1", "example", port) for port in (443, 8443)]
        self.assertEqual(len({(ip, family) for ip, family, _ in rows}), 1)
        rule = (MODULE_PATH.parents[1]/"detection/analytics-rules.kql").read_text(encoding="utf-8")
        self.assertIn("| distinct ip_address, malware;",rule.split("let ActiveC2 =",1)[1])

    def test_transform_normalizes_and_filters_records(self):
        records = MODULE.transform([
            {
                "ip_address": "192.0.2.10",
                "port": "443",
                "status": "online",
                "malware": "Example",
                "first_seen": "2026-07-10T10:00:00Z",
                "last_online": "2026-07-10T11:00:00Z",
                "country": "US",
            },
            {"ip_address": "not-an-ip", "port": 443},
            {"ip_address": "192.0.2.11", "port": 70000},
            "not-an-object",
        ])

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["port"], 443)
        self.assertEqual(records[0]["ip_address"], "192.0.2.10")

    @patch.object(MODULE.requests, "post", return_value=_Response())
    def test_send_batch_normalizes_endpoint(self, post):
        status = MODULE.send_batch(
            [{"ip_address": "192.0.2.10"}],
            "https://example.ingest.monitor.azure.com/",
            "dcr-example",
            "Custom-FeodoTrackerStream",
            "token",
        )

        self.assertEqual(status, 204)
        self.assertNotIn(".com//dataCollectionRules", post.call_args.args[0])
        self.assertFalse(post.call_args.kwargs["allow_redirects"])

    def test_ingestion_url_rejects_non_azure_hosts_and_unsafe_path_segments(self):
        invalid_inputs = (
            ("http://example.ingest.monitor.azure.com", "dcr-example", "Custom-Feed"),
            ("https://attacker.example", "dcr-example", "Custom-Feed"),
            ("https://example.ingest.monitor.azure.com@attacker.example", "dcr-example", "Custom-Feed"),
            ("https://example.ingest.monitor.azure.com/extra", "dcr-example", "Custom-Feed"),
            ("https://example.ingest.monitor.azure.com", "../other", "Custom-Feed"),
            ("https://example.ingest.monitor.azure.com", "dcr-example", "Custom-../other"),
        )
        for dce_uri, dcr_id, stream_name in invalid_inputs:
            with self.subTest(dce_uri=dce_uri, dcr_id=dcr_id, stream_name=stream_name):
                with self.assertRaises(ValueError):
                    MODULE.build_ingestion_url(dce_uri, dcr_id, stream_name)

    @patch.object(MODULE.time, "sleep")
    @patch.object(
        MODULE.requests,
        "post",
        return_value=_Response(302, {"Location": "https://attacker.example/steal"}),
    )
    def test_ingestion_redirect_is_never_followed(self, post, sleep):
        with self.assertRaises(MODULE.requests.exceptions.HTTPError):
            MODULE.send_batch(
                [{"ip_address": "192.0.2.10"}],
                "https://example.ingest.monitor.azure.com",
                "dcr-example",
                "Custom-FeodoTrackerStream",
                "token",
            )

        self.assertEqual(post.call_count, 1)
        sleep.assert_not_called()
        self.assertTrue(all(call.kwargs["allow_redirects"] is False for call in post.call_args_list))
        self.assertTrue(
            all(call.args[0].startswith("https://example.ingest.monitor.azure.com/") for call in post.call_args_list)
        )

    @patch.object(MODULE.time, "sleep")
    @patch.object(MODULE.requests, "post", return_value=_Response(429))
    def test_terminal_rate_limit_raises_instead_of_reporting_success(self, post, sleep):
        with self.assertRaises(MODULE.requests.exceptions.HTTPError):
            MODULE.send_batch(
                [{"ip_address": "192.0.2.10"}],
                "https://example.ingest.monitor.azure.com",
                "dcr-example",
                "Custom-FeodoTrackerStream",
                "token",
            )

        self.assertEqual(post.call_count, MODULE.MAX_RETRIES)
        self.assertEqual(sleep.call_count, MODULE.MAX_RETRIES - 1)

    def test_get_env_rejects_blank_values(self):
        with patch.dict(MODULE.os.environ, {"EXAMPLE": "  "}):
            with self.assertRaises(SystemExit):
                MODULE.get_env("EXAMPLE")

    def test_workflow_runs_unit_tests_before_ingestion(self):
        workflow = (
            MODULE_PATH.parents[1] / ".github" / "workflows" / "ingest.yml"
        ).read_text(encoding="utf-8")

        test_step = workflow.index("python -m unittest discover -s tests -v")
        ingest_step = workflow.index("python scripts/Send-ThreatIntel.py")
        self.assertLess(test_step, ingest_step)
        self.assertIn("--require-hashes -r scripts/requirements.txt", workflow)

    def test_workflow_pr_and_default_manual_runs_do_not_ingest(self):
        workflow = (
            MODULE_PATH.parents[1] / ".github" / "workflows" / "ingest.yml"
        ).read_text(encoding="utf-8")

        self.assertIn("pull_request:", workflow)
        self.assertIn("perform_ingest:", workflow)
        self.assertIn(
            "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)",
            workflow,
        )

    def test_destroy_whatif_has_preview_specific_summary(self):
        deploy = (MODULE_PATH.parent / "Deploy-Lab.ps1").read_text(encoding="utf-8")

        self.assertIn("Cleanup preview complete; no resources were deleted.", deploy)
        self.assertNotIn('Write-Host "`nCleanup complete."', deploy)

    def test_deployment_uses_manifest_bound_resource_group_ownership(self):
        deploy = (MODULE_PATH.parent / "Deploy-Lab.ps1").read_text(encoding="utf-8")

        self.assertIn('.ccf-push-lab-state-$ProjectName.json', deploy)
        self.assertIn("'nlzt-owner'", deploy)
        self.assertIn("Refusing to adopt, overwrite, or delete it.", deploy)
        self.assertIn("az group wait --name $ResourceGroup --deleted", deploy)
        self.assertNotIn("--no-wait", deploy)

    def test_sentinel_content_is_deterministic_owned_and_disabled_by_default(self):
        deploy = (MODULE_PATH.parent / "Deploy-Lab.ps1").read_text(encoding="utf-8")

        self.assertIn("function Get-LabResourceGuid", deploy)
        self.assertIn('[switch]$EnableSentinelRules', deploy)
        self.assertIn('enabled               = [bool]$EnableSentinelRules', deploy)
        self.assertIn('Ownership: $ownerMarker', deploy)
        self.assertIn("'nlzt-owner'   = $state.ownerToken", deploy)
        self.assertIn("A non-lab analytics rule already uses display name", deploy)
        self.assertIn("A non-lab workbook already uses title", deploy)
        inventory = (MODULE_PATH.parent / "Private-Inventory.ps1").read_text(encoding="utf-8")
        self.assertIn("function Get-PagedAzRestValues", inventory)
        self.assertIn("Azure returned an untrusted pagination URL", inventory)
        self.assertNotIn("$existingRuleIdsByName", deploy)

    def test_new_label_rule_uses_one_14_day_contract_everywhere(self):
        repository_root = MODULE_PATH.parents[1]
        deploy = (MODULE_PATH.parent / "Deploy-Lab.ps1").read_text(encoding="utf-8")
        standalone = (repository_root / "detection" / "analytics-rules.kql").read_text(
            encoding="utf-8"
        )
        readme = (repository_root / "README.md").read_text(encoding="utf-8")

        self.assertIn("ago(14d) and TimeGenerated < ago(1h)", deploy)
        self.assertIn('queryPeriod    = "P14D"', deploy)
        self.assertIn("ago(14d) and TimeGenerated < ago(1h)", standalone)
        self.assertNotIn("ago(30d) and TimeGenerated < ago(1h)", standalone)
        self.assertIn("**14-day** workspace", readme)

    def test_new_label_baseline_keeps_every_prior_family_for_each_ip(self):
        repository_root = MODULE_PATH.parents[1]
        deploy = (MODULE_PATH.parent / "Deploy-Lab.ps1").read_text(encoding="utf-8")
        standalone = (repository_root / "detection" / "analytics-rules.kql").read_text(
            encoding="utf-8"
        )
        fixture = (
            repository_root / "tests" / "fixtures" / "new-malware-family-baseline.kql"
        ).read_text(encoding="utf-8")

        for source in (deploy, standalone):
            known_families = source.split("let KnownFamilies =", 1)[1].split(";", 1)[0]
            self.assertIn("| where isnotempty(malware)", known_families)
            self.assertIn("| distinct malware", known_families)
            self.assertNotIn("arg_max", known_families)

        self.assertIn('"A", "US"', fixture)
        self.assertIn('"B", "US"', fixture)
        self.assertEqual(fixture.count('"A", "US"'), 2)
        self.assertIn("must return zero rows", fixture)

    def test_network_match_requires_a_recent_provider_observation_everywhere(self):
        repository_root = MODULE_PATH.parents[1]
        deploy = (MODULE_PATH.parent / "Deploy-Lab.ps1").read_text(encoding="utf-8")
        standalone = (repository_root / "detection" / "analytics-rules.kql").read_text(
            encoding="utf-8"
        )
        workbook = json.loads(
            (
                repository_root / "workbook" / "ccf-push-threat-intel-workbook.json"
            ).read_text(encoding="utf-8")
        )
        dcr = json.loads(
            (repository_root / "connector" / "dcr.json").read_text(encoding="utf-8")
        )
        readme = (repository_root / "README.md").read_text(encoding="utf-8")

        # Every run is stamped with the ingestion time, so TimeGenerated cannot
        # show that the provider still observes an indicator it labels online.
        self.assertEqual(
            dcr["properties"]["dataFlows"][0]["transformKql"],
            "source | extend TimeGenerated = now()",
        )

        panels = [
            item["content"]["query"]
            for item in workbook["items"]
            if item.get("name") == "network-ti-matches"
        ]
        self.assertEqual(len(panels), 1)
        indicator_sets = (
            deploy.split("let ActiveC2 =", 1)[1].split(";", 1)[0],
            standalone.split("let ActiveC2 =", 1)[1].split(";", 1)[0],
            panels[0].split("let FeedIPs =", 1)[1].split(";", 1)[0],
        )
        for indicator_set in indicator_sets:
            self.assertIn('| where status == "online"', indicator_set)
            self.assertIn("| where last_seen > ago(7d)", indicator_set)

        # Rule 3, Rule 5 and the workbook share one documented window.
        for source in (deploy, standalone, json.dumps(workbook)):
            self.assertGreater(source.count("last_seen > ago("), 0)
            self.assertEqual(
                source.count("last_seen > ago("), source.count("last_seen > ago(7d)")
            )
        self.assertIn("`last_seen > ago(7d)`", readme)

    def test_sender_documentation_is_explicitly_public_azure_only(self):
        readme = (MODULE_PATH.parents[1] / "README.md").read_text(encoding="utf-8")

        self.assertIn("Azure public cloud", readme)
        self.assertIn("not", readme.partition("Azure public cloud")[2][:300])

    def test_native_failure_contract_requires_stable_powershell_support(self):
        for name in ("Deploy-Lab.ps1", "Test-CCFPush.ps1"):
            source = (MODULE_PATH.parent / name).read_text(encoding="utf-8")
            self.assertTrue(source.startswith("#Requires -Version 7.6\n"), name)
            self.assertIn("$PSNativeCommandUseErrorActionPreference = $true", source)

    def test_ccf_artifacts_align_with_current_packaging_contract(self):
        connector_root = MODULE_PATH.parents[1] / "connector"
        definition = json.loads(
            (connector_root / "connectorDefinition.json").read_text(encoding="utf-8")
        )
        table = json.loads(
            (connector_root / "table.json").read_text(encoding="utf-8")
        )
        dcr = json.loads(
            (connector_root / "dcr.json").read_text(encoding="utf-8")
        )
        data_connector = json.loads(
            (connector_root / "dataConnector.json").read_text(encoding="utf-8")
        )

        # The provider packager discovers CCF by top-level type. An ARM wrapper
        # passes ARM parsing but is not an input to that discovery contract.
        for artifact in (definition, table, dcr, data_connector):
            self.assertIn("type", artifact)
            self.assertNotIn("resources", artifact)
        self.assertEqual(data_connector["properties"]["auth"]["appId"], "[[parameters('auth').appId]")
        self.assertNotIn("<auto-provisioned>", json.dumps(data_connector))

        self.assertEqual(table["apiVersion"], "2025-07-01")
        self.assertEqual(table["properties"]["schema"]["name"], "FeodoTracker_CL")
        self.assertIn(
            "Custom-FeodoTrackerStream",
            dcr["properties"]["streamDeclarations"],
        )
        self.assertEqual(
            dcr["properties"]["dataFlows"][0]["outputStream"],
            "Custom-FeodoTracker_CL",
        )
        self.assertEqual(
            data_connector["properties"]["connectorDefinitionName"],
            definition["properties"]["connectorUiConfig"]["id"],
        )
        self.assertEqual(
            definition["properties"]["connectorUiConfig"]["connectivityCriteria"][0]["type"],
            "IsConnectedQuery",
        )

    def test_azure_script_does_not_claim_raw_definition_is_a_packaged_solution(self):
        deploy = (MODULE_PATH.parent / "Deploy-Lab.ps1").read_text(encoding="utf-8")

        self.assertIn("function Assert-ConnectorArtifacts", deploy)
        self.assertIn("does not package or install the connector solution", deploy)
        self.assertNotIn("--template-file $connectorDefPath", deploy)

    def test_rule_examples_do_not_overstate_feed_metadata(self):
        deploy = (MODULE_PATH.parent / "Deploy-Lab.ps1").read_text(encoding="utf-8")
        hunting = (
            MODULE_PATH.parents[1] / "detection" / "hunting-queries.kql"
        ).read_text(encoding="utf-8")
        workbook = json.loads(
            (
                MODULE_PATH.parents[1]
                / "workbook"
                / "ccf-push-threat-intel-workbook.json"
            ).read_text(encoding="utf-8")
        )

        self.assertIn("LAB - Network Traffic Match to Feed Indicator", deploy)
        self.assertIn("$deprecatedRuleNames", deploy)
        self.assertNotIn('tactics        = @("', deploy)
        self.assertNotIn('techniques     = @("', deploy)
        self.assertNotIn("Prioritize these IPs for immediate blocking", hunting)
        self.assertNotIn("either in bulletproof hosting", hunting)
        serialized = json.dumps(workbook)
        self.assertIn("Triage Only", serialized)
        self.assertNotIn("Network Traffic to Known C2", serialized)

    def test_surge_compares_adjacent_equal_24_hour_windows(self):
        deploy = (MODULE_PATH.parent / "Deploy-Lab.ps1").read_text(encoding="utf-8")

        current = deploy.index("let Current = FeodoTracker_CL")
        previous = deploy.index("let Previous = FeodoTracker_CL", current)
        query = deploy[current:previous]
        self.assertIn("TimeGenerated > ago(1d)", query)
        self.assertNotIn("TimeGenerated > ago(1h)", query)

    def test_validation_uses_manifest_and_exact_ids_not_titles(self):
        validator = (MODULE_PATH.parent / "Test-CCFPush.ps1").read_text(
            encoding="utf-8"
        )

        self.assertIn('.ccf-push-lab-state-$ProjectName.json', validator)
        self.assertIn('Get-LabResourceGuid -ResourceKey "rule:$ruleName"', validator)
        self.assertIn('workbooks/$($state.workbookId)', validator)
        self.assertIn('dataConnectorDefinitions/$($state.connectorDefinitionName)', validator)
        self.assertNotIn('-like "*Feodotracker*"', validator)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is not available")
    def test_whatif_and_foreign_group_collision_never_mutate(self):
        repo_root = MODULE_PATH.parents[1]
        with tempfile.TemporaryDirectory() as temp_dir:
            copied_root = Path(temp_dir) / "lab"
            def stage_fixture(source, target):
                (target / "scripts").mkdir(parents=True)
                for name in ("Deploy-Lab.ps1", "Private-Inventory.ps1"):
                    shutil.copy2(source / "scripts" / name, target / "scripts" / name)
                (target / "connector").mkdir()
                for name in ("connectorDefinition.json", "table.json", "dcr.json", "dataConnector.json"):
                    shutil.copy2(source / "connector" / name, target / "connector" / name)

            source = Path(temp_dir) / "checkout"
            stage_fixture(repo_root, source)
            record = source / ".ccf-push-lab-state-ccf-push-lab.json"
            record.write_text('{"subscriptionId":"other"}',encoding="utf-8")
            stage_fixture(source, copied_root)
            self.assertEqual(record.read_text(encoding="utf-8"), '{"subscriptionId":"other"}')
            deploy_path = copied_root / "scripts" / "Deploy-Lab.ps1"
            state_path = copied_root / ".ccf-push-lab-state-ccf-push-lab.json"
            harness = textwrap.dedent(
                r"""
                $ErrorActionPreference = 'Stop'
                $global:mode = 'absent'
                $global:mutations = @()
                function global:az {
                    $request = $args -join ' '
                    if ($request -match 'account show') {
                        $global:LASTEXITCODE = 0
                        '{"id":"sub-1","tenantId":"tenant-1","name":"Test"}'
                        return
                    }
                    if ($request -match '^group exists') {
                        $global:LASTEXITCODE = 0
                        if ($global:mode -eq 'exists_error') { $global:LASTEXITCODE = 1; 'false'; return }
                        if ($global:mode -eq 'exists_malformed') { 'unknown'; return }
                        if ($global:mode -in @('foreign', 'show_error', 'show_malformed')) { 'true' }
                        else { 'false' }
                        return
                    }
                    if ($request -match '^group show') {
                        if ($global:mode -eq 'show_error') { $global:LASTEXITCODE = 1; '{"name":"ccf-push-lab-rg"}'; return }
                        if ($global:mode -eq 'show_malformed') { $global:LASTEXITCODE = 0; '{}'; return }
                        if ($global:mode -eq 'foreign') {
                            $global:LASTEXITCODE = 0
                            '{"name":"ccf-push-lab-rg","tags":{"nlzt-owner":"foreign"}}'
                        } else {
                            $global:LASTEXITCODE = 3
                        }
                        return
                    }
                    if ($request -match 'group create|group delete|deployment group create|--method PUT|--method DELETE') {
                        $global:mutations += $request
                        throw "Mutation attempted: $request"
                    }
                    throw "Unexpected mocked az call: $request"
                }

                $preview = & $env:CCF_DEPLOY_SCRIPT -WhatIf 6>&1 | Out-String
                if ($preview -notmatch 'no Azure resources or local state were changed') {
                    throw "Preview summary missing: $preview"
                }
                if (Test-Path -LiteralPath $env:CCF_STATE_PATH) {
                    throw 'WhatIf created an ownership state file'
                }
                if ($global:mutations.Count -ne 0) {
                    throw 'WhatIf attempted an Azure mutation'
                }

                $global:mode = 'foreign'
                $collision = ''
                try {
                    $null = & $env:CCF_DEPLOY_SCRIPT 6>&1
                } catch {
                    $collision = $_.Exception.Message
                }
                if ($collision -notmatch 'Refusing to adopt, overwrite, or delete it') {
                    throw "Foreign resource group was not rejected: $collision"
                }
                if ($global:mutations.Count -ne 0) {
                    throw 'Foreign resource group collision caused a mutation'
                }
                foreach ($failureMode in @('exists_error', 'exists_malformed', 'show_error', 'show_malformed')) {
                    $global:mode = $failureMode
                    $readFailure = ''
                    try { $null = & $env:CCF_DEPLOY_SCRIPT 6>&1 }
                    catch { $readFailure = $_.Exception.Message }
                    if ($readFailure -notmatch 'group existence lookup failed|unexpected group-existence response|group state lookup failed|invalid group state') {
                        throw "Group read failure was not refused ($failureMode): $readFailure"
                    }
                    if ($global:mutations.Count -ne 0 -or (Test-Path -LiteralPath $env:CCF_STATE_PATH)) {
                        throw "Group read failure caused a mutation or manifest write ($failureMode)"
                    }
                }
                'OK'
                """
            )
            env = os.environ.copy()
            env["CCF_DEPLOY_SCRIPT"] = str(deploy_path)
            env["CCF_STATE_PATH"] = str(state_path)
            result = subprocess.run(
                ["pwsh", "-NoLogo", "-NoProfile", "-Command", harness],
                check=False,
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("OK", result.stdout)


if __name__ == "__main__":
    unittest.main()
