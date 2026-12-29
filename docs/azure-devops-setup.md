# Azure DevOps Setup & Permissions Guide - Drover Microsoft Sentinel

Three ways to run Drover in Azure Pipelines:

| Option | Use it when |
|---|---|
| **Starter pipeline**: [`azure-pipelines/examples/sentinel-content.yml`](../azure-pipelines/examples/sentinel-content.yml) | You want PR validation + approval-gated deploys with no YAML to write. Copy it, change the values marked `<-`. |
| **Templates**: [`azure-pipelines/templates/`](../azure-pipelines/templates/) | You have your own pipeline and want the Drover jobs/steps in it. |
| **`DroverSentinel@1` task**: [`azure-devops-extension/`](../azure-devops-extension/) | You publish the Marketplace extension in your organisation. |

| Template | Type | What it does |
|---|---|---|
| `drover-validate-plan.yml` | job | Validates rules, threat intel, watchlists, Exchange blocked domains, or a `drover.yaml`, diffs against live targets if given a connection, publishes JUnit + HTML report, posts the plan as a PR comment. Never writes. |
| `drover-deploy.yml` | deployment job | Imports rules (`rulesPath`), threat intel (`threatIntelPath`), watchlists (`watchlistsPath`), Exchange blocked domains (`exchangeBlockDomainsPath`), or applies a bundle (`manifestPath`) behind an Environment approval. |
| `drover-threat-intel.yml` | job / deployment | Dedicated PR validation + approval-gated bulk Threat Intelligence uploader to Sentinel (CSV, TXT, STIX JSON, MISP JSON) with optional revocation sync. |
| `drover-watchlists.yml` | job / deployment | Dedicated PR validation + approval-gated bulk Watchlist sync to Sentinel (CSV/JSON with auto-inferred alias/search key or `.meta.yaml` sidecars). |
| `drover-exchange-block-domains.yml` | job / deployment | Dedicated PR validation/plan + approval-gated Exchange Online Tenant Allow/Block List (TABL) domain blocking from repo files (TXT, CSV, YAML, JSON, STIX) using OIDC/WIF with zero client secrets. |
| `drover-install.yml` | steps | Builds the `drover` CLI and puts it on `PATH`. Use it before your own `drover` steps. |
| `drover-script.yml` | steps | Runs a PowerShell script in `AzureCLI@2` (with a connection) or plain `pwsh` (without). |

**Tokens are never fetched or printed by the pipeline.** `AzureCLI@2` signs the Azure CLI in with the service
connection and `drover` uses that login itself. Do not add `az account get-access-token` / `Write-Host $token` /
`##vso[task.setsecret]$token` steps: masking only works after the value is already in the log, and
a token in a variable can leak through `set -x`, debug logging or an error message.

---

## 1. Required Permissions (Azure RBAC & Azure DevOps)

### Azure RBAC Roles by Operation

Assign roles to the Entra ID Managed Identity or App Registration backing your Azure Resource Manager service connection, scoped to the **Log Analytics Workspace** or its **Resource Group** (avoid subscription-wide Contributor).

| Operation / Content Type | Minimum Built-in Azure Role | Exact ARM Resource Actions | Notes |
|---|---|---|---|
| **PR Drift Plan (`drover plan`) & Pull Enabled Rules (`drover export --enabled-only`)** | **Microsoft Sentinel Reader** | `Microsoft.SecurityInsights/alertRules/read`<br>`Microsoft.OperationalInsights/workspaces/read` | Ideal for a read-only PR validation service connection (`sc-sentinel-plan`). |
| **Deploy, Update, Enable/Disable, or Delete Analytic Rules** | **Microsoft Sentinel Contributor** | `Microsoft.SecurityInsights/alertRules/read`<br>`Microsoft.SecurityInsights/alertRules/write`<br>`Microsoft.SecurityInsights/alertRules/delete` | Also covers Content Hub solutions, Watchlists, and Threat Intelligence uploads. **Note:** `Microsoft Sentinel Responder` is **not** enough (incidents only). |
| **Hunting Queries, KQL/ASIM Parsers, `--test-query`, `drover schema export`** | **Log Analytics Contributor** (or `Log Analytics Reader` for query/schema only) | `Microsoft.OperationalInsights/workspaces/savedSearches/*`<br>`Microsoft.OperationalInsights/workspaces/query/read` | Required because Sentinel hunting queries and parsers are stored as Log Analytics `savedSearches`. |
| **Workbooks** | **Workbook Contributor** | `Microsoft.Insights/workbooks/read`, `write`, `delete` | Required only if deploying Workbooks. |
| **Automation Rules + Playbooks** | **Microsoft Sentinel Automation Contributor** (+ **Logic App Contributor** on playbook RG) | `Microsoft.SecurityInsights/automationRules/*` | Required only if deploying Automation Rules that invoke Logic Apps. |
| **Defender XDR Custom Detections (CLI)** | Microsoft Graph **`CustomDetection.Read.All`** (plan/backup) or **`CustomDetection.ReadWrite.All`** (deploy/undo/restore) | `GET/POST/PATCH/DELETE /v1.0/security/rules/detectionRules` | Grant as **Application permissions** with admin consent on the WIF app registration. Azure RBAC roles and the Azure CLI first-party app do not grant Graph `CustomDetection.*`. Delegated users also need Defender XDR Unified RBAC **Detection tuning (Manage)**. |
| **Exchange Online Blocked Domains (TABL)** | **Tenant AllowBlockList Manager** (Exchange RBAC) + **`Exchange.ManageAsApp`** API permission | `New/Get/Remove-TenantAllowBlockListItems` (`https://outlook.office365.com/.default`) | Grant **Office 365 Exchange Online → Application permissions → `Exchange.ManageAsApp`** with admin consent on the WIF service connection app, then assign the Exchange RBAC role `Tenant AllowBlockList Manager` (or `Security Administrator` / `Exchange Administrator`). |

### Least-Privilege Custom Role (Analytic Rules Only, Strict DevOps)

If your security policy forbids granting full `Microsoft Sentinel Contributor` to a CI/CD pipeline that only manages Analytic Rules, create a custom role with only the exact ARM actions Drover calls:

```json
{
  "Name": "Sentinel Analytic Rules DevOps Deployer",
  "IsCustom": true,
  "Description": "Least-privilege role for Drover CI/CD pipelines managing Microsoft Sentinel analytic rules.",
  "Actions": [
    "Microsoft.OperationalInsights/workspaces/read",
    "Microsoft.SecurityInsights/alertRules/read",
    "Microsoft.SecurityInsights/alertRules/write",
    "Microsoft.SecurityInsights/alertRules/delete",
    "Microsoft.Authorization/permissions/read"
  ],
  "NotActions": [],
  "AssignableScopes": [
    "/subscriptions/<SUBSCRIPTION_ID>/resourceGroups/<RESOURCE_GROUP>"
  ]
}
```

> Remove `Microsoft.SecurityInsights/alertRules/delete` if your pipeline never uses `--prune` and never changes rule `kind` (e.g., `Scheduled` → `NRT`). Keeping `Microsoft.Authorization/permissions/read` lets Drover's `--check-rbac` preflight verify permissions automatically before deployment.

Assign via Azure CLI:

```bash
az role definition create --role-definition sentinel-analytic-rules-deployer.json

az role assignment create \
  --assignee-object-id "<SERVICE_PRINCIPAL_OBJECT_ID>" \
  --assignee-principal-type ServicePrincipal \
  --role "Sentinel Analytic Rules DevOps Deployer" \
  --scope "/subscriptions/<SUBSCRIPTION_ID>/resourceGroups/<RESOURCE_GROUP>/providers/Microsoft.OperationalInsights/workspaces/<WORKSPACE_NAME>"
```

### Recommended Two-Connection DevOps Separation

1. **`sc-sentinel-plan`** (**Microsoft Sentinel Reader**): Used in Pull Request build validation so PRs get live drift diffs (`+ create`, `~ update`, `= unchanged`, `skip enabled`) with **zero write access**.
2. **`sc-sentinel-deploy`** (**Microsoft Sentinel Contributor** or custom **Sentinel Analytic Rules DevOps Deployer**): Used only on `main` inside an **Azure DevOps Environment** (`sentinel-production`) protected by required human **Approvals and checks**.

---

## 2. Workload Identity Federation (OIDC) Service Connection

1. In Azure DevOps, open **Project Settings → Service connections → New service connection → Azure Resource Manager**.
2. Choose **Workload Identity federation (automatic)** (recommended, zero client secrets). Standard **Service Principal** connections are also supported by `DroverSentinel@1`.
3. Scope the connection to the Resource Group hosting your Sentinel Log Analytics workspace.
4. Assign the RBAC role(s) from Section 1 to the created managed identity / app registration.
5. Pass the connection name to `connectedServiceNameARM` in `DroverSentinel@1` or `azureServiceConnection` in the pipeline templates.
6. To use the templates straight from GitHub, also create a **GitHub** service connection (any read-only account) and
   reference it as `endpoint:` under `resources.repositories` (the starter pipeline calls it `github`).
7. Create the Environment (**Pipelines → Environments → New → `sentinel-production`**) and add an **Approvals** check.
8. Add pipeline variables `SENTINEL_SUBSCRIPTION_ID`, `SENTINEL_RESOURCE_GROUP`, `SENTINEL_WORKSPACE_NAME` (not secrets).

---

## 3. Pulling Existing Enabled Rules & Skipping Them in DevOps

When onboarding an existing production Sentinel workspace into DevOps (or rolling out a community pack like `ThreatDefence/agentic-attack-detections` or `Azure/Azure-Sentinel`), you often want to:
1. **Pull out existing enabled analytic rules** as a clean baseline snapshot, and
2. **Skip over any rule already enabled in Sentinel** during DevOps deployments so live production rules are never overwritten or accidentally disabled.

### Pull Out Existing Enabled Analytic Rules

```bash
# C# CLI: exports ONLY enabled analytic rules + drover.yaml
drover export ./enabled-baseline \
  --enabled-only --analytic-rules-only \
  --subscription "$SUB" --rg "$RG" --workspace "$WS"
```

```pwsh
# PowerShell: inspect or export only enabled analytic rules
Get-DroverAnalyticRule -EnabledOnly | Format-Table DisplayName, Kind, Severity, Id
Export-DroverBundle -OutputDirectory ./enabled-baseline -EnabledOnly -AnalyticRulesOnly
```

Exporting to the same folder again refreshes it. If its `drover.yaml` was edited by hand, the export stops, unless you pass `--force` (`-Force` in PowerShell). The Azure DevOps task has no such input, so give it a folder of its own.

```yaml
# Azure DevOps Task: scheduled backup of enabled analytic rules
- task: DroverSentinel@1
  displayName: Export Enabled Analytic Rules Baseline
  inputs:
    connectedServiceNameARM: 'sc-sentinel-plan'
    command: 'export'
    enabledOnly: true
    analyticRulesOnly: true
    resourceGroupName: '$(SENTINEL_RESOURCE_GROUP)'
    workspaceName: '$(SENTINEL_WORKSPACE_NAME)'
    outputDirectory: '$(Build.ArtifactStagingDirectory)/enabled-baseline'
```

### Skip Existing Enabled Analytic Rules During Rollout

A deployment that would switch off live rules, because the files say `enabled: false`, changes nothing and exits `6` until you choose. `keepEnabled: true` (or `--keep-enabled` / `-KeepEnabled`) updates those rules and leaves them on. `--yes` / `-DisableLiveRules` switches them off.

To leave enabled rules exactly as they are, set `skipExistingEnabled: true` (or `--skip-existing-enabled` / `-SkipExistingEnabled`). Drover checks live workspace rules by **both** rule GUID and `displayName`: any rule already enabled in Sentinel is safely skipped (`Action: Skipped`) even if the incoming YAML/ARM template has `enabled: false` or `--force` is set:

```yaml
# Option A: DroverSentinel@1 direct analytic rules import (skips existing enabled rules)
- task: DroverSentinel@1
  displayName: Import Sentinel Analytic Rules (Protect Existing Enabled)
  inputs:
    connectedServiceNameARM: 'sc-sentinel-deploy'
    command: 'import-rules'
    rulesPath: |
      frameworks/*/sentinel/analytics/*.yaml
      general/sentinel/analytics/*.yaml
      deploy/sentinel/artex.json
    enableRules: 'keep'
    skipExistingEnabled: true
    checkRbac: true
    resourceGroupName: '$(SENTINEL_RESOURCE_GROUP)'
    workspaceName: '$(SENTINEL_WORKSPACE_NAME)'
    junitReportPath: '$(Agent.TempDirectory)/drover-validation.xml'
    htmlReportPath: '$(Build.ArtifactStagingDirectory)/drover-deploy.html'
```

```yaml
# Option B: Templates (or just use azure-pipelines/examples/sentinel-content.yml)
resources:
  repositories:
    - repository: drover
      type: github
      name: jusso-dev/drover
      endpoint: github

stages:
  - stage: Validate
    jobs:
      - template: azure-pipelines/templates/drover-validate-plan.yml@drover
        parameters:
          rulesPath: 'frameworks/*/sentinel/analytics/*.yaml,general/sentinel/analytics/*.yaml'
          azureServiceConnection: 'sc-sentinel-plan'
          subscriptionId: '$(SENTINEL_SUBSCRIPTION_ID)'
          resourceGroupName: '$(SENTINEL_RESOURCE_GROUP)'
          workspaceName: '$(SENTINEL_WORKSPACE_NAME)'
          skipExistingEnabled: true

  - stage: Deploy
    dependsOn: Validate
    condition: and(succeeded(), eq(variables['Build.SourceBranch'], 'refs/heads/main'))
    jobs:
      - template: azure-pipelines/templates/drover-deploy.yml@drover
        parameters:
          environmentName: 'sentinel-production'
          azureServiceConnection: 'sc-sentinel-deploy'
          subscriptionId: '$(SENTINEL_SUBSCRIPTION_ID)'
          resourceGroupName: '$(SENTINEL_RESOURCE_GROUP)'
          workspaceName: '$(SENTINEL_WORKSPACE_NAME)'
          rulesPath: 'frameworks/*/sentinel/analytics/*.yaml,general/sentinel/analytics/*.yaml'
          enableRules: 'true'
          skipExistingEnabled: true
```

### Template parameters

`drover-validate-plan.yml`

| Parameter | Default | Meaning |
|---|---|---|
| `rulesPath` | `''` | Rule files, folders or globs (comma or newline separated). Runs `drover import analytic-rules --dry-run`. |
| `manifestPath` | `drover.yaml` | Used when `rulesPath` is empty. Runs `drover plan`. |
| `azureServiceConnection` | `''` | Read-only connection for a live diff. Empty = offline validation, no Azure access. |
| `subscriptionId` / `resourceGroupName` / `workspaceName` | `''` | Workspace to diff against. |
| `cloud` | `''` | Optional sovereign cloud (`AzureCloud`, `AzureUSGovernment`, `AzureChinaCloud`). |
| `skipExistingEnabled` | `false` | Report rules already enabled in Sentinel as skipped. |
| `keepEnabled` | `false` | Plan updates to rules already enabled in Sentinel without disabling them. |
| `postPrComment` | `true` | Post/update a plan comment on Azure Repos PRs. Each pipeline job keeps its own comment. When Drover cannot finish, the comment says why, so it does not go on showing the plan of an earlier commit. |
| `extraArgs` | `''` | Extra `drover` flags, e.g. `--redact-kql`. |
| `vmImage`, `droverVersion`, `droverSourcePath` | `ubuntu-latest`, `main`, `''` | Agent image; Drover branch/tag to build; or build from a local checkout instead. |

`drover-deploy.yml`

| Parameter | Default | Meaning |
|---|---|---|
| `environmentName` | `sentinel-production` | Environment the deployment job targets (put an Approvals check on it). |
| `azureServiceConnection`, `subscriptionId`, `resourceGroupName`, `workspaceName` | required | Write connection and target workspace. |
| `cloud` | `''` | Optional sovereign cloud (`AzureCloud`, `AzureUSGovernment`, `AzureChinaCloud`). |
| `rulesPath` / `manifestPath` | `''` / `drover.yaml` | Same as above; runs `drover import analytic-rules` or `drover apply`. |
| `enableRules` | `keep` | `rulesPath` only: keep the files' `enabled` value or force `true`/`false`. |
| `skipExistingEnabled` | `false` | Don't touch rules already enabled in Sentinel. |
| `keepEnabled` | `false` | Update rules already enabled in Sentinel and leave them enabled. |
| `checkRbac` | `true` | Check the connection's permissions before writing (exit 3 if missing). |
| `dryRun` | `false` | Show what would change without writing. |
| `prune` | `false` | `manifestPath` only: delete managed content removed from the repo. |
| `confirmDestructive` | `false` | Pass `--yes` to confirm destructive `Delete`/`Replace` changes and switching off live rules (default `false` previews safely and exits `6`). |
| `extraArgs` | `''` | Extra flags, e.g. `--max-changes 50`. |
| `vmImage`, `droverVersion`, `droverSourcePath` | as above | |

Both templates publish their reports as a pipeline artefact (`drover-plan-*` / `drover-deploy-*`).

---

## 3a. Scheduled Backup and Drift Check

[`azure-pipelines/examples/sentinel-operations.yml`](../azure-pipelines/examples/sentinel-operations.yml) runs nightly on a schedule
(`always: true`, so it runs even when the repo did not change):

- **Backup** (`templates/drover-backup.yml`): `drover backup create --storage-account <acct> --container <c> --keep 30`. Writes
  `<subscription>/<rg>/<workspace>/<UTC timestamp>.zip` with a SHA-256 manifest and deletes backups beyond `keep`.
- **Drift** (`templates/drover-drift.yml`): `drover drift drover.yaml --unmanaged --attribute`. Publishes a JUnit run (one failure per
  drifted resource) and a markdown summary tab, and fails the job (exit 5) so normal pipeline-failure notifications fire.

Grant the schedule's service connection (workload identity federation, no secrets):

```bash
SP=<service-connection-app-id>
WS=/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.OperationalInsights/workspaces/$WS_NAME
az role assignment create --assignee $SP --role "Microsoft Sentinel Reader" --scope $WS
az role assignment create --assignee $SP --role "Log Analytics Reader"      --scope $WS   # health, attribution, watchlist items
az role assignment create --assignee $SP --role "Storage Blob Data Contributor" \
  --scope /subscriptions/$SUB/resourceGroups/$BACKUP_RG/providers/Microsoft.Storage/storageAccounts/$ACCT/blobServices/default/containers/$CONTAINER
```

Turn on blob soft delete (and, for ransomware resistance, a time-based immutability policy longer than `keep` days) on the
container. Drover never uses account keys, SAS tokens or connection strings; a blob URL with a query string is rejected.

Restore or migrate from a pipeline the same way as locally, behind an approval-gated environment and a Contributor connection:

```bash
drover backup verify https://$ACCT.blob.core.windows.net/$CONTAINER/<blob>.zip
drover restore https://$ACCT.blob.core.windows.net/$CONTAINER/<blob>.zip --dry-run
drover migrate --to-workspace law-sentinel-dr --to-rg rg-secops-dr --disable-rules --dry-run
```

## 3b. Bulk Threat Indicators, Watchlists, and Exchange Blocked Domains from DevOps Files

Copy [`azure-pipelines/examples/threat-intel-watchlists-exchange.yml`](../azure-pipelines/examples/threat-intel-watchlists-exchange.yml) to validate on PRs and deploy on `main` from folders in your Azure Repos repository:

- **`threat-intel/**/*`** (`drover import threat-intel` / `drover-threat-intel.yml` / `DroverSentinel@1` `command: import-ti`): parses CSV, TXT, STIX 2.1 JSON, and MISP JSON files, refangs defanged IOCs, deduplicates across files, and uploads in batches of 100 to the Sentinel Upload Indicators API. Pair `--state` with `--sync-revocations` to revoke indicators removed from Git.
- **`watchlists/**/*`** (`drover import watchlists` / `drover-watchlists.yml` / `DroverSentinel@1` `command: import-watchlists`): loads CSV, JSON, or YAML descriptor files. Each CSV/JSON file automatically derives a valid Sentinel alias from its filename and infers `itemsSearchKey` from its first column, or reads explicit metadata from a sibling `<name>.meta.yaml` sidecar (see `examples/watchlists/vip-accounts.meta.yaml`). Existing watchlists are delta-synced row by row.
- **`exchange/**/*`** (`drover exchange block-domains` / `drover-exchange-block-domains.yml` / `DroverSentinel@1` `command: exchange-block-domains`): parses TXT (with `#` inline notes), CSV, YAML, JSON, or STIX files, validates domain/sender syntax, enforces `--protect` safelist guards, and syncs blocks to the Exchange Online Tenant Allow/Block List (`New/Get/Remove-TenantAllowBlockListItems`). Uses the same Workload Identity Federation (OIDC) service connection with zero client secrets and zero printed tokens.

### Granting Exchange Online TABL Permissions to Your WIF Service Connection

1. In **Microsoft Entra admin center → App registrations**, open the app registration backing your Azure DevOps WIF service connection (`sc-exchange-tabl`).
2. Under **API permissions → Add a permission → APIs my organization uses**, search for **Office 365 Exchange Online**, choose **Application permissions → `Exchange.ManageAsApp`**, and click **Grant admin consent**.
3. Assign a least-privilege Exchange management role (or Entra **Security Administrator** / **Exchange Administrator**) to the service principal:
   ```pwsh
   New-ServicePrincipal -AppId "<APP_CLIENT_ID>" -ObjectId "<ENTERPRISE_APP_OBJECT_ID>" -DisplayName "Drover Exchange TABL"
   New-ManagementRoleAssignment -Role "Tenant AllowBlockList Manager" -App "<APP_CLIENT_ID>"
   ```

### Granting Microsoft Defender XDR Permissions to Your WIF Service Connection

If your `drover.yaml` includes `defenderDetections` (CLI only), grant Microsoft Graph permissions on the same WIF app registration (zero client secrets):

1. Open **Microsoft Entra admin centre → App registrations** and select the app backing your WIF service connection (`sc-sentinel-plan` or `sc-sentinel-deploy`).
2. Under **API permissions → Add a permission → Microsoft Graph → Application permissions**, add:
   - `CustomDetection.Read.All` on the read-only PR plan / backup connection.
   - `CustomDetection.ReadWrite.All` on the approval-gated deploy connection.
3. Click **Grant admin consent**.
4. Set `DEFENDER_TENANT_ID` (or `defender.tenantId` in `drover.yaml`). Drover acquires the Graph token directly from the WIF/OIDC identity and never logs or exports access tokens.

## 3c. GitHub Actions Pipelines (OIDC)

Two ready-to-copy GitHub Actions workflows ship in `examples/github-actions/` (using `azure/login@v2` with OIDC federation and verified SHA-256 CLI downloads):

- [`examples/github-actions/sentinel-deploy.yml`](../examples/github-actions/sentinel-deploy.yml): validates `drover.yaml`, publishes a diff plan on PRs (`GITHUB_STEP_SUMMARY` + signed `plan.json` artefact), and deploys to Sentinel + Defender XDR on merges to `main` behind a `sentinel-production` environment approval with `--disable-rules --keep-enabled --check-rbac`.
- [`examples/github-actions/sentinel-operations.yml`](../examples/github-actions/sentinel-operations.yml): nightly backup to Azure Storage, drift detection, and log source health checks.

---

## 4. Azure Repos Branch Policy & PR Comment Permissions

To run Drover automatically on every Pull Request and post/update a single drift plan comment:

1. Open **Project Settings → Repositories → `<your-repo>` → Security**.
2. Select **`<Project Name> Build Service (<Org>)`**.
3. Set **Contribute to pull requests** to **Allow** (leave `Contribute` and `Force push` **Denied**).
4. Open **Repos → Branches → `main` → Branch policies → Build Validation → + Add build policy**:
   - Select your Drover validation pipeline.
   - Set **Trigger: Automatic**, **Policy requirement: Required**, and **Build expiration: Immediately when `main` is updated**.

### Security Boundary for `SYSTEM_ACCESSTOKEN`

`azure-pipelines/templates/drover-validate-plan.yml` isolates PR evaluation from Azure Repos write tokens:
- **`Validate and plan`** reads the PR's content but never receives `SYSTEM_ACCESSTOKEN`. In pipeline mode (`--ado`) the log, the reports, the summary and a saved plan hide every indicator that is not TLP:GREEN or TLP:CLEAR by default.
- **`Post plan as PR comment`** is the only step that receives `SYSTEM_ACCESSTOKEN`, and only runs `drover pr-comment <summary.md>` on the generated Markdown file. The token is passed as an environment variable and never printed.
- **Rule text cannot run pipeline commands.** Azure Pipelines acts on any log line that holds `##vso[...]`. In a pipeline, the CLI, the task, `drover.ps1` and the PowerShell module's own messages and tables print that text from rule names as `##vso%5B...`, so it does nothing. Text your own script prints from the objects Drover returns, for example with `Format-List` or `Write-Host`, is not changed.

---

## 5. Packaging & Smoke-Testing the VSIX Extension

```pwsh
./azure-devops-extension/build-extension.ps1
```

Smoke-test the `Node20_1` task handler locally on Windows, Linux, or macOS:

```bash
# Bundle plan smoke test
INPUT_COMMAND=plan \
INPUT_MANIFESTPATH=examples/drover.yaml \
INPUT_HTMLREPORTPATH=/tmp/drover-ado-smoke.html \
INPUT_JUNITREPORTPATH=/tmp/drover-ado-smoke.xml \
node azure-devops-extension/tasks/DroverSentinelV1/index.js

# Direct analytic rule import dry-run smoke test
INPUT_COMMAND=import-rules \
INPUT_RULESPATH=examples/analytic-rules/*.yaml \
INPUT_ENABLERULES=true \
INPUT_SKIPEXISTINGENABLED=true \
INPUT_DRYRUN=true \
INPUT_HTMLREPORTPATH=/tmp/drover-ado-import.html \
INPUT_JUNITREPORTPATH=/tmp/drover-ado-import.xml \
node azure-devops-extension/tasks/DroverSentinelV1/index.js
```
