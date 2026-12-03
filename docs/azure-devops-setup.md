# Azure DevOps Setup & Permissions Guide — Drover Microsoft Sentinel

This guide covers configuring **DroverSentinel@1** (`Node20_1` cross-platform task), **least-privilege Azure RBAC permissions** for deploying and managing analytic rules, **Workload Identity Federation (OIDC)**, **pulling existing enabled rules and skipping over them during CI/CD rollouts**, and **Azure Repos PR validation**.

---

## 1. Required Permissions (Azure RBAC & Azure DevOps)

### Azure RBAC Roles by Operation

Assign roles to the Entra ID Managed Identity or App Registration backing your Azure Resource Manager service connection, scoped to the **Log Analytics Workspace** or its **Resource Group** (avoid subscription-wide Contributor).

| Operation / Content Type | Minimum Built-in Azure Role | Exact ARM Resource Actions | Notes |
|---|---|---|---|
| **PR Drift Plan (`drover plan`) & Pull Enabled Rules (`drover export --enabled-only`)** | **Microsoft Sentinel Reader** | `Microsoft.SecurityInsights/alertRules/read`<br>`Microsoft.OperationalInsights/workspaces/read` | Ideal for a read-only PR validation service connection (`sc-sentinel-plan-wif`). |
| **Deploy, Update, Enable/Disable, or Delete Analytic Rules** | **Microsoft Sentinel Contributor** | `Microsoft.SecurityInsights/alertRules/read`<br>`Microsoft.SecurityInsights/alertRules/write`<br>`Microsoft.SecurityInsights/alertRules/delete` | Also covers Content Hub solutions, Watchlists, and Threat Intelligence uploads. **Note:** `Microsoft Sentinel Responder` is **not** enough (incidents only). |
| **Hunting Queries, KQL/ASIM Parsers, `--test-query`, `drover schema export`** | **Log Analytics Contributor** (or `Log Analytics Reader` for query/schema only) | `Microsoft.OperationalInsights/workspaces/savedSearches/*`<br>`Microsoft.OperationalInsights/workspaces/query/read` | Required because Sentinel hunting queries and parsers are stored as Log Analytics `savedSearches`. |
| **Workbooks** | **Workbook Contributor** | `Microsoft.Insights/workbooks/read`, `write`, `delete` | Required only if deploying Workbooks. |
| **Automation Rules + Playbooks** | **Microsoft Sentinel Automation Contributor** (+ **Logic App Contributor** on playbook RG) | `Microsoft.SecurityInsights/automationRules/*` | Required only if deploying Automation Rules that invoke Logic Apps. |

### Least-Privilege Custom Role (Analytic Rules Only — Strict DevOps)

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

1. **`sc-sentinel-plan-wif`** (**Microsoft Sentinel Reader**): Used in Pull Request build validation so PRs get live drift diffs (`+ create`, `~ update`, `= unchanged`, `skip enabled`) with **zero write access**.
2. **`sc-sentinel-deploy-wif`** (**Microsoft Sentinel Contributor** or custom **Sentinel Analytic Rules DevOps Deployer**): Used only on `main` inside an **Azure DevOps Environment** (`sentinel-production`) protected by required human **Approvals and checks**.

---

## 2. Workload Identity Federation (OIDC) Service Connection

1. In Azure DevOps, open **Project Settings → Service connections → New service connection → Azure Resource Manager**.
2. Choose **Workload Identity federation (automatic)** (recommended, zero client secrets). Standard **Service Principal** connections are also supported by `DroverSentinel@1`.
3. Scope the connection to the Resource Group hosting your Sentinel Log Analytics workspace.
4. Assign the RBAC role(s) from Section 1 to the created managed identity / app registration.
5. Pass the connection name to `connectedServiceNameARM` in `DroverSentinel@1` or `azureServiceConnection` in the pipeline templates.

---

## 3. Pulling Existing Enabled Rules & Skipping Them in DevOps

When onboarding an existing production Sentinel workspace into DevOps (or rolling out a community pack like `ThreatDefence/agentic-attack-detections` or `Azure/Azure-Sentinel`), you often want to:
1. **Pull out existing enabled analytic rules** as a clean baseline snapshot, and
2. **Skip over any rule already enabled in Sentinel** during DevOps deployments so live production rules are never overwritten or accidentally disabled.

### Pull Out Existing Enabled Analytic Rules

```bash
# C# CLI — exports ONLY enabled analytic rules + drover.yaml
drover export ./enabled-baseline \
  --enabled-only --analytic-rules-only \
  --subscription "$SUB" --rg "$RG" --workspace "$WS"
```

```pwsh
# PowerShell — inspect or export only enabled analytic rules
Get-DroverAnalyticRule -EnabledOnly | Format-Table DisplayName, Kind, Severity, Id
Export-DroverBundle -OutputDirectory ./enabled-baseline -EnabledOnly -AnalyticRulesOnly
```

```yaml
# Azure DevOps Task — scheduled backup of enabled analytic rules
- task: DroverSentinel@1
  displayName: Export Enabled Analytic Rules Baseline
  inputs:
    connectedServiceNameARM: 'sc-sentinel-plan-wif'
    command: 'export'
    enabledOnly: true
    analyticRulesOnly: true
    resourceGroupName: '$(SENTINEL_RESOURCE_GROUP)'
    workspaceName: '$(SENTINEL_WORKSPACE_NAME)'
    outputDirectory: '$(Build.ArtifactStagingDirectory)/enabled-baseline'
```

### Skip Existing Enabled Analytic Rules During Rollout

Set `skipExistingEnabled: true` (or `--skip-existing-enabled` / `-SkipExistingEnabled`). Drover checks live workspace rules by **both** rule GUID and `displayName` — any rule already enabled in Sentinel is safely skipped (`Action: Skipped`) even if the incoming YAML/ARM template has `enabled: false` or `--force` is set:

```yaml
# Option A: DroverSentinel@1 direct analytic rules import (skips existing enabled rules)
- task: DroverSentinel@1
  displayName: Import Sentinel Analytic Rules (Protect Existing Enabled)
  inputs:
    connectedServiceNameARM: 'sc-sentinel-deploy-wif'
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
# Option B: Reusable templates (live PR plan + environment-gated deploy)
stages:
  - stage: Validate
    jobs:
      - template: azure-pipelines/templates/drover-validate-plan.yml
        parameters:
          rulesPath: 'frameworks/*/sentinel/analytics/*.yaml,general/sentinel/analytics/*.yaml'
          azureServiceConnection: 'sc-sentinel-plan-wif'
          subscriptionId: '$(SENTINEL_SUBSCRIPTION_ID)'
          resourceGroupName: '$(SENTINEL_RESOURCE_GROUP)'
          workspaceName: '$(SENTINEL_WORKSPACE_NAME)'
          skipExistingEnabled: true
          postPrComment: true

  - stage: Deploy
    dependsOn: Validate
    condition: and(succeeded(), eq(variables['Build.SourceBranch'], 'refs/heads/main'))
    jobs:
      - template: azure-pipelines/templates/drover-deploy.yml
        parameters:
          environmentName: 'sentinel-production'
          azureServiceConnection: 'sc-sentinel-deploy-wif'
          rulesPath: 'frameworks/*/sentinel/analytics/*.yaml,general/sentinel/analytics/*.yaml'
          enableRules: 'true'
          skipExistingEnabled: true
          checkRbac: true
          usePowerShell: false # set true to execute via PowerShell Import-DroverAnalyticRule
          subscriptionId: '$(SENTINEL_SUBSCRIPTION_ID)'
          resourceGroupName: '$(SENTINEL_RESOURCE_GROUP)'
          workspaceName: '$(SENTINEL_WORKSPACE_NAME)'
```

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
- **Step 1 (`Validate & Plan`)** never receives `SYSTEM_ACCESSTOKEN` and enables `--redact-ti=true` so TLP:RED/AMBER indicators are never leaked into HTML artifacts.
- **Step 2 (`Publish Trusted Azure Repos PR Plan Comment`)** receives `SYSTEM_ACCESSTOKEN` only to run `drover pr-comment <summary.md>` on the generated Markdown file.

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
