# Azure DevOps Setup Guide — Drover Microsoft Sentinel

This guide walks through configuring **DroverSentinel@1** (`Node20_1` cross-platform task), **Workload Identity Federation (OIDC)** (or Service Principal) service connections, **direct analytic rule imports** (YAML globs, ARM templates, Content Hub `mainTemplate.json`), **Azure Repos branch-policy build validation**, and **Pull Request comment permissions**.

---

## 1. Workload Identity Federation (OIDC) Service Connection

1. In Azure DevOps, open **Project Settings -> Service connections -> New service connection -> Azure Resource Manager**.
2. Choose **Workload Identity federation (automatic)** (recommended, zero secrets) or Service Principal.
3. Scope the connection to the Resource Group (or Subscription) hosting your Microsoft Sentinel Log Analytics workspace.
4. Assign the managed identity / app registration:
   - **Microsoft Sentinel Contributor** on the Sentinel Resource Group / Workspace
   - **Log Analytics Contributor** on the Log Analytics Workspace (for Hunting Queries & Parsers)
   - **Workbook Contributor** (if deploying Workbooks)
   - **Microsoft Sentinel Automation Contributor** (if deploying Automation Rules targeting Logic App playbooks)
5. Name the service connection (e.g., `sc-sentinel-prod-wif`) and pass it to `connectedServiceNameARM` in `DroverSentinel@1` or `azureServiceConnection` in the pipeline templates.

---

## 2. Importing Analytic Rules in Azure Pipelines

Drover supports **three** ways to import analytic rules (Scheduled, NRT, MicrosoftSecurityIncidentCreation, YAML, ARM JSON templates, and Content Hub `mainTemplate.json`) in Azure DevOps:

### Option A: `DroverSentinel@1` Extension Task (Manifest or Direct Glob/ARM)

```yaml
# Direct import of YAML globs or ARM templates (no drover.yaml required)
- task: DroverSentinel@1
  displayName: Import Sentinel Analytic Rules
  inputs:
    connectedServiceNameARM: 'sc-sentinel-prod-wif'
    command: 'import-rules'
    rulesPath: |
      frameworks/*/sentinel/analytics/*.yaml
      general/sentinel/analytics/*.yaml
      behaviors/sentinel/analytics/*.yaml
    enableRules: 'true' # keep | true | false
    resourceGroupName: '$(SENTINEL_RESOURCE_GROUP)'
    workspaceName: '$(SENTINEL_WORKSPACE_NAME)'
    checkRbac: true
    junitReportPath: '$(Agent.TempDirectory)/drover-validation.xml'
    htmlReportPath: '$(Build.ArtifactStagingDirectory)/drover-deploy.html'
```

### Option B: Reusable Pipeline Templates (`drover-validate-plan.yml` & `drover-deploy.yml`)

```yaml
stages:
  - stage: Validate
    jobs:
      - template: azure-pipelines/templates/drover-validate-plan.yml
        parameters:
          rulesPath: 'frameworks/*/sentinel/analytics/*.yaml,general/sentinel/analytics/*.yaml'
          azureServiceConnection: 'sc-sentinel-prod-wif' # optional: enables live PR drift diff
          subscriptionId: '$(SENTINEL_SUBSCRIPTION_ID)'
          resourceGroupName: '$(SENTINEL_RESOURCE_GROUP)'
          workspaceName: '$(SENTINEL_WORKSPACE_NAME)'
          postPrComment: true

  - stage: Deploy
    dependsOn: Validate
    condition: and(succeeded(), eq(variables['Build.SourceBranch'], 'refs/heads/main'))
    jobs:
      - template: azure-pipelines/templates/drover-deploy.yml
        parameters:
          environmentName: 'sentinel-production'
          azureServiceConnection: 'sc-sentinel-prod-wif'
          rulesPath: 'deploy/sentinel/artex.json'
          enableRules: 'true'
          usePowerShell: false # set true to run via PowerShell Import-DroverAnalyticRule
          subscriptionId: '$(SENTINEL_SUBSCRIPTION_ID)'
          resourceGroupName: '$(SENTINEL_RESOURCE_GROUP)'
          workspaceName: '$(SENTINEL_WORKSPACE_NAME)'
```

### Option C: Direct `AzureCLI@2` Step (PowerShell or C# CLI)

```yaml
- task: AzureCLI@2
  displayName: Import Analytic Rules via PowerShell
  inputs:
    azureSubscription: 'sc-sentinel-prod-wif'
    scriptType: pscore
    scriptLocation: inlineScript
    inlineScript: |
      $token = az account get-access-token --subscription "$(SENTINEL_SUBSCRIPTION_ID)" --resource https://management.azure.com/ --query accessToken -o tsv
      Write-Host "##vso[task.setsecret]$token"
      Import-Module ./module/Drover/Drover.psd1 -Force
      Connect-DroverSentinel -SubscriptionId "$(SENTINEL_SUBSCRIPTION_ID)" -ResourceGroupName "$(SENTINEL_RESOURCE_GROUP)" -WorkspaceName "$(SENTINEL_WORKSPACE_NAME)" -AccessToken $token | Out-Null
      Import-DroverAnalyticRule -Path "./deploy/sentinel/artex.json" -Enable
      Import-DroverAnalyticRule -Path "./frameworks/*/sentinel/analytics/*.yaml"
```

---

## 3. Azure Repos Branch Policy & `Contribute to pull requests` Permission

To run Drover automatically on every Pull Request and post/update a drift plan comment safely:

1. Navigate to **Project Settings -> Repositories -> `<your-repo>` -> Security**.
2. Select `<Project Name> Build Service (<Org>)`.
3. Set **Contribute to pull requests** to **Allow** (leave `Contribute` / `Force push` denied).
4. Navigate to **Repos -> Branches -> `main` -> Branch policies**:
   - Under **Build Validation**, click **+ Add build policy**.
   - Select your Drover validation pipeline (using `azure-pipelines/templates/drover-validate-plan.yml`).
   - Set **Trigger: Automatic**, **Policy requirement: Required**, and **Build expiration: Immediately when `main` is updated**.

### Security Boundary for `SYSTEM_ACCESSTOKEN`

`azure-pipelines/templates/drover-validate-plan.yml` separates validation/plan from PR commenting:
- **Step 1 (`Validate & Plan`)** never receives `SYSTEM_ACCESSTOKEN` and automatically enables `--redact-ti=true` so TLP:RED and TLP:AMBER indicators are never exposed in downloadable HTML artifacts.
- **Step 2 (`Publish Trusted Azure Repos PR Plan Comment`)** runs only `drover pr-comment <summary.md>` with `SYSTEM_ACCESSTOKEN` after Step 1 completes.

---

## 4. Packaging & Smoke-Testing the VSIX Extension

Build the cross-platform self-contained binaries (`win-x64`, `linux-x64`, `osx-arm64`) and package the VSIX:

```pwsh
./azure-devops-extension/build-extension.ps1
```

Smoke-test the `Node20_1` task handler locally on Windows, Linux, or macOS (both `plan` and `import-rules`):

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
INPUT_DRYRUN=true \
INPUT_HTMLREPORTPATH=/tmp/drover-ado-import.html \
INPUT_JUNITREPORTPATH=/tmp/drover-ado-import.xml \
node azure-devops-extension/tasks/DroverSentinelV1/index.js
```
