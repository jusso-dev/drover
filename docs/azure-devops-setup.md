# Azure DevOps Setup Guide — Drover Microsoft Sentinel

This guide walks through configuring **DroverSentinel@1** (`Node20_1` cross-platform task), **Workload Identity Federation (OIDC)** with zero client secrets, **Azure Repos branch-policy build validation**, and **Pull Request comment permissions**.

---

## 1. Workload Identity Federation (OIDC) Service Connection

1. In Azure DevOps, open **Project Settings -> Service connections -> New service connection -> Azure Resource Manager**.
2. Choose **Workload Identity federation (automatic)** (recommended) or manual federated credential.
3. Scope the connection to the Resource Group (or Subscription) hosting your Microsoft Sentinel Log Analytics workspace.
4. Assign the managed identity / app registration:
   - **Microsoft Sentinel Contributor** on the Sentinel Resource Group / Workspace
   - **Log Analytics Contributor** on the Log Analytics Workspace (for Hunting Queries & Parsers)
   - **Workbook Contributor** (if deploying Workbooks)
   - **Microsoft Sentinel Automation Contributor** (if deploying Automation Rules targeting Logic App playbooks)
5. Name the service connection (e.g., `sc-sentinel-prod-wif`) and pass it to `connectedServiceNameARM` in `DroverSentinel@1`.

---

## 2. Azure Repos Branch Policy & `Contribute to pull requests` Permission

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
- **Step 1 (`Validate & Plan Sentinel Bundle (Isolated)`)** never receives `SYSTEM_ACCESSTOKEN` and automatically enables `--redact-ti=true` so TLP:RED and TLP:AMBER indicators are never exposed in downloadable HTML artifacts.
- **Step 2 (`Publish Trusted Azure Repos PR Plan Comment`)** runs only `drover pr-comment <summary.md>` with `SYSTEM_ACCESSTOKEN` after Step 1 completes.

---

## 3. Packaging & Smoke-Testing the VSIX Extension

Build the cross-platform self-contained binaries (`win-x64`, `linux-x64`, `osx-arm64`) and package the VSIX:

```pwsh
./azure-devops-extension/build-extension.ps1
```

Smoke-test the `Node20_1` task handler locally on Windows, Linux, or macOS:

```bash
INPUT_COMMAND=plan \
INPUT_MANIFESTPATH=examples/drover.yaml \
INPUT_HTMLREPORTPATH=/tmp/drover-ado-smoke.html \
INPUT_JUNITREPORTPATH=/tmp/drover-ado-smoke.xml \
node azure-devops-extension/tasks/DroverSentinelV1/index.js
```
