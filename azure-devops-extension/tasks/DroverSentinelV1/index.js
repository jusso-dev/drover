'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawnSync } = require('node:child_process');

function getInput(name, defaultValue = '') {
  const envKey = `INPUT_${name.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
  const val = process.env[envKey];
  return val !== undefined && val !== '' ? val.trim() : defaultValue;
}

function getBoolInput(name, defaultValue = false) {
  const raw = getInput(name);
  if (!raw) return defaultValue;
  return raw.toLowerCase() === 'true';
}

function getEndpointJson(prefix, endpointId) {
  if (!endpointId) return null;
  const raw = process.env[`${prefix}_${endpointId}`];
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function resolvePlatformRid() {
  if (process.platform === 'win32') return 'win-x64';
  if (process.platform === 'darwin') return process.arch === 'arm64' ? 'osx-arm64' : 'osx-x64';
  return 'linux-x64';
}

function resolveDroverBinary() {
  const rid = resolvePlatformRid();
  const exeName = process.platform === 'win32' ? 'drover.exe' : 'drover';
  const candidates = [
    path.join(__dirname, 'bin', `drover-${rid}`, exeName),
    path.join(__dirname, 'bin', exeName),
    process.env.DROVER_BINARY_PATH || ''
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      if (candidate.toLowerCase().endsWith('.dll')) {
        return { cmd: 'dotnet', prefixArgs: [candidate] };
      }
      if (process.platform !== 'win32') {
        try { fs.chmodSync(candidate, 0o755); } catch { /* ignore */ }
      }
      return { cmd: candidate, prefixArgs: [] };
    }
  }

  // Fallback to pre-built CLI dll or source repo CLI if running inside a repo checkout without pre-bundled binaries
  const repoRoot = process.env.BUILD_SOURCESDIRECTORY || process.cwd();
  const builtDll = path.join(repoRoot, 'src', 'Drover.Cli', 'bin', 'Release', 'net10.0', 'drover.dll');
  if (fs.existsSync(builtDll)) {
    return { cmd: 'dotnet', prefixArgs: [builtDll] };
  }
  const cliProj = path.join(repoRoot, 'src', 'Drover.Cli', 'Drover.Cli.csproj');
  if (fs.existsSync(cliProj)) {
    return { cmd: 'dotnet', prefixArgs: ['run', '--project', cliProj, '-c', 'Release', '--'] };
  }

  throw new Error(
    `Could not locate Drover binary for '${rid}' in '${path.join(__dirname, 'bin')}'. ` +
    'Package the VSIX with ./azure-devops-extension/build-extension.ps1 or set DROVER_BINARY_PATH.'
  );
}

async function exchangeAzureTokenIfConfigured(endpointId) {
  if (!endpointId) return { token: null, subscriptionId: null };

  const auth = getEndpointJson('ENDPOINT_AUTH', endpointId);
  const data = getEndpointJson('ENDPOINT_DATA', endpointId);
  const subscriptionId = data?.subscriptionId || null;

  if (!auth) {
    return { token: null, subscriptionId };
  }

  const clientId = auth.parameters?.serviceprincipalid;
  const tenantId = auth.parameters?.tenantid;

  // Scheme 1: Workload Identity Federation (OIDC — zero client secrets, recommended)
  if (auth.scheme === 'WorkloadIdentityFederation') {
    const oidcUri = process.env.SYSTEM_OIDCREQUESTURI;
    const systemToken = process.env.SYSTEM_ACCESSTOKEN;

    if (!clientId || !tenantId || !oidcUri || !systemToken) {
      return { token: null, subscriptionId };
    }

    const sep = oidcUri.includes('?') ? '&' : '?';
    const oidcUrl = `${oidcUri}${sep}api-version=7.1&serviceConnectionId=${encodeURIComponent(endpointId)}`;
    const oidcResp = await fetch(oidcUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${systemToken}`,
        'Content-Type': 'application/json'
      },
      body: '{}'
    });

    if (!oidcResp.ok) {
      throw new Error(`Failed to request Azure Pipelines OIDC assertion (HTTP ${oidcResp.status}).`);
    }

    const oidcJson = await oidcResp.json();
    const assertion = oidcJson.oidcToken;
    if (!assertion) {
      throw new Error('Azure Pipelines OIDC endpoint returned an empty oidcToken.');
    }

    const tokenUrl = `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;
    const form = new URLSearchParams({
      client_id: clientId,
      grant_type: 'client_credentials',
      scope: 'https://management.azure.com/.default',
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: assertion
    });

    const tokenResp = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString()
    });

    if (!tokenResp.ok) {
      throw new Error(`Entra ID WIF token exchange failed (HTTP ${tokenResp.status}).`);
    }

    const tokenJson = await tokenResp.json();
    if (!tokenJson.access_token) {
      throw new Error('Entra ID WIF token response did not contain access_token.');
    }

    return { token: tokenJson.access_token, subscriptionId };
  }

  // Scheme 2: Standard Azure RM Service Principal (client secret)
  if (auth.scheme === 'ServicePrincipal') {
    const clientSecret = auth.parameters?.serviceprincipalkey;
    if (!clientId || !tenantId || !clientSecret) {
      return { token: null, subscriptionId };
    }

    const tokenUrl = `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;
    const form = new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      grant_type: 'client_credentials',
      scope: 'https://management.azure.com/.default'
    });

    const tokenResp = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString()
    });

    if (!tokenResp.ok) {
      throw new Error(`Entra ID Service Principal token exchange failed (HTTP ${tokenResp.status}).`);
    }

    const tokenJson = await tokenResp.json();
    if (!tokenJson.access_token) {
      throw new Error('Entra ID Service Principal token response did not contain access_token.');
    }

    return { token: tokenJson.access_token, subscriptionId };
  }

  return { token: null, subscriptionId };
}

async function main() {
  const command = getInput('command', 'plan').toLowerCase();
  const manifestPath = getInput('manifestPath', 'drover.yaml');
  const rulesPath = getInput('rulesPath');
  const enableRules = getInput('enableRules', 'keep').toLowerCase();
  const skipExistingEnabled = getBoolInput('skipExistingEnabled', false);
  const enabledOnly = getBoolInput('enabledOnly', false);
  const analyticRulesOnly = getBoolInput('analyticRulesOnly', false);
  const endpointId = getInput('connectedServiceNameARM');
  let subscriptionId = getInput('subscriptionId');
  const resourceGroupName = getInput('resourceGroupName');
  const workspaceName = getInput('workspaceName');
  const dryRun = getBoolInput('dryRun', false);
  const force = getBoolInput('force', false);
  const checkRbac = getBoolInput('checkRbac', false);
  const prune = getBoolInput('prune', false);
  const statePath = getInput('statePath');
  const planOut = getInput('planOut');
  const planIn = getInput('planIn');
  const schemaPath = getInput('schemaPath');
  const targetsFile = getInput('targetsFile');
  const canary = getInput('canary');
  const maxChanges = getInput('maxChanges');
  const redactTi = getBoolInput('redactThreatIntel', true);
  const junitReportPath = getInput('junitReportPath');
  const htmlReportPath = getInput('htmlReportPath');
  const outputDirectory = getInput('outputDirectory');
  const failOn = getInput('failOn', 'error').toLowerCase();
  const playbookResourceGroups = getInput('playbookResourceGroups');
  let uploadSummary = false;

  const tempDir = process.env.AGENT_TEMPDIRECTORY || os.tmpdir();
  const summaryPath = path.join(tempDir, `drover-${command}-summary.md`);

  const authRes = await exchangeAzureTokenIfConfigured(endpointId);
  if (!subscriptionId && authRes.subscriptionId) {
    subscriptionId = authRes.subscriptionId;
  }

  const env = { ...process.env };
  if (authRes.token) {
    env.AZURE_ACCESS_TOKEN = authRes.token;
  }

  const { cmd, prefixArgs } = resolveDroverBinary();
  const cliArgs = [...prefixArgs];

  const appendWorkspaceArgs = () => {
    if (subscriptionId) cliArgs.push('--subscription', subscriptionId);
    if (resourceGroupName) cliArgs.push('--rg', resourceGroupName);
    if (workspaceName) cliArgs.push('--workspace', workspaceName);
  };

  switch (command) {
    case 'validate':
      cliArgs.push('validate', manifestPath, '--ado', `--redact-ti=${redactTi}`);
      if (schemaPath) cliArgs.push('--schema', schemaPath);
      if (junitReportPath) cliArgs.push('--junit', junitReportPath);
      if (htmlReportPath) cliArgs.push('--html', htmlReportPath);
      appendWorkspaceArgs();
      break;

    case 'plan':
      cliArgs.push('plan', manifestPath, '--ado', '--summary', summaryPath, `--redact-ti=${redactTi}`);
      if (targetsFile) {
        cliArgs.push('--targets-file', targetsFile);
        if (canary) cliArgs.push('--canary', canary);
      } else if (!subscriptionId || !resourceGroupName || !workspaceName) {
        cliArgs.push('--offline');
      } else {
        appendWorkspaceArgs();
      }
      if (checkRbac) cliArgs.push('--check-rbac');
      if (prune) cliArgs.push('--prune');
      if (skipExistingEnabled) cliArgs.push('--skip-existing-enabled');
      if (statePath) cliArgs.push('--state', statePath);
      if (planOut) cliArgs.push('--plan-out', planOut);
      if (junitReportPath) cliArgs.push('--junit', junitReportPath);
      if (htmlReportPath) cliArgs.push('--html', htmlReportPath);
      break;

    case 'apply':
      cliArgs.push('apply', manifestPath, '--ado', '--summary', summaryPath);
      if (dryRun) cliArgs.push('--dry-run');
      if (force) cliArgs.push('--force');
      if (checkRbac) cliArgs.push('--check-rbac');
      if (prune) cliArgs.push('--prune');
      if (skipExistingEnabled) cliArgs.push('--skip-existing-enabled');
      if (statePath) cliArgs.push('--state', statePath);
      if (planIn) cliArgs.push('--plan-in', planIn);
      if (targetsFile) {
        cliArgs.push('--targets-file', targetsFile);
        if (canary) cliArgs.push('--canary', canary);
      }
      if (maxChanges) cliArgs.push('--max-changes', maxChanges);
      if (htmlReportPath) cliArgs.push('--html', htmlReportPath);
      appendWorkspaceArgs();
      break;

    case 'import-rules': {
      const specs = (rulesPath || manifestPath)
        .split(/[\r\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (specs.length === 0) {
        throw new Error("Input 'rulesPath' is required when command is 'import-rules'.");
      }
      cliArgs.push('import', 'analytic-rules', ...specs, '--ado', '--summary', summaryPath);
      if (enableRules === 'true') cliArgs.push('--enable');
      else if (enableRules === 'false') cliArgs.push('--disable');
      if (skipExistingEnabled) cliArgs.push('--skip-existing-enabled');
      if (dryRun) cliArgs.push('--dry-run');
      if (force) cliArgs.push('--force');
      if (checkRbac) cliArgs.push('--check-rbac');
      if (schemaPath) cliArgs.push('--schema', schemaPath);
      if (junitReportPath) cliArgs.push('--junit', junitReportPath);
      if (htmlReportPath) cliArgs.push('--html', htmlReportPath);
      appendWorkspaceArgs();
      break;
    }

    case 'export':
      cliArgs.push('export', outputDirectory || path.join(tempDir, 'sentinel-export'));
      if (enabledOnly) cliArgs.push('--enabled-only');
      if (analyticRulesOnly) cliArgs.push('--analytic-rules-only');
      appendWorkspaceArgs();
      break;

    case 'schema-export':
      cliArgs.push('schema', 'export', outputDirectory || path.join(tempDir, 'workspace-schema.json'));
      appendWorkspaceArgs();
      break;

    case 'cutover-audit': {
      // Read-only. A service-connection token is ARM-audience only, so Entra group checks (Microsoft Graph) are skipped.
      const outDir = outputDirectory || path.join(tempDir, 'drover-cutover');
      cliArgs.push('doctor', 'cutover');
      if (manifestPath && fs.existsSync(manifestPath)) cliArgs.push(manifestPath);
      cliArgs.push('--summary', summaryPath, '--sarif', path.join(outDir, 'drover-cutover.sarif'), '--out-json', path.join(outDir, 'drover-cutover.json'), '--fail-on', failOn);
      if (authRes.token) cliArgs.push('--no-graph');
      if (playbookResourceGroups) cliArgs.push('--playbook-rg', playbookResourceGroups);
      if (targetsFile) cliArgs.push('--targets-file', targetsFile);
      else appendWorkspaceArgs();
      uploadSummary = true;
      break;
    }

    case 'fleet-report': {
      // Read-only multi-workspace dashboard; publish outputDirectory as a pipeline artifact.
      if (!targetsFile) throw new Error("Input 'targetsFile' is required when command is 'fleet-report'.");
      const outDir = outputDirectory || path.join(tempDir, 'drover-fleet');
      cliArgs.push('fleet', 'report');
      if (manifestPath && fs.existsSync(manifestPath)) cliArgs.push(manifestPath);
      cliArgs.push('--targets-file', targetsFile, '--html', htmlReportPath || path.join(outDir, 'fleet.html'), '--out-json', path.join(outDir, 'fleet.json'), '--summary', summaryPath, '--fail-on', failOn === 'error' ? 'critical' : failOn === 'info' ? 'warning' : failOn);
      uploadSummary = true;
      break;
    }

    default:
      throw new Error(`Unsupported Drover command '${command}'.`);
  }

  const result = spawnSync(cmd, cliArgs, {
    stdio: 'inherit',
    env
  });

  if (result.error) {
    throw result.error;
  }

  if (uploadSummary && fs.existsSync(summaryPath)) {
    console.log(`##vso[task.uploadsummary]${summaryPath}`);
  }

  process.exit(result.status ?? 1);
}

main().catch((err) => {
  console.error(`##vso[task.logissue type=error]${err.message}`);
  console.error(`##vso[task.complete result=Failed;]${err.message}`);
  process.exit(1);
});
