'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');

function getInput(name, defaultValue = '') {
  const envKey = `INPUT_${name.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
  const val = process.env[envKey];
  if (val === undefined || val === '') return defaultValue;
  const trimmed = val.trim();
  // Azure Pipelines leaves $(name) as it is when the variable does not exist
  if (/^\$\([^()]+\)$/.test(trimmed)) {
    throw new Error(`Input '${name}' is '${trimmed}', but that pipeline variable is not defined.`);
  }
  return trimmed;
}

function getBoolInput(name, defaultValue = false) {
  const raw = getInput(name);
  if (!raw) return defaultValue;
  const value = raw.toLowerCase();
  if (['true', 'yes', 'on', '1'].includes(value)) return true;
  if (['false', 'no', 'off', '0'].includes(value)) return false;
  // Guessing "false" would turn a dry run into a live deployment
  throw new Error(`Invalid value '${raw}' for input '${name}'. Expected true or false.`);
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

function assertSecureTokenUrl(rawUrl, label) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid ${label} URL '${rawUrl}'.`);
  }
  const isLoopback = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '[::1]' || parsed.hostname === '::1';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    throw new Error(`Refusing to send credentials to insecure ${label} URL '${rawUrl}' (HTTPS required).`);
  }
  return parsed;
}

function resolveCloudEndpoints(cloudInput, endpointEnvironment) {
  const explicit = String(cloudInput || '').trim();
  const raw = (explicit || String(endpointEnvironment || '').trim()).toLowerCase();
  if (raw.includes('usgov') || raw === 'gcc' || raw === 'gcchigh' || raw === 'dod') {
    return {
      cloud: 'AzureUSGovernment',
      exchangeCloud: 'USGov',
      authorityHost: 'https://login.microsoftonline.us',
      armScope: 'https://management.usgovcloudapi.net/.default',
      exchangeScope: 'https://outlook.office365.us/.default'
    };
  }
  if (raw.includes('china')) {
    return {
      cloud: 'AzureChina',
      exchangeCloud: 'Commercial',
      authorityHost: 'https://login.chinacloudapi.cn',
      armScope: 'https://management.chinacloudapi.cn/.default',
      exchangeScope: 'https://outlook.office365.com/.default'
    };
  }
  if (explicit && !['azurepublic', 'azurecloud', 'commercial', 'public'].includes(raw)) {
    throw new Error(`Unknown Azure cloud '${explicit}'. Expected: AzurePublic, AzureUSGovernment, or AzureChina.`);
  }
  return {
    cloud: explicit ? 'AzurePublic' : '',
    exchangeCloud: 'Commercial',
    authorityHost: 'https://login.microsoftonline.com',
    armScope: 'https://management.azure.com/.default',
    exchangeScope: 'https://outlook.office365.com/.default'
  };
}

function parseRetryAfterMs(headerValue, maxMs = 10_000, nowMs = Date.now()) {
  if (headerValue === null || headerValue === undefined) return null;
  const trimmed = String(headerValue).trim();
  if (!trimmed) return null;
  const secs = Number(trimmed);
  if (Number.isFinite(secs)) {
    return Math.max(0, Math.min(maxMs, Math.round(secs * 1000)));
  }
  const parsedDate = Date.parse(trimmed);
  if (Number.isFinite(parsedDate)) {
    return Math.max(0, Math.min(maxMs, parsedDate - nowMs));
  }
  return null;
}

function parseSafeInt(raw, label, min, max) {
  const trimmed = String(raw ?? '').trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid ${label} '${raw}'. Expected an integer between ${min} and ${max}.`);
  }
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`Invalid ${label} '${raw}'. Expected an integer between ${min} and ${max}.`);
  }
  return n;
}

async function fetchJsonWithRetry(url, init, label, maxRetries = 2) {
  for (let attempt = 0; ; attempt++) {
    let resp;
    try {
      resp = await fetch(url, { ...init, signal: AbortSignal.timeout(30_000) });
    } catch (err) {
      if (attempt < maxRetries) {
        await new Promise((r) => setTimeout(r, 300 * (1 << attempt)));
        continue;
      }
      throw new Error(`${label} request failed: ${err && err.message ? err.message : err}`);
    }
    const transient = resp.status === 429 || resp.status === 408 || resp.status >= 500;
    if (transient && attempt < maxRetries) {
      const raMs = parseRetryAfterMs(resp.headers.get('retry-after'), 10_000);
      const delayMs = raMs !== null ? raMs : 300 * (1 << attempt);
      await new Promise((r) => setTimeout(r, delayMs));
      continue;
    }
    if (!resp.ok) {
      throw new Error(`${label} failed (HTTP ${resp.status}).`);
    }
    try {
      return await resp.json();
    } catch {
      throw new Error(`${label} returned invalid JSON.`);
    }
  }
}

async function exchangeAzureTokenIfConfigured(endpointId, isExchange, cloudInput) {
  if (!endpointId) {
    return { token: null, subscriptionId: null, tenantId: null, endpoints: resolveCloudEndpoints(cloudInput, '') };
  }

  const auth = getEndpointJson('ENDPOINT_AUTH', endpointId);
  const data = getEndpointJson('ENDPOINT_DATA', endpointId);
  const subscriptionId = data?.subscriptionId || null;
  const tenantId = auth?.parameters?.tenantid || null;
  const endpoints = resolveCloudEndpoints(cloudInput, data?.environment || '');
  const scope = isExchange ? endpoints.exchangeScope : endpoints.armScope;

  if (!auth) {
    return { token: null, subscriptionId, tenantId, endpoints };
  }

  const clientId = auth.parameters?.serviceprincipalid;

  // Scheme 1: Workload Identity Federation (OIDC: zero client secrets, recommended)
  if (auth.scheme === 'WorkloadIdentityFederation') {
    const oidcUri = process.env.SYSTEM_OIDCREQUESTURI;
    const systemToken = process.env.SYSTEM_ACCESSTOKEN;

    if (!clientId || !tenantId || !oidcUri || !systemToken) {
      return { token: null, subscriptionId, tenantId, endpoints };
    }

    assertSecureTokenUrl(oidcUri, 'Azure Pipelines OIDC');
    const sep = oidcUri.includes('?') ? '&' : '?';
    const oidcUrl = `${oidcUri}${sep}api-version=7.1&serviceConnectionId=${encodeURIComponent(endpointId)}`;
    const oidcJson = await fetchJsonWithRetry(oidcUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${systemToken}`,
        'Content-Type': 'application/json'
      },
      body: '{}'
    }, 'Azure Pipelines OIDC assertion');
    const assertion = oidcJson && oidcJson.oidcToken;
    if (!assertion) {
      throw new Error('Azure Pipelines OIDC endpoint returned an empty oidcToken.');
    }

    const tokenUrl = `${endpoints.authorityHost}/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;
    assertSecureTokenUrl(tokenUrl, 'Entra ID token');
    const form = new URLSearchParams({
      client_id: clientId,
      grant_type: 'client_credentials',
      scope,
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: assertion
    });

    const tokenJson = await fetchJsonWithRetry(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString()
    }, 'Entra ID WIF token exchange');
    if (!tokenJson || !tokenJson.access_token) {
      throw new Error('Entra ID WIF token response did not contain access_token.');
    }

    return { token: tokenJson.access_token, subscriptionId, tenantId, endpoints };
  }

  // Scheme 2: Standard Azure RM Service Principal (client secret)
  if (auth.scheme === 'ServicePrincipal') {
    const clientSecret = auth.parameters?.serviceprincipalkey;
    if (!clientId || !tenantId || !clientSecret) {
      return { token: null, subscriptionId, tenantId, endpoints };
    }

    const tokenUrl = `${endpoints.authorityHost}/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;
    assertSecureTokenUrl(tokenUrl, 'Entra ID token');
    const form = new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      grant_type: 'client_credentials',
      scope
    });

    const tokenJson = await fetchJsonWithRetry(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString()
    }, 'Entra ID Service Principal token exchange');
    if (!tokenJson || !tokenJson.access_token) {
      throw new Error('Entra ID Service Principal token response did not contain access_token.');
    }

    return { token: tokenJson.access_token, subscriptionId, tenantId, endpoints };
  }

  return { token: null, subscriptionId, tenantId, endpoints };
}

/**
 * Runs Drover and passes on the signals Azure Pipelines sends when a job is cancelled. Without that this process ends at once,
 * while Drover goes on deploying unattended. Drover stops by itself and records what it has done, so wait for it.
 */
function runDrover(cmd, args, env) {
  return new Promise((resolve, reject) => {
    let child;
    const forward = (signal) => { child.kill(signal); };
    const signals = ['SIGINT', 'SIGTERM'];
    // Listen first: on a busy agent Drover can be at work before the next line here runs
    for (const signal of signals) process.on(signal, forward);
    try {
      child = spawn(cmd, args, { stdio: 'inherit', env });
    } catch (err) {
      for (const signal of signals) process.off(signal, forward);
      reject(err);
      return;
    }
    const finish = (done) => (value) => {
      for (const signal of signals) process.off(signal, forward);
      done(value);
    };
    child.on('error', finish(reject));
    child.on('close', finish(resolve));
  });
}

async function main() {
  const command = getInput('command', 'plan').toLowerCase();
  const manifestPath = getInput('manifestPath', 'drover.yaml');
  const rulesPath = getInput('rulesPath');
  const threatIntelPath = getInput('threatIntelPath');
  const tiSource = getInput('tiSource', 'Drover-DevOps');
  const tiTlp = getInput('tiTlp', 'TLP:AMBER');
  const tiConfidence = getInput('tiConfidence', '80');
  const tiValidDays = getInput('tiValidDays', '90');
  const tiLabels = getInput('tiLabels');
  const syncRevocations = getBoolInput('syncRevocations', false);
  const watchlistsPath = getInput('watchlistsPath');
  const watchlistAlias = getInput('watchlistAlias');
  const watchlistSearchKey = getInput('watchlistSearchKey');
  const exchangeDomainsPath = getInput('exchangeDomainsPath');
  let exchangeTenantId = getInput('exchangeTenantId');
  const exchangeOrganization = getInput('exchangeOrganization');
  const exchangeNotes = getInput('exchangeNotes', 'Managed by Drover DevOps');
  const exchangeExpiresDays = getInput('exchangeExpiresDays');
  const exchangeProtectedDomains = getInput('exchangeProtectedDomains');
  const enableRules = getInput('enableRules', 'keep').toLowerCase();
  const skipExistingEnabled = getBoolInput('skipExistingEnabled', false);
  const keepEnabled = getBoolInput('keepEnabled', false);
  const enabledOnly = getBoolInput('enabledOnly', false);
  const analyticRulesOnly = getBoolInput('analyticRulesOnly', false);
  const endpointId = getInput('connectedServiceNameARM');
  let subscriptionId = getInput('subscriptionId');
  const resourceGroupName = getInput('resourceGroupName');
  const workspaceName = getInput('workspaceName');
  const cloud = getInput('cloud');
  const dryRun = getBoolInput('dryRun', false);
  const force = getBoolInput('force', false);
  const checkRbac = getBoolInput('checkRbac', false);
  const prune = getBoolInput('prune', false);
  const confirmDestructive = getBoolInput('confirmDestructive', false);
  const statePath = getInput('statePath');
  const planOut = getInput('planOut');
  const planIn = getInput('planIn');
  const schemaPath = getInput('schemaPath');
  const targetsFile = getInput('targetsFile');
  const canary = getInput('canary');
  const maxChanges = getInput('maxChanges');
  const redactTi = getBoolInput('redactThreatIntel', true);
  const postPrComment = getBoolInput('postPrComment', false);
  const junitReportPath = getInput('junitReportPath');
  const htmlReportPath = getInput('htmlReportPath');
  const outputDirectory = getInput('outputDirectory');

  const tempDir = process.env.AGENT_TEMPDIRECTORY || os.tmpdir();
  const summaryPath = path.join(tempDir, `drover-${command}-summary.md`);

  const authRes = await exchangeAzureTokenIfConfigured(endpointId, command === 'exchange-block-domains', cloud);
  const resolvedCloud = authRes.endpoints.cloud;
  if (!subscriptionId && authRes.subscriptionId) {
    subscriptionId = authRes.subscriptionId;
  }
  if (!exchangeTenantId && authRes.tenantId) {
    exchangeTenantId = authRes.tenantId;
  }

  const env = { ...process.env };
  if (authRes.token) {
    if (command === 'exchange-block-domains') {
      env.EXCHANGE_ACCESS_TOKEN = authRes.token;
    } else {
      env.AZURE_ACCESS_TOKEN = authRes.token;
    }
  }

  const { cmd, prefixArgs } = resolveDroverBinary();
  const cliArgs = [...prefixArgs];

  const appendWorkspaceArgs = () => {
    if (targetsFile && (command === 'plan' || command === 'apply')) {
      // Each target names its own workspace, and the CLI refuses to be given another one as well.
      if (resourceGroupName || workspaceName) {
        console.log("##vso[task.logissue type=warning]'resourceGroupName' and 'workspaceName' are not used with 'targetsFile': the rollout goes to every workspace in that file.");
      }
      if (resolvedCloud) cliArgs.push('--cloud', resolvedCloud);
      return;
    }
    if (subscriptionId) cliArgs.push('--subscription', subscriptionId);
    if (resourceGroupName) cliArgs.push('--rg', resourceGroupName);
    if (workspaceName) cliArgs.push('--workspace', workspaceName);
    if (resolvedCloud) cliArgs.push('--cloud', resolvedCloud);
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
      cliArgs.push('plan', manifestPath, '--diff', '--ado', '--summary', summaryPath, `--redact-ti=${redactTi}`);
      if (targetsFile) {
        cliArgs.push('--targets-file', targetsFile);
        if (canary) cliArgs.push('--canary', canary);
        appendWorkspaceArgs();
      } else if (!endpointId && (!subscriptionId || !resourceGroupName || !workspaceName)) {
        console.log("##vso[task.logissue type=warning]This plan is not compared with a workspace. Set 'connectedServiceNameARM', or 'subscriptionId', 'resourceGroupName' and 'workspaceName', to see what would change.");
        cliArgs.push('--offline');
      } else {
        // As for apply: what is not given here comes from the manifest
        appendWorkspaceArgs();
      }
      if (checkRbac) cliArgs.push('--check-rbac');
      if (prune) cliArgs.push('--prune');
      if (skipExistingEnabled) cliArgs.push('--skip-existing-enabled');
      if (keepEnabled) cliArgs.push('--keep-enabled');
      if (statePath) cliArgs.push('--state', statePath);
      if (planOut) cliArgs.push('--plan-out', planOut);
      if (postPrComment) cliArgs.push('--pr-comment');
      if (junitReportPath) cliArgs.push('--junit', junitReportPath);
      if (htmlReportPath) cliArgs.push('--html', htmlReportPath);
      break;

    case 'apply':
      cliArgs.push('apply', manifestPath, '--ado', '--summary', summaryPath, `--redact-ti=${redactTi}`);
      if (dryRun) cliArgs.push('--dry-run');
      if (confirmDestructive) cliArgs.push('--yes');
      if (force) cliArgs.push('--force');
      if (checkRbac) cliArgs.push('--check-rbac');
      if (prune) cliArgs.push('--prune');
      if (skipExistingEnabled) cliArgs.push('--skip-existing-enabled');
      if (keepEnabled) cliArgs.push('--keep-enabled');
      if (statePath) cliArgs.push('--state', statePath);
      if (planIn) cliArgs.push('--plan-in', planIn);
      if (targetsFile) {
        cliArgs.push('--targets-file', targetsFile);
        if (canary) cliArgs.push('--canary', canary);
      }
      if (maxChanges) cliArgs.push('--max-changes', String(parseSafeInt(maxChanges, 'maxChanges', 0, 100000)));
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
      if (keepEnabled) cliArgs.push('--keep-enabled');
      if (dryRun) cliArgs.push('--dry-run');
      if (confirmDestructive) cliArgs.push('--yes');
      if (force) cliArgs.push('--force');
      if (checkRbac) cliArgs.push('--check-rbac');
      if (schemaPath) cliArgs.push('--schema', schemaPath);
      if (junitReportPath) cliArgs.push('--junit', junitReportPath);
      if (htmlReportPath) cliArgs.push('--html', htmlReportPath);
      appendWorkspaceArgs();
      break;
    }

    case 'import-ti': {
      const specs = (threatIntelPath || manifestPath)
        .split(/[\r\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (specs.length === 0) {
        throw new Error("Input 'threatIntelPath' is required when command is 'import-ti'.");
      }
      const safeConfidence = parseSafeInt(tiConfidence, 'tiConfidence', 0, 100);
      const safeValidDays = parseSafeInt(tiValidDays, 'tiValidDays', 1, 3650);
      cliArgs.push('import', 'threat-intel', ...specs, '--ado', '--summary', summaryPath, `--redact-ti=${redactTi}`,
        '--source', tiSource, '--tlp', tiTlp, '--confidence', String(safeConfidence), '--valid-days', String(safeValidDays));
      if (tiLabels) cliArgs.push('--label', tiLabels);
      if (statePath) cliArgs.push('--state', statePath);
      if (syncRevocations) cliArgs.push('--sync-revocations');
      if (dryRun) cliArgs.push('--dry-run');
      if (checkRbac) cliArgs.push('--check-rbac');
      if (junitReportPath) cliArgs.push('--junit', junitReportPath);
      if (htmlReportPath) cliArgs.push('--html', htmlReportPath);
      appendWorkspaceArgs();
      break;
    }

    case 'import-watchlists': {
      const specs = (watchlistsPath || manifestPath)
        .split(/[\r\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (specs.length === 0) {
        throw new Error("Input 'watchlistsPath' is required when command is 'import-watchlists'.");
      }
      cliArgs.push('import', 'watchlists', ...specs, '--ado', '--summary', summaryPath);
      if (watchlistAlias) cliArgs.push('--alias', watchlistAlias);
      if (watchlistSearchKey) cliArgs.push('--search-key', watchlistSearchKey);
      if (dryRun) cliArgs.push('--dry-run');
      if (confirmDestructive) cliArgs.push('--yes');
      if (force) cliArgs.push('--force');
      if (checkRbac) cliArgs.push('--check-rbac');
      if (junitReportPath) cliArgs.push('--junit', junitReportPath);
      if (htmlReportPath) cliArgs.push('--html', htmlReportPath);
      appendWorkspaceArgs();
      break;
    }

    case 'exchange-block-domains': {
      const specs = (exchangeDomainsPath || manifestPath)
        .split(/[\r\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (specs.length === 0) {
        throw new Error("Input 'exchangeDomainsPath' is required when command is 'exchange-block-domains'.");
      }
      cliArgs.push('exchange', 'block-domains', ...specs, '--ado', '--summary', summaryPath, '--notes', exchangeNotes);
      if (exchangeTenantId) cliArgs.push('--tenant', exchangeTenantId);
      if (exchangeOrganization) cliArgs.push('--organization', exchangeOrganization);
      if (resolvedCloud) cliArgs.push('--cloud', authRes.endpoints.exchangeCloud);
      if (exchangeExpiresDays) {
        const expDays = parseSafeInt(exchangeExpiresDays, 'exchangeExpiresDays', 0, 3650);
        if (expDays > 0) cliArgs.push('--expires-days', String(expDays));
      }
      if (exchangeProtectedDomains) cliArgs.push('--protect', exchangeProtectedDomains);
      if (statePath) cliArgs.push('--state', statePath);
      if (prune) cliArgs.push('--prune');
      if (maxChanges) cliArgs.push('--max-changes', String(parseSafeInt(maxChanges, 'maxChanges', 1, 100000)));
      if (dryRun) cliArgs.push('--dry-run');
      if (confirmDestructive) cliArgs.push('--yes');
      if (force) cliArgs.push('--force');
      if (junitReportPath) cliArgs.push('--junit', junitReportPath);
      if (htmlReportPath) cliArgs.push('--html', htmlReportPath);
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

    default:
      throw new Error(`Unsupported Drover command '${command}'.`);
  }

  const status = await runDrover(cmd, cliArgs, env);

  if (status === 6) {
    console.error('##vso[task.logissue type=warning]Destructive changes (Delete/Replace), or live rules that would be switched off, were previewed safely without modifying Azure. To update rules that are on and leave them on, set keepEnabled: true. To confirm everything shown, including switching rules off, set confirmDestructive: true or supply a reviewed planIn artifact.');
  }

  process.exit(status ?? 1);
}

function escapeVso(value) {
  return String(value ?? '')
    .replace(/%/g, '%AZP25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A')
    .replace(/\[/g, '%5B')
    .replace(/]/g, '%5D')
    .replace(/;/g, '%3B');
}

/**
 * The plan comment for a run that ended before Drover was started, or null when no comment was asked for. The inputs are read as they
 * are, because one of them may be what failed.
 */
function failureComment(message, env = process.env) {
  const input = (name) => (env[`INPUT_${name}`] || '').trim().toLowerCase();
  if (!['true', 'yes', 'on', '1'].includes(input('POSTPRCOMMENT')) || !['', 'plan'].includes(input('COMMAND'))) return null;
  if (!env.SYSTEM_PULLREQUEST_PULLREQUESTID || !env.SYSTEM_ACCESSTOKEN) return null;
  const reason = String(message).split(/\r?\n/).map((line) => `    ${line}`).join('\n');
  return `## Drover could not finish\n\nThere is no plan or result for the latest changes. Anything Drover reported before is out of date.\n\n${reason}\n`;
}

async function postFailureComment(message) {
  const text = failureComment(message);
  if (!text) return;
  const file = path.join(process.env.AGENT_TEMPDIRECTORY || os.tmpdir(), 'drover-failure.md');
  try {
    fs.writeFileSync(file, text);
    const { cmd, prefixArgs } = resolveDroverBinary();
    if ((await runDrover(cmd, [...prefixArgs, 'pr-comment', file], process.env)) !== 0) throw new Error('drover pr-comment failed');
  } catch {
    console.error('##vso[task.logissue type=warning]The comment on the pull request was not updated, so it may be out of date.');
  }
}

if (require.main === module) {
  main().catch(async (err) => {
    await postFailureComment(err && err.message ? err.message : err);
    const safeMsg = escapeVso(err && err.message ? err.message : err);
    console.error(`##vso[task.logissue type=error]${safeMsg}`);
    console.error(`##vso[task.complete result=Failed;]${safeMsg}`);
    process.exit(1);
  });
}

module.exports = { getInput, getBoolInput, resolveCloudEndpoints, assertSecureTokenUrl, escapeVso, failureComment, parseRetryAfterMs, parseSafeInt };
