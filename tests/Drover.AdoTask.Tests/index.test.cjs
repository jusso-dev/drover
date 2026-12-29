'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  getInput,
  getBoolInput,
  resolveCloudEndpoints,
  assertSecureTokenUrl,
  escapeVso,
  failureComment,
  parseRetryAfterMs,
  parseSafeInt
} = require('../../azure-devops-extension/tasks/DroverSentinelV1/index.js');

test('resolveCloudEndpoints maps public, USGov, and China clouds accurately', () => {
  const autoPub = resolveCloudEndpoints('', '');
  assert.equal(autoPub.cloud, '');
  assert.equal(autoPub.authorityHost, 'https://login.microsoftonline.com');
  assert.equal(autoPub.armScope, 'https://management.azure.com/.default');

  const explicitPub = resolveCloudEndpoints('commercial', '');
  assert.equal(explicitPub.cloud, 'AzurePublic');

  const usgov = resolveCloudEndpoints('', 'AzureUSGovernment');
  assert.equal(usgov.cloud, 'AzureUSGovernment');
  assert.equal(usgov.exchangeCloud, 'USGov');
  assert.equal(usgov.authorityHost, 'https://login.microsoftonline.us');
  assert.equal(usgov.armScope, 'https://management.usgovcloudapi.net/.default');
  assert.equal(usgov.exchangeScope, 'https://outlook.office365.us/.default');

  const china = resolveCloudEndpoints('AzureChina', '');
  assert.equal(china.cloud, 'AzureChina');
  assert.equal(china.authorityHost, 'https://login.chinacloudapi.cn');
  assert.equal(china.armScope, 'https://management.chinacloudapi.cn/.default');

  assert.throws(() => resolveCloudEndpoints('MarsCloud', ''), /Unknown Azure cloud/);
});

test('assertSecureTokenUrl permits HTTPS and loopback HTTP, rejects remote HTTP', () => {
  assert.equal(assertSecureTokenUrl('https://login.microsoftonline.com/tenant/oauth2/v2.0/token', 'Entra').protocol, 'https:');
  assert.equal(assertSecureTokenUrl('http://127.0.0.1:8080/oidc', 'OIDC').hostname, '127.0.0.1');
  assert.equal(assertSecureTokenUrl('http://localhost:9000/oidc', 'OIDC').hostname, 'localhost');
  assert.throws(() => assertSecureTokenUrl('http://evil.example/oidc', 'OIDC'), /HTTPS required/);
  assert.throws(() => assertSecureTokenUrl('not-a-url', 'OIDC'), /Invalid OIDC URL/);
});

test('escapeVso encodes all Azure Pipelines logging command control characters', () => {
  assert.equal(escapeVso('100% ok; [warn]\r\nnext'), '100%AZP25 ok%3B %5Bwarn%5D%0D%0Anext');
  assert.equal(escapeVso(null), '');
});

test('parseRetryAfterMs handles seconds, RFC 7231 HTTP-dates, clamping, and invalid input', () => {
  assert.equal(parseRetryAfterMs('2', 10_000), 2000);
  assert.equal(parseRetryAfterMs('30', 10_000), 10_000);
  assert.equal(parseRetryAfterMs('-5', 10_000), 0);

  const now = Date.UTC(2026, 11, 27, 4, 0, 0);
  const futureDate = new Date(now + 5000).toUTCString();
  assert.equal(parseRetryAfterMs(futureDate, 10_000, now), 5000);

  const farFuture = new Date(now + 60_000).toUTCString();
  assert.equal(parseRetryAfterMs(farFuture, 10_000, now), 10_000);

  const pastDate = new Date(now - 5000).toUTCString();
  assert.equal(parseRetryAfterMs(pastDate, 10_000, now), 0);

  assert.equal(parseRetryAfterMs('', 10_000), null);
  assert.equal(parseRetryAfterMs('not-a-delay', 10_000), null);
});

test('parseSafeInt validates integer bounds strictly', () => {
  assert.equal(parseSafeInt('80', 'tiConfidence', 0, 100), 80);
  assert.equal(parseSafeInt('0', 'exchangeExpiresDays', 0, 3650), 0);
  assert.throws(() => parseSafeInt('-1', 'tiConfidence', 0, 100), /Invalid tiConfidence/);
  assert.throws(() => parseSafeInt('101', 'tiConfidence', 0, 100), /Invalid tiConfidence/);
  assert.throws(() => parseSafeInt('10.5', 'maxChanges', 1, 100000), /Invalid maxChanges/);
  assert.throws(() => parseSafeInt('5; rm -rf', 'maxChanges', 1, 100000), /Invalid maxChanges/);
});

test('switch inputs never fall back to false when the value cannot be read', () => {
  const read = (value) => {
    process.env.INPUT_DRYRUN = value;
    try { return getBoolInput('dryRun'); } finally { delete process.env.INPUT_DRYRUN; }
  };
  for (const on of ['true', 'True', 'yes', 'ON', '1', ' true ']) assert.equal(read(on), true, on);
  for (const off of ['false', 'False', 'no', '0']) assert.equal(read(off), false, off);
  assert.equal(getBoolInput('dryRun'), false);
  assert.equal(getBoolInput('redactThreatIntel', true), true);
  // An undefined pipeline variable arrives as its own name, and would have made a dry run a live deployment
  assert.throws(() => read('$(dryRun)'), /'dryRun' is '\$\(dryRun\)'.*not defined/);
  assert.throws(() => read('ture'), /Invalid value 'ture' for input 'dryRun'/);
});

test('a run that fails before Drover starts still updates the plan comment', () => {
  const env = { INPUT_POSTPRCOMMENT: ' Yes ', SYSTEM_PULLREQUEST_PULLREQUESTID: '7', SYSTEM_ACCESSTOKEN: 'fake' };
  assert.match(failureComment("Input 'statePath' is '$(X)'", env), /^## Drover could not finish\n[^]*\n {4}Input 'statePath' is '\$\(X\)'\n$/);
  assert.equal(failureComment('x', { ...env, INPUT_COMMAND: 'apply' }), null);
  assert.equal(failureComment('x', { ...env, INPUT_POSTPRCOMMENT: 'false' }), null);
  assert.equal(failureComment('x', { ...env, SYSTEM_ACCESSTOKEN: '' }), null);
});

test('inputs that are an undefined pipeline variable are refused', () => {
  process.env.INPUT_WORKSPACENAME = '$(Sentinel.Workspace)';
  try { assert.throws(() => getInput('workspaceName'), /not defined/); } finally { delete process.env.INPUT_WORKSPACENAME; }
  process.env.INPUT_WORKSPACENAME = 'law-$(env)';
  try { assert.equal(getInput('workspaceName'), 'law-$(env)'); } finally { delete process.env.INPUT_WORKSPACENAME; }
});

test('a targets file is never combined with a single workspace', { skip: process.platform === 'win32' }, () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { spawnSync } = require('node:child_process');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'drover-task-'));
  try {
    const stub = path.join(dir, 'drover-stub');
    fs.writeFileSync(stub, '#!/bin/sh\necho "ARGS $*"\n', { mode: 0o755 });
    const run = (inputs) => spawnSync(process.execPath, [path.join(__dirname, '../../azure-devops-extension/tasks/DroverSentinelV1/index.js')], {
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH, AGENT_TEMPDIRECTORY: dir, DROVER_BINARY_PATH: stub,
        INPUT_SUBSCRIPTIONID: 'sub', INPUT_RESOURCEGROUPNAME: 'rg', INPUT_WORKSPACENAME: 'ws', INPUT_CLOUD: 'AzureUSGovernment', ...inputs
      }
    }).stdout;
    for (const command of ['plan', 'apply']) {
      const fleet = run({ INPUT_COMMAND: command, INPUT_TARGETSFILE: 'targets.yaml' });
      assert.match(fleet, /ARGS .*--targets-file targets\.yaml.*--cloud AzureUSGovernment/);
      assert.doesNotMatch(fleet, /--workspace|--rg|--subscription/);
      assert.match(fleet, /type=warning.*not used with 'targetsFile'/);
      assert.match(run({ INPUT_COMMAND: command }), /ARGS .*--subscription sub --rg rg --workspace ws/);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/** Runs the task with a shell script in place of Drover. */
function startTask(script, inputs) {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { spawn } = require('node:child_process');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'drover-task-'));
  const stub = path.join(dir, 'drover-stub');
  fs.writeFileSync(stub, `#!/bin/sh\n${script}\n`, { mode: 0o755 });
  const child = spawn(process.execPath, [path.join(__dirname, '../../azure-devops-extension/tasks/DroverSentinelV1/index.js')], {
    env: { PATH: process.env.PATH, AGENT_TEMPDIRECTORY: dir, DROVER_BINARY_PATH: stub, ...inputs }
  });
  let output = '';
  const seen = [];
  for (const stream of [child.stdout, child.stderr]) stream.on('data', (d) => { output += d; for (const s of seen.splice(0)) s(); });
  const exited = new Promise((resolve) => child.on('close', (code) => { fs.rmSync(dir, { recursive: true, force: true }); resolve({ code, output }); }));
  const waitFor = async (text) => { while (!output.includes(text)) await new Promise((r) => seen.push(r)); };
  return { child, exited, waitFor };
}

for (const signal of ['SIGINT', 'SIGTERM']) {
  test(`cancelling the job (${signal}) stops Drover and waits for it`, { skip: process.platform === 'win32', timeout: 60000 }, async () => {
    const script = `trap 'sleep 0.3; echo "state saved"; exit 130' INT TERM\necho started\ni=0; while [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done\necho "went on"`;
    const task = startTask(script, { INPUT_COMMAND: 'validate' });
    await task.waitFor('started');
    task.child.kill(signal);
    const { code, output } = await task.exited;
    assert.match(output, /state saved/);
    assert.doesNotMatch(output, /went on/);
    assert.equal(code, 130);
  });
}

test('a cancelled job stops Drover also when it has only just started', { skip: process.platform === 'win32', timeout: 60000 }, async () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'drover-slow-'));
  try {
    // A busy agent can stop the task for a while right after it has started Drover
    const slow = path.join(dir, 'slow.cjs');
    fs.writeFileSync(slow, `const cp = require('node:child_process'); const { spawn } = cp;
cp.spawn = (...args) => { const child = spawn(...args); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1500); return child; };`);
    const script = `trap 'echo "state saved"; exit 130' INT TERM\necho started\ni=0; while [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done\necho "went on"`;
    const task = startTask(script, { INPUT_COMMAND: 'validate', NODE_OPTIONS: `--require "${slow}"` });
    await task.waitFor('started');
    task.child.kill('SIGTERM');
    const { code, output } = await task.exited;
    assert.match(output, /state saved/);
    assert.doesNotMatch(output, /went on/);
    assert.equal(code, 130);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('the exit code of Drover is the exit code of the task', { skip: process.platform === 'win32' }, async () => {
  assert.equal((await startTask('exit 5', { INPUT_COMMAND: 'validate' }).exited).code, 5);
  assert.equal((await startTask('exit 0', { INPUT_COMMAND: 'validate' }).exited).code, 0);
  const held = await startTask('exit 6', { INPUT_COMMAND: 'apply' }).exited;
  assert.equal(held.code, 6);
  assert.match(held.output, /type=warning\]Destructive changes .* were previewed safely/);
});

test('a plan without a workspace says that it compares with nothing', { skip: process.platform === 'win32' }, async () => {
  const offline = (await startTask('echo "ARGS $*"', { INPUT_COMMAND: 'plan' }).exited).output;
  assert.match(offline, /ARGS plan .*--offline/);
  assert.match(offline, /type=warning\]This plan is not compared with a workspace/);
  const online = (await startTask('echo "ARGS $*"', { INPUT_COMMAND: 'plan', INPUT_SUBSCRIPTIONID: 's', INPUT_RESOURCEGROUPNAME: 'r', INPUT_WORKSPACENAME: 'w', INPUT_STATEPATH: 'state.json', INPUT_PRUNE: 'true' }).exited).output;
  assert.match(online, /ARGS plan .*--subscription s --rg r --workspace w .*--prune --state state\.json/);
  assert.doesNotMatch(online, /--offline|not compared/);
  for (const command of ['plan', 'apply', 'import-rules']) {
    const kept = await startTask('echo "ARGS $*"; exit 6', { INPUT_COMMAND: command, INPUT_RULESPATH: 'r', INPUT_KEEPENABLED: 'true' }).exited;
    assert.match(kept.output, /ARGS .*--keep-enabled/);
    assert.match(kept.output, /keepEnabled: true/);
  }
});

test('an input that cannot be read is reported on the pull request', { skip: process.platform === 'win32' }, async () => {
  const pr = { SYSTEM_PULLREQUEST_PULLREQUESTID: '7', SYSTEM_ACCESSTOKEN: 'fake', INPUT_POSTPRCOMMENT: 'true', INPUT_STATEPATH: '$(DROVER_STATE)' };
  const { code, output } = await startTask('echo "ARGS $1"; cat "$2"', pr).exited;
  assert.equal(code, 1);
  assert.match(output, /ARGS pr-comment/);
  assert.match(output, /## Drover could not finish[^]*'\$\(DROVER_STATE\)'/);
  assert.match((await startTask('exit 1', pr).exited).output, /comment on the pull request was not updated/);
  assert.doesNotMatch((await startTask('echo "ARGS $1"', { ...pr, INPUT_POSTPRCOMMENT: '' }).exited).output, /ARGS/);
});
