(() => {
  // 0. Theme mode toggle (zero-flash, respects prefers-color-scheme + persists choice)
  const themeBtn = document.getElementById('theme-toggle');
  const themeLabel = document.getElementById('theme-label');
  const sunIcon = document.getElementById('theme-icon-sun');
  const moonIcon = document.getElementById('theme-icon-moon');
  const rootEl = document.documentElement;
  const mediaDark = window.matchMedia('(prefers-color-scheme: dark)');

  function currentTheme() {
    const saved = localStorage.getItem('drover-theme');
    if (saved === 'dark' || saved === 'light') return saved;
    return mediaDark.matches ? 'dark' : 'light';
  }

  function applyTheme(mode) {
    rootEl.setAttribute('data-theme-mode', mode);
    const isDark = mode === 'dark';
    if (themeLabel) themeLabel.textContent = isDark ? 'Light' : 'Dark';
    if (sunIcon) sunIcon.style.display = isDark ? 'block' : 'none';
    if (moonIcon) moonIcon.style.display = isDark ? 'none' : 'block';
    if (themeBtn) {
      themeBtn.setAttribute('aria-pressed', String(isDark));
      themeBtn.setAttribute('aria-label', isDark ? 'Switch to light mode' : 'Switch to dark mode');
    }
  }

  applyTheme(currentTheme());
  mediaDark.addEventListener('change', (e) => {
    if (!localStorage.getItem('drover-theme')) {
      applyTheme(e.matches ? 'dark' : 'light');
    }
  });
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      const next = rootEl.getAttribute('data-theme-mode') === 'dark' ? 'light' : 'dark';
      localStorage.setItem('drover-theme', next);
      applyTheme(next);
    });
  }

  // 0b. Mobile navigation drawer (<dialog> with showModal() & native Escape)
  const navToggle = document.getElementById('nav-toggle');
  const mobileDrawer = document.getElementById('mobile-nav');
  const drawerClose = document.getElementById('mobile-nav-close');
  if (navToggle && mobileDrawer && typeof mobileDrawer.showModal === 'function') {
    navToggle.addEventListener('click', () => {
      if (!mobileDrawer.open) {
        mobileDrawer.showModal();
        navToggle.setAttribute('aria-expanded', 'true');
      }
    });
    if (drawerClose) {
      drawerClose.addEventListener('click', () => mobileDrawer.close());
    }
    mobileDrawer.addEventListener('close', () => {
      navToggle.setAttribute('aria-expanded', 'false');
    });
    mobileDrawer.addEventListener('click', (e) => {
      if (e.target === mobileDrawer) mobileDrawer.close();
    });
    for (const link of mobileDrawer.querySelectorAll('a')) {
      link.addEventListener('click', () => mobileDrawer.close());
    }
  }

  // 1. Generic grouped code tabs (Hero, OS Prereqs, PowerShell Auth, Azure DevOps, RBAC)
  const tabGroups = [...new Set(Array.from(document.querySelectorAll('[data-tab-group]')).map(t => t.dataset.tabGroup))];
  for (const group of tabGroups) {
    const tabs = Array.from(document.querySelectorAll(`[data-tab-group="${group}"]`));
    const panels = Array.from(document.querySelectorAll(`[data-panel-group="${group}"]`));
    const copyBtn = document.querySelector(`[data-copy-group="${group}"]`);

    function setTab(key, focusTab = false) {
      for (const tab of tabs) {
        const on = tab.dataset.tab === key;
        tab.classList.toggle('is-active', on);
        tab.setAttribute('aria-selected', String(on));
        tab.setAttribute('tabindex', on ? '0' : '-1');
        if (on && focusTab) tab.focus({ preventScroll: true });
      }
      for (const panel of panels) {
        const on = panel.dataset.panel === key;
        panel.classList.toggle('is-hidden', !on);
        if (on && copyBtn) {
          copyBtn.setAttribute('data-copy', panel.textContent.trim());
        }
      }
    }

    const active = tabs.find(t => t.classList.contains('is-active')) || tabs[0];
    if (active) setTab(active.dataset.tab, false);

    tabs.forEach((tab, idx) => {
      tab.addEventListener('click', () => setTab(tab.dataset.tab));
      tab.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft' || e.key === 'Home' || e.key === 'End') {
          e.preventDefault();
          const nextIdx = e.key === 'ArrowRight' ? (idx + 1) % tabs.length
            : e.key === 'ArrowLeft' ? (idx - 1 + tabs.length) % tabs.length
            : e.key === 'Home' ? 0 : tabs.length - 1;
          setTab(tabs[nextIdx].dataset.tab, true);
        }
      });
    });
  }

  // 2. Conversion workbench tabs (roving tabindex + arrow keys)
  const wbTabs = Array.from(document.querySelectorAll('[data-wb-tab]'));
  const wbPanes = Array.from(document.querySelectorAll('[data-wb-pane]'));
  function setWbTab(tab, focusTab = false) {
    const key = tab.dataset.wbTab;
    for (const t of wbTabs) {
      const on = t === tab;
      t.classList.toggle('is-active', on);
      t.setAttribute('aria-selected', String(on));
      t.setAttribute('tabindex', on ? '0' : '-1');
      if (on && focusTab) t.focus({ preventScroll: true });
    }
    for (const p of wbPanes) {
      p.classList.toggle('is-hidden', p.dataset.wbPane !== key);
    }
  }
  wbTabs.forEach((tab, idx) => {
    tab.setAttribute('tabindex', tab.classList.contains('is-active') ? '0' : '-1');
    tab.addEventListener('click', () => setWbTab(tab));
    tab.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft' || e.key === 'Home' || e.key === 'End') {
        e.preventDefault();
        const nextIdx = e.key === 'ArrowRight' ? (idx + 1) % wbTabs.length
          : e.key === 'ArrowLeft' ? (idx - 1 + wbTabs.length) % wbTabs.length
          : e.key === 'Home' ? 0 : wbTabs.length - 1;
        setWbTab(wbTabs[nextIdx], true);
      }
    });
  });

  // Ensure scrollable code blocks are keyboard focusable (WCAG scrollable-region-focusable)
  for (const el of document.querySelectorAll('pre, .step__cmd > code')) {
    if (!el.hasAttribute('tabindex')) {
      el.setAttribute('tabindex', '0');
    }
  }

  // 3. Copy buttons (silent inline confirmation; supports data-copy, data-copy-group, data-copy-panel)
  for (const btn of document.querySelectorAll('[data-copy], [data-copy-group], [data-copy-panel]')) {
    btn.addEventListener('click', async () => {
      let val = btn.getAttribute('data-copy') || '';
      if (!val && btn.hasAttribute('data-copy-panel')) {
        const panel = btn.closest('.code-panel');
        const pre = panel?.querySelector('pre:not(.is-hidden)');
        val = pre ? pre.textContent.trim() : '';
      }
      try {
        await navigator.clipboard.writeText(val);
        const orig = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = orig; }, 1400);
      } catch {
        btn.textContent = 'Select';
      }
    });
  }

  // 4. Reference table filter + search (+ URL query support ?q=...&surface=...)
  let activeSurface = 'all';
  const refBtns = Array.from(document.querySelectorAll('[data-surface-btn]'));
  const refRows = Array.from(document.querySelectorAll('#ref-table tbody tr'));
  const refSearch = document.getElementById('ref-search');
  const refCount = document.getElementById('ref-count');

  function filterRef() {
    const q = (refSearch?.value || '').trim().toLowerCase();
    let shown = 0;
    for (const row of refRows) {
      const okSurface = activeSurface === 'all' || row.dataset.surface === activeSurface;
      const hay = (row.dataset.search || row.textContent || '').toLowerCase();
      const okQuery = !q || hay.includes(q);
      const visible = okSurface && okQuery;
      row.classList.toggle('is-hidden', !visible);
      if (visible) shown++;
    }
    if (refCount) {
      refCount.textContent = `${shown} of ${refRows.length} commands`;
    }
  }
  function setSurface(surface) {
    activeSurface = surface || 'all';
    for (const b of refBtns) {
      const on = (b.dataset.surfaceBtn || 'all') === activeSurface;
      b.classList.toggle('is-active', on);
      b.setAttribute('aria-pressed', String(on));
    }
    filterRef();
  }
  for (const btn of refBtns) {
    btn.addEventListener('click', () => setSurface(btn.dataset.surfaceBtn || 'all'));
  }
  if (refSearch) {
    refSearch.addEventListener('input', filterRef);
    const params = new URLSearchParams(window.location.search);
    const initialQ = params.get('q');
    const initialSurface = params.get('surface');
    if (initialQ) refSearch.value = initialQ;
    if (initialSurface && ['all', 'ps', 'cli', 'ado'].includes(initialSurface)) {
      setSurface(initialSurface);
    } else if (refRows.length > 0) {
      filterRef();
    }
  }

  // 5. Cross-page ⌘K / Ctrl+K command palette (N13)
  const cmdkItems = [
    { group: 'Pages', label: 'Overview & Home', meta: 'index.html', href: './index.html' },
    { group: 'Pages', label: 'Getting Started (5-Minute Quickstart)', meta: 'getting-started.html', href: './getting-started.html' },
    { group: 'Pages', label: 'PowerShell Guide (Install, Connect, Recipes, Troubleshooting)', meta: 'powershell.html', href: './powershell.html' },
    { group: 'Pages', label: 'Analytic Rules & Conversion Workbench', meta: 'analytic-rules.html', href: './analytic-rules.html' },
    { group: 'Pages', label: 'AI Agents & Rapid Threat Response (Skills, rules, IOCs)', meta: 'agents.html', href: './agents.html' },
    { group: 'Pages', label: 'Azure DevOps Pipelines & RBAC Permissions', meta: 'azure-devops.html', href: './azure-devops.html' },
    { group: 'Pages', label: 'PowerShell Cmdlets & CLI Reference (All 65 Commands)', meta: 'reference.html', href: './reference.html' },
    { group: 'PowerShell', label: 'Install Drover PowerShell module permanently', meta: 'powershell.html#install', href: './powershell.html#install' },
    { group: 'PowerShell', label: 'Connect to Sentinel (Az.Accounts, az login, Token)', meta: 'powershell.html#connect', href: './powershell.html#connect' },
    { group: 'PowerShell', label: 'Try Drover offline (zero Azure credentials)', meta: 'powershell.html#offline', href: './powershell.html#offline' },
    { group: 'PowerShell', label: 'PowerShell Troubleshooting (pwsh 7.6, Unblock-File, RBAC)', meta: 'powershell.html#troubleshooting', href: './powershell.html#troubleshooting' },
    { group: 'PowerShell', label: 'Get-DroverAnalyticRule -EnabledOnly', meta: 'Pull enabled rules', href: './reference.html?q=get-droveranalyticrule' },
    { group: 'PowerShell', label: 'Import-DroverAnalyticRule -SkipExistingEnabled', meta: 'YAML/ARM import', href: './reference.html?q=import-droveranalyticrule' },
    { group: 'PowerShell', label: 'Export-DroverBundle -EnabledOnly', meta: 'Export baseline', href: './reference.html?q=export-droverbundle' },
    { group: 'PowerShell', label: 'ConvertFrom-SigmaRule & ConvertFrom-YaraRule', meta: 'Sigma / YARA -> KQL', href: './reference.html?q=convertfrom' },
    { group: 'Guides', label: 'Conversion Workbench (ARM, Sigma, YARA, TI, Hunts)', meta: 'analytic-rules.html#workbench', href: './analytic-rules.html#workbench' },
    { group: 'Guides', label: 'Permissions & least-privilege RBAC custom role', meta: 'azure-devops.html#permissions', href: './azure-devops.html#permissions' },
    { group: 'CLI', label: 'drover import analytic-rules --skip-existing-enabled', meta: 'Direct import', href: './reference.html?q=drover+import' },
    { group: 'CLI', label: 'drover rules disable / enable / delete (incident response)', meta: 'agents.html#rules', href: './agents.html#rules' },
    { group: 'CLI', label: 'drover ti add / revoke (push or revoke IOCs)', meta: 'agents.html#ti', href: './agents.html#ti' },
    { group: 'Guides', label: 'Install agent skills (Claude Code, Codex, Cursor)', meta: 'agents.html#skills', href: './agents.html#skills' },
    { group: 'Guides', label: 'Agent JSON output & exit codes', meta: 'agents.html#contract', href: './agents.html#contract' },
    { group: 'Azure DevOps', label: 'Starter pipeline & templates (validate PRs, approval-gated deploy)', meta: 'azure-devops.html#pipelines', href: './azure-devops.html#pipelines' },
    { group: 'Azure DevOps', label: 'DroverSentinel@1 (WIF OIDC + import-rules)', meta: 'Pipeline task', href: './azure-devops.html#pipelines' },
    { group: 'Pages', label: 'Operations & Health (drift, backup, source health, upgrades)', meta: 'operations.html', href: './operations.html' },
    { group: 'Operations', label: 'drover drift: catch portal edits', meta: 'operations.html#drift', href: './operations.html#drift' },
    { group: 'Operations', label: 'Back up to Azure Storage, restore, migrate', meta: 'operations.html#backup', href: './operations.html#backup' },
    { group: 'Operations', label: 'Check a newly added log source (sources health)', meta: 'operations.html#sources', href: './operations.html#sources' },
    { group: 'Operations', label: 'Find broken, silent and noisy rules (rules health)', meta: 'operations.html#rule-health', href: './operations.html#rule-health' },
    { group: 'Operations', label: 'Vet vendor rules before deploying (lint --upstream)', meta: 'operations.html#quality', href: './operations.html#quality' },
    { group: 'Operations', label: 'Tuning overlays & false-positive catalogue', meta: 'operations.html#tuning', href: './operations.html#tuning' },
    { group: 'Operations', label: 'Upgrade Content Hub templates & solutions.lock', meta: 'operations.html#upgrade', href: './operations.html#upgrade' },
    { group: 'Operations', label: 'Backtest rules & enable a solution baseline', meta: 'operations.html#enable', href: './operations.html#enable' },
    { group: 'Operations', label: 'Defender portal readiness (doctor unified)', meta: 'operations.html#defender', href: './operations.html#defender' },
    { group: 'Operations', label: 'Table usage & retired-table migration', meta: 'operations.html#tables', href: './operations.html#tables' },
    { group: 'Operations', label: 'Nightly backup, drift & health pipelines', meta: 'operations.html#schedule', href: './operations.html#schedule' },
    { group: 'Reports', label: 'Open live sample HTML Plan Report', meta: 'sample-plan-report.html', href: './sample-plan-report.html' }
  ];

  const modal = document.getElementById('cmdk');
  const trigger = document.getElementById('searchpill');
  const input = document.getElementById('cmdk-input');
  const resultsEl = document.getElementById('cmdk-results');
  let activeIndex = 0;
  let visibleItems = [];

  function renderResults(query) {
    if (!resultsEl) return;
    const q = (query || '').trim().toLowerCase();
    visibleItems = cmdkItems.filter(it =>
      !q || it.label.toLowerCase().includes(q) || it.meta.toLowerCase().includes(q) || it.group.toLowerCase().includes(q)
    );
    activeIndex = 0;
    resultsEl.innerHTML = '';

    const groups = [...new Set(visibleItems.map(i => i.group))];
    let flatIdx = 0;
    for (const g of groups) {
      const p = document.createElement('p');
      p.className = 'cmdk__group';
      p.textContent = g;
      resultsEl.appendChild(p);

      for (const item of visibleItems.filter(i => i.group === g)) {
        const idx = flatIdx++;
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'cmdk__item' + (idx === activeIndex ? ' is-active' : '');
        btn.dataset.idx = String(idx);
        const lblSpan = document.createElement('span');
        lblSpan.textContent = item.label;
        const metaCode = document.createElement('code');
        metaCode.textContent = item.meta;
        btn.append(lblSpan, metaCode);
        btn.addEventListener('click', () => activate(item));
        resultsEl.appendChild(btn);
      }
    }
  }

  function activate(item) {
    closeCmdk();
    if (item.href.startsWith('#')) {
      const target = document.querySelector(item.href);
      if (target) target.scrollIntoView();
      return;
    }
    window.location.href = item.href;
  }

  function openCmdk() {
    if (!modal) return;
    modal.classList.add('is-open');
    modal.setAttribute('aria-hidden', 'false');
    document.body.style.overflow = 'hidden';
    if (input) {
      input.value = '';
      renderResults('');
      requestAnimationFrame(() => input.focus({ preventScroll: true }));
    }
  }

  function closeCmdk() {
    if (!modal) return;
    modal.classList.remove('is-open');
    modal.setAttribute('aria-hidden', 'true');
    document.body.style.overflow = '';
    if (trigger) trigger.focus({ preventScroll: true });
  }

  if (trigger) trigger.addEventListener('click', openCmdk);
  for (const closer of document.querySelectorAll('[data-cmdk-close]')) {
    closer.addEventListener('click', closeCmdk);
  }
  if (input) {
    input.addEventListener('input', () => renderResults(input.value));
    input.addEventListener('keydown', (e) => {
      const btns = Array.from(resultsEl?.querySelectorAll('.cmdk__item') || []);
      if (e.key === 'ArrowDown' && btns.length > 0) {
        e.preventDefault();
        activeIndex = (activeIndex + 1) % btns.length;
        btns.forEach((b, i) => b.classList.toggle('is-active', i === activeIndex));
      } else if (e.key === 'ArrowUp' && btns.length > 0) {
        e.preventDefault();
        activeIndex = (activeIndex - 1 + btns.length) % btns.length;
        btns.forEach((b, i) => b.classList.toggle('is-active', i === activeIndex));
      } else if (e.key === 'Enter' && visibleItems[activeIndex]) {
        e.preventDefault();
        activate(visibleItems[activeIndex]);
      }
    });
  }

  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (modal?.classList.contains('is-open')) closeCmdk();
      else openCmdk();
    } else if (e.key === 'Escape' && modal?.classList.contains('is-open')) {
      closeCmdk();
    }
  });
})();
