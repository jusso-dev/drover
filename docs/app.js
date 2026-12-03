(() => {
  // 0. Theme mode toggle (respects prefers-color-scheme + persists choice)
  const themeBtn = document.getElementById('theme-toggle');
  const rootEl = document.documentElement;
  const mediaDark = window.matchMedia('(prefers-color-scheme: dark)');

  function currentTheme() {
    const saved = localStorage.getItem('drover-theme');
    if (saved === 'dark' || saved === 'light') return saved;
    return mediaDark.matches ? 'dark' : 'light';
  }

  function applyTheme(mode) {
    rootEl.setAttribute('data-theme-mode', mode);
    if (themeBtn) {
      themeBtn.textContent = mode === 'dark' ? 'Light' : 'Dark';
      themeBtn.setAttribute('aria-pressed', String(mode === 'dark'));
    }
  }

  applyTheme(currentTheme());
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      const next = rootEl.getAttribute('data-theme-mode') === 'dark' ? 'light' : 'dark';
      localStorage.setItem('drover-theme', next);
      applyTheme(next);
    });
  }

  // 1. Hero code tabs (zero scroll-jump + WAI-ARIA roving tabindex & arrow keys)
  const heroTabs = Array.from(document.querySelectorAll('[data-hero-tab]'));
  const heroPanels = Array.from(document.querySelectorAll('[data-hero-panel]'));
  const heroCopy = document.getElementById('hero-copy-btn');

  function setHeroTab(key, focusTab = false) {
    for (const tab of heroTabs) {
      const on = tab.dataset.heroTab === key;
      tab.classList.toggle('is-active', on);
      tab.setAttribute('aria-selected', String(on));
      tab.setAttribute('tabindex', on ? '0' : '-1');
      if (on && focusTab) tab.focus({ preventScroll: true });
    }
    for (const panel of heroPanels) {
      const on = panel.dataset.heroPanel === key;
      panel.classList.toggle('is-hidden', !on);
      if (on && heroCopy) {
        heroCopy.setAttribute('data-copy', panel.textContent.trim());
      }
    }
  }
  heroTabs.forEach((tab, idx) => {
    tab.setAttribute('tabindex', tab.classList.contains('is-active') ? '0' : '-1');
    tab.addEventListener('click', () => setHeroTab(tab.dataset.heroTab));
    tab.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft' || e.key === 'Home' || e.key === 'End') {
        e.preventDefault();
        const nextIdx = e.key === 'ArrowRight' ? (idx + 1) % heroTabs.length
          : e.key === 'ArrowLeft' ? (idx - 1 + heroTabs.length) % heroTabs.length
          : e.key === 'Home' ? 0 : heroTabs.length - 1;
        setHeroTab(heroTabs[nextIdx].dataset.heroTab, true);
      }
    });
  });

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

  // 3. Copy buttons (silent inline confirmation)
  for (const btn of document.querySelectorAll('[data-copy]')) {
    btn.addEventListener('click', async () => {
      const val = btn.getAttribute('data-copy') || '';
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

  // 4. Reference table filter + search
  let activeSurface = 'all';
  const refBtns = Array.from(document.querySelectorAll('[data-surface-btn]'));
  const refRows = Array.from(document.querySelectorAll('#ref-table tbody tr'));
  const refSearch = document.getElementById('ref-search');

  function filterRef() {
    const q = (refSearch?.value || '').trim().toLowerCase();
    for (const row of refRows) {
      const okSurface = activeSurface === 'all' || row.dataset.surface === activeSurface;
      const okQuery = !q || (row.dataset.search || '').includes(q);
      row.classList.toggle('is-hidden', !(okSurface && okQuery));
    }
  }
  for (const btn of refBtns) {
    btn.addEventListener('click', () => {
      activeSurface = btn.dataset.surfaceBtn || 'all';
      for (const b of refBtns) {
        const on = b === btn;
        b.classList.toggle('is-active', on);
        b.setAttribute('aria-pressed', String(on));
      }
      filterRef();
    });
  }
  if (refSearch) refSearch.addEventListener('input', filterRef);

  // 5. Working ⌘K / Ctrl+K command palette (N13)
  const cmdkItems = [
    { group: 'Sections', label: 'Conversion workbench (Sigma, YARA, TI, Hunts)', meta: '#workbench', href: '#workbench' },
    { group: 'Sections', label: 'Quickstart workflow (Build, Validate, Plan, Apply)', meta: '#quickstart', href: '#quickstart' },
    { group: 'Sections', label: 'PowerShell cmdlets & CLI reference', meta: '#reference', href: '#reference' },
    { group: 'Sections', label: 'Azure DevOps pipelines & HTML reports', meta: '#azure-devops', href: '#azure-devops' },
    { group: 'Reports', label: 'Open live sample HTML Plan Report', meta: 'sample-plan-report.html', href: './sample-plan-report.html' },
    { group: 'PowerShell', label: 'ConvertFrom-SigmaRule', meta: 'Sigma -> KQL', href: '#reference', search: 'ConvertFrom-SigmaRule' },
    { group: 'PowerShell', label: 'ConvertFrom-YaraRule', meta: 'YARA -> KQL + TI', href: '#reference', search: 'ConvertFrom-YaraRule' },
    { group: 'PowerShell', label: 'Import-DroverBundle', meta: 'GitOps bundle deploy', href: '#reference', search: 'Import-DroverBundle' },
    { group: 'PowerShell', label: 'Export-DroverHtmlReport', meta: 'Standalone HTML report', href: '#reference', search: 'Export-DroverHtmlReport' },
    { group: 'PowerShell', label: 'Install-DroverContentHubSolution', meta: 'Content Hub bulk install', href: '#reference', search: 'Install-DroverContentHubSolution' },
    { group: 'CLI', label: 'drover plan --offline --html --ado', meta: 'Drift plan + ADO', href: '#reference', search: 'drover plan' },
    { group: 'CLI', label: 'drover convert sigma / yara / ti', meta: 'Offline compiler', href: '#reference', search: 'drover convert' }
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
    if (item.search && refSearch) {
      refSearch.value = item.search;
      activeSurface = 'all';
      filterRef();
    }
    if (item.href.startsWith('#')) {
      const target = document.querySelector(item.href);
      if (target) target.scrollIntoView();
    } else {
      window.location.href = item.href;
    }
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
