/* Niagaros sidebar navigation — one menu for every page that has <nav class="sb-nav">.
 *
 * Before this file every page carried its own copy of the menu, and the copies had drifted apart (framework pages
 * were missing half the product). The structure follows the GitHub issues: Compliance > Customer Trust (#307),
 * Risk Management (#308), Integrations merged into Marketplace, AI Inventory directly below Inventory.
 *
 * - Only pages that exist are in the menu (no placeholders for what is not built yet).
 * - Security-path items (Security Agents, Security Graph) are only shown to roles that may see attack paths. This is
 *   convenience only: the API enforces the same rule (tenant_auth.may_view_security_paths).
 * - Ids the dashboard already uses (ni-dash, ni-issues, nav-count, drop-items, ...) are kept so its code keeps working.
 */
(function () {
  'use strict';
  var API = 'https://hzf92ft6j7.execute-api.eu-west-1.amazonaws.com/default/';
  var DASH = 'niagaros-dashboard.html';

  // The 28 frameworks in a few named families, so Compliance shows five short groups instead of one long list.
  var FRAMEWORK_GROUPS = [
    ['fw-sec', 'Security standards', [
      ['iso27001.html', 'ISO 27001:2022', '#10b981'], ['nist_csf.html', 'NIST CSF v2.0', '#8b5cf6'],
      ['nist_800_53.html', 'NIST SP 800-53', '#a78bfa'], ['cis_controls.html', 'CIS Controls v8.1', '#0d9488'],
      ['cis_benchmark.html', 'CIS Benchmark', '#3b82f6'], ['soc2.html', 'SOC 2', '#ec4899'],
      ['csa_ccm.html', 'CSA CCM 4.0', '#0ea5e9'], ['c5.html', 'BSI C5', '#94a3b8']]],
    ['fw-priv', 'Privacy', [
      ['gdpr.html', 'GDPR', '#f59e0b'], ['iso27701.html', 'ISO 27701', '#be185d'], ['iso27018.html', 'ISO 27018', '#7e22ce'],
      ['nist_privacy.html', 'NIST Privacy Framework', '#0284c7'], ['sspa.html', 'Microsoft SSPA', '#4f46e5']]],
    ['fw-ai', 'AI', [
      ['iso42001.html', 'ISO 42001:2023', '#06b6d4'], ['eu_ai_act.html', 'EU AI Act', '#d946ef'], ['nist_ai_rmf.html', 'NIST AI RMF', '#eab308']]],
    ['fw-cloud', 'Cloud & SaaS', [
      ['iso27017.html', 'ISO 27017:2015', '#14b8a6'], ['aws_ftr.html', 'AWS FTR', '#ff9900'], ['mvsp.html', 'MVSP', '#a855f7'],
      ['fedramp.html', 'FedRAMP Moderate', '#2563eb']]],
    ['fw-sector', 'Sector & region', [
      ['nis2.html', 'NIS2', '#14b8a6'], ['dora.html', 'DORA', '#7c3aed'], ['tisax.html', 'TISAX', '#f43f5e'],
      ['hipaa.html', 'HIPAA', '#f87171'], ['hitrust.html', 'HITRUST CSF', '#22c55e'], ['pci_dss.html', 'PCI DSS', '#fbbf24'],
      ['cri_profile.html', 'CRI Profile', '#0891b2'], ['nydfs.html', '23 NYCRR 500 (NYDFS)', '#be123c']]]
  ];
  function fwPage(f) { return { kind: 'page', page: f[0], t: f[1], dot: f[2] }; }

  // kind: view (dashboard view), page (html page), soon (not built yet), group (named, collapsible), sub (collapsible
  // group inside a group). Everything except the Dashboard sits in a named group, so the menu stays short: open a
  // group and its items roll out. A group opens by itself when it holds the page you are on.
  var MENU = [
    { kind: 'view', view: 'dashboard', id: 'ni-dash', ico: '⊞', t: 'Dashboard' },
    { kind: 'group', id: 'ni-cloud', items: 'cloud-items', arrow: 'cloud-arrow', ico: '🛡', t: 'Cloud Security', children: [
      { kind: 'view', view: 'inventory', id: 'ni-inv', t: 'Inventory', dot: '#3b82f6' },
      { kind: 'page', page: 'ai_inventory.html', t: 'AI Inventory', dot: '#8b5cf6' },
      { kind: 'view', view: 'issues', id: 'ni-issues', t: 'Issues', badge: 'nav-count', dot: '#f59e0b' },
      { kind: 'page', page: 'critical_issues.html', t: 'Zero Critical Issues', dot: '#ef4444' },
      { kind: 'page', page: 'ciem.html', t: 'Cloud Entitlements (CIEM)', dot: '#0ea5e9' },
      { kind: 'view', view: 'graph', id: 'ni-graph', t: 'Security Graph', dot: '#14b8a6', security: true },
      { kind: 'page', page: 'security_agents.html', t: 'Security Agents', dot: '#a855f7', security: true },
      { kind: 'view', view: 'policies', id: 'ni-pol', t: 'Policies', dot: '#64748b' }
    ] },
    { kind: 'group', id: 'ni-comp', items: 'drop-items', arrow: 'drop-arrow', ico: '✓', t: 'Compliance', children: [
      { kind: 'view', view: 'heatmap', id: 'ni-heatmap', t: 'Cross-Compliance Heatmap', dot: '#ef4444' }].concat(
      FRAMEWORK_GROUPS.map(function (g) { return { kind: 'sub', id: g[0], t: g[1], children: g[2].map(fwPage) }; }),
      [{ kind: 'page', page: 'custom_frameworks.html', t: 'Custom Frameworks', dot: '#0284c7' },
      { kind: 'sub', id: 'sub-trust', t: 'Customer Trust', children: [
        { kind: 'page', page: 'trust_center.html', t: 'Trust Center', dot: '#6366f1' },
        { kind: 'page', page: 'questionnaire_automation.html', t: 'Questionnaires', dot: '#6366f1' },
      ] },
      { kind: 'page', page: 'audit_management.html', t: 'Audit Management', dot: '#64748b' }
    ]) },
    { kind: 'group', id: 'ni-risk', items: 'risk-items', arrow: 'risk-arrow', ico: '⚖', t: 'Risk Management', children: [
      { kind: 'page', page: 'tprm.html', t: 'Third-Party Risk', dot: '#22c55e' }
    ] },
    { kind: 'group', id: 'ni-cost', items: 'cost-items', arrow: 'cost-arrow', ico: '📊', t: 'Cost & Reporting', children: [
      { kind: 'page', page: 'cloud_cost.html', t: 'Cloud Cost', dot: '#f59e0b' },
      { kind: 'page', page: 'calculators.html', t: 'Calculators', dot: '#10b981' },
      { kind: 'view', view: 'reports', id: 'ni-rep', t: 'Reports', dot: '#3b82f6' },
      { kind: 'view', view: 'projects', id: 'ni-proj', t: 'Projects', dot: '#64748b' }
    ] },
    { kind: 'group', id: 'ni-plat', items: 'plat-items', arrow: 'plat-arrow', ico: '⚙', t: 'Platform', children: [
      { kind: 'page', page: 'notification_settings.html', t: 'Alerts', dot: '#f43f5e' },
      { kind: 'page', page: 'marketplace.html', t: 'Marketplace', dot: '#a855f7' },
      { kind: 'page', page: '/settings/team', t: 'Team & roles', dot: '#ef4444', noAccount: true },
      { kind: 'page', page: 'enterprise.html', t: 'Enterprise & Security role', dot: '#0ea5e9' },
      { kind: 'page', page: 'test_dashboard.html', t: 'Automated Testing', dot: '#64748b', noAccount: true },
      { kind: 'page', page: 'status.html', t: 'System Status', dot: '#22c55e', noAccount: true }
    ] }
  ];

  // Pages that belong to a menu item without being one (the Jira/Monday setup page is reached from Marketplace).
  var ALIASES = { 'integrations.html': 'marketplace.html' };

  var CSS = [
    '#sb .sb-nav .nx-sec{font-size:9.5px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:#4b5563;padding:10px 10px 4px 40px;white-space:nowrap}',
    '#sb .sb-nav .nx-soon{cursor:default;opacity:.55}',
    '#sb .sb-nav .nx-soon:hover{background:transparent;color:inherit}',
    '#sb .sb-nav .nx-chip{margin-left:auto;font-size:9px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:#9ca3af;background:#1f2430;border-radius:4px;padding:1px 5px;flex-shrink:0}',
    '#sb .sb-nav .drop-items{overflow:hidden;max-height:0;transition:max-height .28s ease}',
    '#sb .sb-nav .drop-items.open{max-height:2000px}',
    '#sb .sb-nav .da{margin-left:auto;font-size:11px;transition:transform .2s;flex-shrink:0;color:#6b7280}',
    '#sb .sb-nav .da.open{transform:rotate(180deg)}',
    '#sb .sb-nav .di{display:flex;align-items:center;gap:8px;padding:8px 10px 8px 40px;font-size:12px;font-weight:500;color:#6b7280;cursor:pointer;border-radius:6px;margin:1px 6px;transition:all .12s;white-space:nowrap}',
    '#sb .sb-nav .di:hover{background:#161b27;color:#e5e7eb}',
    '#sb .sb-nav .di.on{color:#ef4444;font-weight:600}',
    '#sb .sb-nav .di-dot{width:6px;height:6px;border-radius:50%;flex-shrink:0;background:#374151}',
    '#sb .sb-nav .di.on .di-dot{background:#ef4444!important}',
    '#sb .sb-nav .nb:empty{display:none}',
    '#sb .sb-nav .nx-subhead{color:#9ca3af;font-weight:600}',
    '#sb .sb-nav .nx-sub .di{padding-left:54px}',
    '#sb .sb-nav .nx-sub.open{max-height:1600px}',
    '#sb .sb-nav .nl{font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.07em;color:#4b5563;padding:12px 14px 4px;white-space:nowrap}',
    '#sb .sb-nav .nx-t{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis}',
    '#sb .sb-nav [hidden]{display:none!important}',
    '#sb.col .sb-nav .nx-sec,#sb.col .sb-nav .nx-chip,#sb.col .sb-nav .nl,#sb.col .sb-nav .drop-items{display:none!important}'
  ].join('\n');

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; });
  }

  function accountId() {
    try { if (typeof currentAccountId !== 'undefined' && currentAccountId) return String(currentAccountId); } catch (e) { /* not defined on this page */ }
    return new URLSearchParams(location.search).get('account_id') || '';
  }

  function withAccount(page) {
    var a = accountId();
    return page + (a ? '?account_id=' + encodeURIComponent(a) : '');
  }

  function currentPage() {
    var p = location.pathname.split('/').pop() || 'index.html';
    return ALIASES[p] || p;
  }

  function onDashboard() {
    return currentPage() === DASH && typeof show === 'function';
  }

  function activeView() {
    var h = location.hash.slice(1);
    return ['dashboard', 'inventory', 'issues', 'graph', 'policies', 'reports', 'projects', 'heatmap'].indexOf(h) >= 0 ? h : 'dashboard';
  }

  function isActive(item) {
    if (item.kind === 'page') return currentPage() === item.page;
    if (item.kind === 'view') return currentPage() === DASH && activeView() === item.view;
    if (item.children) return item.children.some(isActive);
    return false;
  }

  // Only the group of the page you are on is open; everything else starts closed.
  function isOpen(item) { return isActive(item); }

  function attrs(item) {
    var a = '';
    if (item.id) a += ' id="' + esc(item.id) + '"';
    if (item.kind === 'page') a += ' data-page="' + esc(item.page) + '"' + (item.noAccount ? ' data-noacct="1"' : '');
    if (item.kind === 'view') a += ' data-view="' + esc(item.view) + '"';
    if (item.security) a += ' data-security="1" hidden';
    return a;
  }

  function renderTop(item) {
    if (item.kind === 'group') {
      var open = isOpen(item), active = isActive(item);
      return '<div class="ni-item' + (active ? ' on' : '') + '" id="' + esc(item.id) + '" data-group="' + esc(item.items) + '" data-arrow="' + esc(item.arrow) +
        '" data-key="' + esc(item.id) + '" role="button" aria-expanded="' + open + '" title="' + esc(item.t) + '"><span class="ni">' + esc(item.ico) +
        '</span><span class="nt">' + esc(item.t) + '</span><span class="da' + (open ? ' open' : '') + '" id="' + esc(item.arrow) + '">▾</span></div>' +
        '<div class="drop-items' + (open ? ' open' : '') + '"' + (open ? '' : ' inert') + ' id="' + esc(item.items) + '">' +
        item.children.map(renderChild).join('') + '</div>';
    }
    return '<div class="ni-item' + (isActive(item) ? ' on' : '') + '"' + attrs(item) + ' role="link" title="' + esc(item.t) + '"><span class="ni">' +
      esc(item.ico) + '</span><span class="nt">' + esc(item.t) + '</span></div>';
  }

  function renderChild(item) {
    if (item.kind === 'sub') {
      var open = isOpen(item);
      return '<div class="di nx-subhead" data-group="' + esc(item.id) + '-items" data-arrow="' + esc(item.id) + '-arrow" data-key="' + esc(item.id) +
        '" role="button" aria-expanded="' + open + '"><span class="nx-t">' + esc(item.t) + '</span><span class="da' + (open ? ' open' : '') +
        '" id="' + esc(item.id) + '-arrow">▾</span></div><div class="drop-items nx-sub' + (open ? ' open' : '') + '"' + (open ? '' : ' inert') +
        ' id="' + esc(item.id) + '-items">' +
        item.children.map(renderChild).join('') + '</div>';
    }
    if (item.kind === 'soon') {
      return '<div class="di nx-soon" title="' + esc(item.t) + ' (coming soon)" aria-disabled="true"><span class="di-dot"></span><span class="nx-t">' +
        esc(item.t) + '</span><span class="nx-chip">Soon</span></div>';
    }
    return '<div class="di' + (isActive(item) ? ' on' : '') + '"' + attrs(item) + ' role="link" title="' + esc(item.t) + '"><span class="di-dot" style="background:' +
      esc(item.dot || '#374151') + '"></span><span class="nx-t">' + esc(item.t) + '</span>' +
      (item.badge ? '<span class="nb" id="' + esc(item.badge) + '"></span>' : '') + '</div>';
  }

  function setOpen(head, open) {
    var items = document.getElementById(head.getAttribute('data-group'));
    var arrow = document.getElementById(head.getAttribute('data-arrow'));
    if (!items) return;
    items.classList.toggle('open', open);
    // A closed group is inert: its links are not reachable with Tab and cannot be activated unseen.
    if (open) items.removeAttribute('inert'); else items.setAttribute('inert', '');
    if (arrow) arrow.classList.toggle('open', open);
    head.setAttribute('aria-expanded', String(open));
  }

  // Accordion: opening a group closes the other groups on the same level, so never everything is open at once.
  function closeSiblings(head) {
    Array.prototype.forEach.call(head.parentElement.children, function (sib) {
      if (sib !== head && sib.hasAttribute('data-group') && sib.getAttribute('aria-expanded') === 'true') setOpen(sib, false);
    });
  }

  function toggleGroup(head) {
    var items = document.getElementById(head.getAttribute('data-group'));
    if (!items) return;
    var open = !items.classList.contains('open');
    // In the collapsed (icons only) sidebar a group cannot roll out, so opening one expands the sidebar first.
    var sb = document.getElementById('sb');
    if (sb && sb.classList.contains('col')) { sb.classList.remove('col'); open = true; }
    if (open) closeSiblings(head);
    setOpen(head, open);
  }

  // Marks the item for a dashboard view as the selected one and opens the groups around it. The dashboard calls this
  // from show(), so cards and the browser Back button keep the menu right, not only clicks in the menu.
  function select(el) {
    var nav = document.querySelector('#sb .sb-nav');
    if (!nav || !el || !nav.contains(el)) return;
    nav.querySelectorAll('.di.on').forEach(function (n) { n.classList.remove('on'); });
    el.classList.add('on');
    for (var c = el.parentElement; c && c !== nav; c = c.parentElement) {
      if (c.classList.contains('drop-items')) {
        var head = nav.querySelector('[data-group="' + c.id + '"]');
        if (head) {
          closeSiblings(head);
          setOpen(head, true);
          if (head.classList.contains('ni-item')) head.classList.add('on');   // the named group of the selected item
        }
      }
    }
  }

  function onClick(e) {
    var el = e.target.closest('[data-group],[data-page],[data-view]');
    if (!el || !e.currentTarget.contains(el)) return;
    if (el.hasAttribute('data-group')) { toggleGroup(el); return; }
    if (el.hasAttribute('data-page')) {
      var page = el.getAttribute('data-page');
      location.href = el.hasAttribute('data-noacct') ? page : withAccount(page);
      return;
    }
    var view = el.getAttribute('data-view');
    if (onDashboard()) { show(view, el); return; }
    location.href = withAccount(DASH) + '#' + view;
  }

  // Show the security-path items only when the API says this caller may see attack paths for the account on screen.
  // The check is repeated whenever the page switches account; an answer for an account that is no longer selected is
  // ignored, so a slow response can never show links for the wrong account.
  var checkedAccount = null;
  function applySecurityAccess() {
    var acct = accountId();
    if (!acct || acct === checkedAccount) return;
    checkedAccount = acct;
    document.querySelectorAll('#sb [data-security]').forEach(function (n) { n.hidden = true; });
    fetch(API + 'security-agents?view=access&cloud_account_id=' + encodeURIComponent(acct))
      .then(function (r) { return r.ok ? r.json() : { security_paths: false }; })
      .catch(function () { return { security_paths: false }; })
      .then(function (d) {
        // Ignore an answer for an account that is no longer the one on screen (switching does not wait for the poll).
        if (acct !== checkedAccount || acct !== accountId()) return;
        var allowed = !!(d && d.security_paths);
        document.querySelectorAll('#sb [data-security]').forEach(function (n) { n.hidden = !allowed; });
        window.niagarosSecurityPaths = allowed;
      });
  }

  // First and last name are required for everyone. Someone who opens a page directly (bookmark, link in an email)
  // without having entered them is sent to the start page, which asks for the name first. Errors never block a page.
  function requireName() {
    try { if (location.pathname === '/' || !localStorage.getItem('niagaros_token')) return; } catch (e) { return; }
    fetch(API + 'profile', { cache: 'no-store' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (d && d.name_required === true) location.href = '/'; })
      .catch(function () { /* never block a page on this */ });
  }

  function init() {
    var nav = document.querySelector('#sb .sb-nav') || document.querySelector('.sb-nav');
    if (!nav) return;
    if (!document.getElementById('nx-nav-css')) {
      var st = document.createElement('style');
      st.id = 'nx-nav-css';
      st.textContent = CSS;
      document.head.appendChild(st);
    }
    nav.innerHTML = MENU.map(renderTop).join('');
    nav.addEventListener('click', onClick);
    nav.addEventListener('keydown', function (e) {
      if ((e.key === 'Enter' || e.key === ' ') && e.target.closest('[role="link"],[role="button"]')) { e.preventDefault(); onClick(e); }
    });
    nav.querySelectorAll('[role="link"],[role="button"]').forEach(function (n) { n.tabIndex = 0; });
    applySecurityAccess();
    setInterval(applySecurityAccess, 1000);   // cheap: only calls the API when the selected account changed
    requireName();
  }

  window.NiagarosNav = { menu: MENU, render: init, refreshAccess: applySecurityAccess, select: select };
  // nav.js is loaded right after <nav class="sb-nav"> (not deferred), so the menu - including ids the page's own
  // scripts use, such as nav-count - exists before those scripts run.
  if (document.querySelector('.sb-nav')) init(); else document.addEventListener('DOMContentLoaded', init);
})();
