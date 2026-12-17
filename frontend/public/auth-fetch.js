// Sends the signed-in user's Cognito access token with every request to the Niagaros API, so the backend can
// enforce tenant isolation (each caller only reaches accounts they own). Loaded before any page script.
// Token source: the React shell (frontend/src/App.tsx) stores the Cognito access token from fetchAuthSession()
// in localStorage['niagaros_token'] after login, before redirecting to the dashboard pages.
// Which calls get it: only https fetch() requests whose host is exactly API_HOST (the API Gateway); requests to other hosts
// and same-origin files (config.json, scripts) are left untouched. An Authorization header set by the caller wins.
// A 401 from the API means the session is missing or expired -> back to the login page.
(function () {
  var API_HOST = 'hzf92ft6j7.execute-api.eu-west-1.amazonaws.com';
  var nativeFetch = window.fetch.bind(window);

  // Exact host match on the parsed URL: a substring check would also hand the token to
  // e.g. https://evil.example/?x=execute-api.eu-west-1.amazonaws.com.
  function isApiUrl(url) {
    try {
      var u = new URL(url, location.href);
      return u.protocol === 'https:' && u.hostname === API_HOST;
    } catch (e) {
      return false;
    }
  }

  // Auditor mode (issue #266): the auditor portal stores the chosen frameworks under niagaros_auditor. A framework page
  // then asks the dashboard API for its own framework only, by adding auditor_framework=<page key>. The API checks the
  // engagement, the scope and the choice; this only says which page is asking.
  function auditorFramework() {
    try {
      var a = JSON.parse(localStorage.getItem('niagaros_auditor') || 'null');
      if (!a || !Array.isArray(a.frameworks)) return '';
    } catch (e) { return ''; }
    var page = location.pathname.split('/').pop() || '';
    if (page === 'niagaros-dashboard.html') return 'dashboard';   // the overview of every chosen framework
    var m = /^([a-z0-9_]+)\.html$/.exec(page);
    return m ? m[1] : '';
  }

  // Every signed-in page loads this file first, also pages without the shared menu (CIEM, Cloud Cost, ...), so an
  // auditor who types the address of a page outside the audit is sent back to the portal here, before it renders.
  // Only the dashboard and the chosen framework pages are left open; the API refuses the rest in any case.
  (function () {
    var a;
    try { a = JSON.parse(localStorage.getItem('niagaros_auditor') || 'null'); } catch (e) { return; }
    if (!a || !Array.isArray(a.frameworks)) return;
    var key = auditorFramework();
    if (key !== 'dashboard' && a.frameworks.indexOf(key) < 0) location.replace('/auditor');
  })();

  window.fetch = function (input, init) {
    var url = (typeof input === 'string' || input instanceof URL) ? String(input) : (input && input.url) || '';
    var isApi = isApiUrl(url);
    var auditorRequest = false;
    if (isApi && typeof input === 'string' && /\/get-dashboard-data\/?$/.test(new URL(url, location.href).pathname)) {
      var fw = auditorFramework();
      if (fw) {
        auditorRequest = true;
        var au = new URL(url, location.href);
        au.searchParams.set('auditor_framework', fw);
        input = url = au.toString();
      }
    }
    if (isApi) {
      var token = null;
      try { token = localStorage.getItem('niagaros_token'); } catch (e) { /* storage blocked */ }
      if (token) {
        init = Object.assign({}, init);
        var headers = new Headers(init.headers || (typeof input !== 'string' && input.headers) || {});
        if (!headers.has('Authorization')) headers.set('Authorization', 'Bearer ' + token);
        init.headers = headers;
      }
    }
    return nativeFetch(input, init).then(function (res) {
      // The audit no longer covers this page (framework removed, engagement ended, account out of scope). Never let
      // the page draw an empty result as if it were a 0% score: back to the portal, which shows the current access.
      if (auditorRequest && res.status === 403) {
        location.href = '/auditor';
        return new Promise(function () {});   // the page is leaving; its own code must not render anything
      }
      if (isApi && res.status === 401) {
        try { localStorage.removeItem('niagaros_token'); } catch (e) { /* ignore */ }
        location.href = '/';
      }
      return res;
    });
  };
})();
