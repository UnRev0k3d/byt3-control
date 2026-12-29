/* byt3-control — Offline Vanilla JS Dashboard
 * Security rules:
 * - Zero innerHTML/outerHTML/insertAdjacentHTML/eval/Function/inline handlers/inline styles.
 * - All attacker-controlled data rendered exclusively via textContent.
 * - No captured URLs or domains are ever rendered as clickable links.
 * - CSP compatible: default-src 'self'.
 * - Sends header "X-Lab: 1" on every POST, PUT, and DELETE.
 */
(function () {
  'use strict';

  /* ---------------- Constants ---------------- */
  var POLL_MS = 2000;
  var LISTENERS_POLL_MS = 3000;
  var REQUEST_TIMEOUT_MS = 10000;
  var MAX_EVENTS = 1000;
  var MAX_VISIBLE_ROWS = 250;
  var SAMPLE_NAME_RE = /^[A-Za-z0-9._-]+$/;
  var PORT_RE = /^\d+$/;
  var SERVICE_LABELS = {
    dnsmasq: 'خادم DNS الوهمي',
    inetsim: 'محاكي الإنترنت',
    capture: 'التقاط الحزم'
  };
  var VIEW_META = {
    session: { title: 'الجلسة', subtitle: 'التحكم بالجلسة وحالة العزل والخدمات' },
    live: { title: 'البث الحي', subtitle: 'استعلامات DNS وطلبات HTTP والاتصالات الجديدة' },
    dns: { title: 'قواعد DNS', subtitle: 'إرجاع غير موجود أو عنوان IP مخصص لكل نطاق' },
    listeners: { title: 'المستمعات', subtitle: 'فتح وإغلاق منافذ TCP ومعاينة البيانات المستقبلة' },
    captures: { title: 'الالتقاطات', subtitle: 'قائمة ملفات pcap وتنزيلها' },
    iocs: { title: 'المؤشرات IOCs', subtitle: 'مؤشرات منزوعة التكرار مع نسخ جدول Markdown معطّل الروابط' }
  };

  var IS_MOCK = new URLSearchParams(window.location.search).get('mock') === '1';

  /* ---------------- Application State ---------------- */
  var state = {
    activeView: 'session',
    status: null,
    statusLoaded: false,
    statusError: null,
    lastUpdatedAt: null,
    pollInFlight: false,
    pollTimerId: null,
    elapsedTimerId: null,
    listenersTimerId: null,
    listenersFetchInFlight: false,
    pollConsecutiveErrors: 0,

    // Live events
    events: [],
    eventIds: new Set(),
    lastEventId: 0,
    eventsLoaded: false,
    eventsError: null,
    liveFilterType: 'all',
    liveSearch: '',
    livePaused: false,
    livePendingCount: 0,
    selectedEventId: null,
    liveRenderDirty: true,
    liveRenderedCount: 0,

    // DNS rules
    dnsServerRules: [],
    dnsDraftRules: [],
    dnsLoaded: false,
    dnsLoading: false,
    dnsSaving: false,
    dnsError: null,
    dnsDirty: false,
    dnsEditingIndex: -1,

    // Listeners
    listeners: [],
    listenersLoaded: false,
    listenersLoading: false,
    listenersError: null,
    selectedListenerPort: null,
    listenerClosingPorts: new Set(),

    // Captures
    captures: [],
    capturesLoaded: false,
    capturesLoading: false,
    capturesError: null,
    capturesSearch: '',
    capturesSort: 'newest',

    // IOCs
    iocs: { domains: [], ips: [], urls: [] },
    iocsLoaded: false,
    iocsLoading: false,
    iocsError: null,
    iocsSearch: '',
    iocsDefangView: false,

    // Modal focus restoration
    lastFocusBeforeModal: null
  };

  /* ---------------- Mock Backend (?mock=1) ---------------- */
  var mockStore = null;

  function createMockStore() {
    var now = Date.now();
    return {
      running: true,
      isolated: true,
      sample: 'invoice_loader_x64.exe',
      started_at: new Date(now - 252000).toISOString(),
      interface: 'vboxnet0',
      ip: '192.168.56.1',
      redirect_packets: 142,
      services: {
        dnsmasq: 'active',
        inetsim: 'active',
        capture: 'active'
      },
      failSimulated: false,
      lastEventId: 6,
      pollCount: 0,
      events: [
        {
          id: 1,
          time: new Date(now - 245000).toISOString(),
          type: 'dns',
          src: '192.168.56.101',
          summary: 'A update-check.example.com -> 192.168.56.1',
          detail: { name: 'update-check.example.com', qtype: 'A', answer: '192.168.56.1' }
        },
        {
          id: 2,
          time: new Date(now - 240000).toISOString(),
          type: 'conn',
          src: '192.168.56.101',
          summary: 'TCP 198.51.100.42:80',
          detail: { proto: 'TCP', dst_ip: '198.51.100.42', dst_port: 80 }
        },
        {
          id: 3,
          time: new Date(now - 236000).toISOString(),
          type: 'http',
          src: '192.168.56.101',
          summary: 'GET http://update-check.example.com/api/v1/cfg?host=WIN10',
          detail: {
            method: 'GET',
            url: 'http://update-check.example.com/api/v1/cfg?host=WIN10',
            user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) <img src=x onerror=alert(1)>'
          }
        },
        {
          id: 4,
          time: new Date(now - 190000).toISOString(),
          type: 'dns',
          src: '192.168.56.101',
          summary: 'AAAA telemetry.example.org -> NXDOMAIN',
          detail: { name: 'telemetry.example.org', qtype: 'AAAA', answer: 'NXDOMAIN' }
        },
        {
          id: 5,
          time: new Date(now - 150000).toISOString(),
          type: 'conn',
          src: '192.168.56.101',
          summary: 'TCP 203.0.113.17:4444',
          detail: { proto: 'TCP', dst_ip: '203.0.113.17', dst_port: 4444 }
        },
        {
          id: 6,
          time: new Date(now - 90000).toISOString(),
          type: 'http',
          src: '192.168.56.101',
          summary: 'POST http://c2-panel.example.net/gate.php',
          detail: {
            method: 'POST',
            url: 'http://c2-panel.example.net/gate.php?id=<script>alert(1)</script>',
            user_agent: 'WinHttp.WinHttpRequest.5.1'
          }
        }
      ],
      dnsRules: [
        { domain: 'telemetry.example.org', action: 'nxdomain', ip: null },
        { domain: 'c2-panel.example.net', action: 'ip', ip: '192.168.56.10' }
      ],
      listeners: [
        {
          port: 4444,
          bytes: 58,
          hex: '42 45 41 43 4f 4e 7c 68 6f 73 74 3d 57 49 4e 31  |BEACON|host=WIN1|\n30 2d 4c 41 42 7c 75 73 65 72 3d 41 6e 61 6c 79  |0-LAB|user=Analy|\n73 74 7c 61 72 63 68 3d 78 36 34 7c 76 65 72 3d  |st|arch=x64|ver=|\n31 2e 34 0a                                      |1.4.|',
          text: 'BEACON|host=WIN10-LAB|user=Analyst|arch=x64|ver=1.4\n'
        },
        {
          port: 8088,
          bytes: 0,
          hex: '',
          text: ''
        }
      ],
      captures: [
        {
          file: 'invoice_loader_x64_20261228_1721.pcap',
          size: 482304,
          modified: new Date(now - 60000).toISOString()
        },
        {
          file: 'macro_dropper_20261227_2145.pcap',
          size: 2841290,
          modified: new Date(now - 72000000).toISOString()
        },
        {
          file: 'baseline_idle_20261226_1000.pcap',
          size: 19456,
          modified: new Date(now - 190000000).toISOString()
        }
      ],
      iocs: {
        domains: [
          'update-check.example.com',
          'Update-Check.Example.COM',
          'telemetry.example.org',
          'c2-panel.example.net'
        ],
        ips: [
          '198.51.100.42',
          '203.0.113.17',
          '198.51.100.42'
        ],
        urls: [
          'http://update-check.example.com/api/v1/cfg?host=WIN10',
          'http://c2-panel.example.net/gate.php?id=<script>alert(1)</script>',
          'https://cdn-stage.example.org/payload.bin'
        ]
      }
    };
  }

  function mockAdvanceSimulation() {
    if (!mockStore || !mockStore.running) return;
    mockStore.pollCount += 1;
    if (mockStore.pollCount % 3 !== 0) return;

    mockStore.redirect_packets += (mockStore.pollCount % 5) + 1;
    var nextId = mockStore.lastEventId + 1;
    mockStore.lastEventId = nextId;
    var nowIso = new Date().toISOString();
    var templates = [
      {
        type: 'dns',
        src: '192.168.56.101',
        summary: 'A beacon-' + (nextId % 9) + '.example.net -> 192.168.56.1',
        detail: { name: 'beacon-' + (nextId % 9) + '.example.net', qtype: 'A', answer: '192.168.56.1' }
      },
      {
        type: 'http',
        src: '192.168.56.101',
        summary: 'GET http://c2-panel.example.net/poll?seq=' + nextId,
        detail: {
          method: 'GET',
          url: 'http://c2-panel.example.net/poll?seq=' + nextId,
          user_agent: 'Mozilla/5.0 (compatible; LabAgent/1.0)'
        }
      },
      {
        type: 'conn',
        src: '192.168.56.101',
        summary: 'TCP 198.51.100.88:443',
        detail: { proto: 'TCP', dst_ip: '198.51.100.88', dst_port: 443 }
      }
    ];
    var pick = templates[nextId % templates.length];
    mockStore.events.push({
      id: nextId,
      time: nowIso,
      type: pick.type,
      src: pick.src,
      summary: pick.summary,
      detail: pick.detail
    });
    if (mockStore.events.length > 500) {
      mockStore.events.splice(0, mockStore.events.length - 500);
    }
    if (pick.type === 'dns' && mockStore.iocs.domains.indexOf(pick.detail.name) === -1) {
      mockStore.iocs.domains.push(pick.detail.name);
    }
    if (pick.type === 'http' && mockStore.iocs.urls.indexOf(pick.detail.url) === -1) {
      mockStore.iocs.urls.push(pick.detail.url);
    }
    if (pick.type === 'conn' && mockStore.iocs.ips.indexOf(pick.detail.dst_ip) === -1) {
      mockStore.iocs.ips.push(pick.detail.dst_ip);
    }
  }

  function mockError(status, msg) {
    var err = new Error(msg);
    err.status = status;
    return err;
  }

  function mockHandleRequest(path, method, body, headers) {
    if (!mockStore) mockStore = createMockStore();

    if ((method === 'POST' || method === 'PUT' || method === 'DELETE') && headers['X-Lab'] !== '1') {
      return Promise.reject(mockError(403, 'Missing X-Lab header'));
    }

    return new Promise(function (resolve, reject) {
      window.setTimeout(function () {
        try {
          if (method === 'GET' && path === '/api/status') {
            mockAdvanceSimulation();
            resolve({
              running: mockStore.running,
              isolated: mockStore.isolated,
              sample: mockStore.sample,
              started_at: mockStore.started_at,
              interface: mockStore.interface,
              ip: mockStore.ip,
              redirect_packets: mockStore.redirect_packets,
              services: Object.assign({}, mockStore.services)
            });
            return;
          }

          if (method === 'POST' && path === '/api/session/start') {
            var name = body && typeof body.name === 'string' ? body.name : '';
            if (!SAMPLE_NAME_RE.test(name)) {
              reject(mockError(400, 'Invalid sample name; allowed: A-Z a-z 0-9 . _ -'));
              return;
            }
            if (mockStore.running) {
              reject(mockError(409, 'Session is already running'));
              return;
            }
            mockStore.running = true;
            mockStore.sample = name;
            mockStore.started_at = new Date().toISOString();
            mockStore.services = {
              dnsmasq: 'active',
              inetsim: mockStore.failSimulated ? 'failed' : 'active',
              capture: 'active'
            };
            resolve({ ok: true });
            return;
          }

          if (method === 'POST' && path === '/api/session/stop') {
            mockStore.running = false;
            mockStore.sample = null;
            mockStore.started_at = null;
            mockStore.services = {
              dnsmasq: 'inactive',
              inetsim: mockStore.failSimulated ? 'failed' : 'inactive',
              capture: 'inactive'
            };
            resolve({ ok: true });
            return;
          }

          if (method === 'GET' && path.indexOf('/api/events?') === 0) {
            var q = new URLSearchParams(path.slice('/api/events?'.length));
            var after = Number(q.get('after') || '0');
            if (!Number.isFinite(after) || after < 0) after = 0;
            var matched = mockStore.events.filter(function (ev) { return ev.id > after; });
            resolve({ last_id: mockStore.lastEventId, events: matched.map(cloneObj) });
            return;
          }

          if (method === 'GET' && path === '/api/dns/rules') {
            resolve({ rules: mockStore.dnsRules.map(cloneObj) });
            return;
          }

          if (method === 'PUT' && path === '/api/dns/rules') {
            if (!body || !Array.isArray(body.rules)) {
              reject(mockError(400, 'Invalid rules payload'));
              return;
            }
            for (var i = 0; i < body.rules.length; i++) {
              var r = body.rules[i];
              if (!r || typeof r.domain !== 'string' || !isValidDomain(r.domain)) {
                reject(mockError(400, 'Invalid domain in DNS rules'));
                return;
              }
              if (r.action !== 'nxdomain' && r.action !== 'ip') {
                reject(mockError(400, 'Invalid action in DNS rules'));
                return;
              }
              if (r.action === 'ip' && (typeof r.ip !== 'string' || !isValidIP(r.ip))) {
                reject(mockError(400, 'Invalid IP in DNS rules'));
                return;
              }
            }
            mockStore.dnsRules = body.rules.map(function (r) {
              return { domain: r.domain.toLowerCase(), action: r.action, ip: r.action === 'ip' ? r.ip : null };
            });
            resolve({ rules: mockStore.dnsRules.map(cloneObj) });
            return;
          }

          if (method === 'GET' && path === '/api/listeners') {
            resolve({ listeners: mockStore.listeners.map(cloneObj) });
            return;
          }

          if (method === 'POST' && path === '/api/listeners') {
            var port = body && Number(body.port);
            if (!Number.isInteger(port) || port < 1 || port > 65535) {
              reject(mockError(400, 'Port must be an integer between 1 and 65535'));
              return;
            }
            var exists = mockStore.listeners.some(function (l) { return l.port === port; });
            if (exists) {
              reject(mockError(409, 'Listener already open on port ' + port));
              return;
            }
            mockStore.listeners.push({ port: port, bytes: 0, hex: '', text: '' });
            mockStore.listeners.sort(function (a, b) { return a.port - b.port; });
            resolve({ ok: true, port: port });
            return;
          }

          if (method === 'DELETE' && path.indexOf('/api/listeners/') === 0) {
            var delPort = Number(path.slice('/api/listeners/'.length));
            var idx = mockStore.listeners.findIndex(function (l) { return l.port === delPort; });
            if (idx === -1) {
              reject(mockError(404, 'Listener not found'));
              return;
            }
            mockStore.listeners.splice(idx, 1);
            resolve({ ok: true });
            return;
          }

          if (method === 'GET' && path === '/api/captures') {
            resolve({ captures: mockStore.captures.map(cloneObj) });
            return;
          }

          if (method === 'GET' && path === '/api/iocs') {
            resolve({
              domains: mockStore.iocs.domains.slice(),
              ips: mockStore.iocs.ips.slice(),
              urls: mockStore.iocs.urls.slice()
            });
            return;
          }

          reject(mockError(404, 'Mock endpoint not implemented: ' + method + ' ' + path));
        } catch (ex) {
          reject(mockError(500, ex && ex.message ? ex.message : 'Mock internal error'));
        }
      }, 90);
    });
  }

  /* ---------------- Cached DOM Refs ---------------- */
  var el = {};

  function cacheElements() {
    var ids = [
      'main-nav', 'nav-dot-session', 'nav-badge-live', 'nav-badge-dns',
      'nav-badge-listeners', 'nav-badge-captures', 'nav-badge-iocs',
      'mock-indicator', 'poll-state-text', 'sidebar-iface', 'sidebar-ip', 'sidebar-updated',
      'view-title', 'view-subtitle', 'topbar-isolation', 'topbar-isolation-text',
      'topbar-session-dot', 'topbar-session-sample', 'topbar-session-time',
      'global-refresh-btn', 'global-isolation-warning',
      // Session
      'session-error', 'session-loading', 'session-body',
      'session-isolation-panel', 'session-isolation-title', 'session-isolation-desc',
      'mock-toggle-isolation-btn', 'mock-toggle-fail-btn',
      'metric-state', 'metric-sample', 'metric-elapsed', 'metric-started',
      'metric-redirects', 'metric-iface', 'metric-ip', 'control-state-pill',
      'session-start-form', 'sample-name-input', 'session-start-btn', 'sample-name-error',
      'session-active-panel', 'active-sample-name', 'active-started-at',
      'session-stop-btn', 'jump-live-btn', 'services-list',
      // Live
      'live-error', 'live-type-filters', 'count-all', 'count-dns', 'count-http', 'count-conn',
      'live-search-input', 'live-pause-btn', 'live-pause-icon', 'live-play-icon', 'live-pause-label',
      'live-copy-btn', 'live-clear-btn', 'live-paused-banner', 'live-pending-count',
      'live-resume-inline-btn', 'live-summary-text', 'live-last-id', 'live-loading',
      'live-tbody', 'live-empty', 'live-detail-drawer', 'drawer-event-id',
      'drawer-copy-btn', 'drawer-close-btn', 'drawer-fields', 'drawer-raw-json',
      // DNS
      'dns-error', 'dns-add-form', 'dns-domain-input', 'dns-action-select', 'dns-ip-input',
      'dns-add-btn', 'dns-form-error', 'dns-dirty-pill', 'dns-reload-btn', 'dns-revert-btn',
      'dns-save-btn', 'dns-loading', 'dns-tbody', 'dns-empty',
      // Listeners
      'listeners-error', 'listeners-auto-refresh', 'listeners-refresh-btn',
      'listener-add-form', 'listener-port-input', 'listener-open-btn', 'listener-form-error',
      'listeners-count', 'listeners-loading', 'listeners-list', 'listeners-empty',
      'listener-selected-port', 'copy-listener-hex-btn', 'copy-listener-text-btn',
      'listener-payload-empty', 'listener-payload-panes', 'listener-payload-bytes',
      'listener-hex-box', 'listener-text-box',
      // Captures
      'captures-error', 'captures-search-input', 'captures-sort-select',
      'captures-refresh-btn', 'captures-loading', 'captures-tbody', 'captures-empty',
      // IOCs
      'iocs-error', 'iocs-search-input', 'iocs-defang-view-toggle',
      'iocs-preview-md-btn', 'iocs-copy-md-btn', 'iocs-refresh-btn',
      'iocs-loading', 'iocs-body', 'ioc-count-domains', 'ioc-count-ips', 'ioc-count-urls',
      'copy-iocs-domains-btn', 'copy-iocs-ips-btn', 'copy-iocs-urls-btn',
      'ioc-list-domains', 'ioc-empty-domains',
      'ioc-list-ips', 'ioc-empty-ips',
      'ioc-list-urls', 'ioc-empty-urls',
      'ioc-md-preview-card', 'ioc-md-preview-close-btn', 'ioc-md-preview-box',
      // Modal & Toast
      'confirm-stop-modal', 'confirm-stop-sample', 'confirm-stop-cancel-btn',
      'confirm-stop-ok-btn', 'toast-host'
    ];
    for (var i = 0; i < ids.length; i++) {
      el[ids[i]] = document.getElementById(ids[i]);
    }
  }

  /* ---------------- Safe Helpers ---------------- */
  function cloneObj(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function clearNode(node) {
    if (!node) return;
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function makeEl(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function setHidden(node, hidden) {
    if (!node) return;
    node.classList.toggle('is-hidden', Boolean(hidden));
  }

  function setErrorBanner(node, message) {
    if (!node) return;
    if (!message) {
      node.textContent = '';
      setHidden(node, true);
    } else {
      node.textContent = safeText(message);
      setHidden(node, false);
    }
  }

  /* Escape control characters and Unicode bidi overrides so attacker data
   * cannot spoof RTL/LTR layout or inject terminal escape sequences. */
  function safeText(value) {
    if (value === null || value === undefined) return '';
    return String(value).replace(/[\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, function (ch) {
      var code = ch.charCodeAt(0);
      if (code < 0x100) {
        return '\\x' + code.toString(16).padStart(2, '0');
      }
      return '\\u' + code.toString(16).padStart(4, '0');
    });
  }

  /* Preserve newlines and tabs for listener text payload, escape everything else dangerous. */
  function safeMultilineText(value) {
    if (value === null || value === undefined) return '';
    return String(value).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, function (ch) {
      var code = ch.charCodeAt(0);
      if (code < 0x100) {
        return '\\x' + code.toString(16).padStart(2, '0');
      }
      return '\\u' + code.toString(16).padStart(4, '0');
    });
  }

  function formatTimeShort(iso) {
    if (!iso) return '—';
    var d = new Date(iso);
    if (Number.isNaN(d.getTime())) return safeText(iso);
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function formatDateTime(iso) {
    if (!iso) return '—';
    var d = new Date(iso);
    if (Number.isNaN(d.getTime())) return safeText(iso);
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) +
      ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function pad2(n) {
    return n < 10 ? '0' + n : String(n);
  }

  function formatElapsed(startedIso) {
    if (!startedIso) return '00:00:00';
    var start = new Date(startedIso).getTime();
    if (Number.isNaN(start)) return '00:00:00';
    var sec = Math.max(0, Math.floor((Date.now() - start) / 1000));
    var h = Math.floor(sec / 3600);
    var m = Math.floor((sec % 3600) / 60);
    var s = sec % 60;
    return pad2(h) + ':' + pad2(m) + ':' + pad2(s);
  }

  function formatBytes(bytes) {
    var n = Number(bytes);
    if (!Number.isFinite(n) || n < 0) return '—';
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(2) + ' MB';
    return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
  }

  function isValidIPv4(ip) {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return false;
    var parts = ip.split('.');
    for (var i = 0; i < parts.length; i++) {
      var n = Number(parts[i]);
      if (n < 0 || n > 255) return false;
    }
    return true;
  }

  function isValidIPv6(ip) {
    if (typeof ip !== 'string' || ip.indexOf(':') === -1) return false;
    if (!/^[0-9a-fA-F:.]+$/.test(ip)) return false;
    var halves = ip.split('::');
    if (halves.length > 2) return false;
    var left = halves[0] ? halves[0].split(':') : [];
    var right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    var checkGroups = function (groups, allowTrailingIpv4) {
      for (var i = 0; i < groups.length; i++) {
        var g = groups[i];
        if (allowTrailingIpv4 && i === groups.length - 1 && g.indexOf('.') !== -1) {
          if (!isValidIPv4(g)) return false;
        } else if (!/^[0-9a-fA-F]{1,4}$/.test(g)) {
          return false;
        }
      }
      return true;
    };
    if (!checkGroups(left, halves.length === 1)) return false;
    if (!checkGroups(right, true)) return false;
    var countGroups = function (groups) {
      if (groups.length && groups[groups.length - 1].indexOf('.') !== -1) {
        return groups.length + 1;
      }
      return groups.length;
    };
    var total = countGroups(left) + countGroups(right);
    return halves.length === 2 ? total < 8 : total === 8;
  }

  function isValidIP(ip) {
    return isValidIPv4(ip) || isValidIPv6(ip);
  }

  function isValidDomain(domain) {
    if (typeof domain !== 'string') return false;
    var d = domain.trim().toLowerCase();
    if (!d || d.length > 253) return false;
    if (d.indexOf('://') !== -1 || d.indexOf('/') !== -1 || /\s/.test(d)) return false;
    if (d.indexOf('..') !== -1 || d.charAt(0) === '.' || d.charAt(d.length - 1) === '.') return false;
    var labels = d.split('.');
    for (var i = 0; i < labels.length; i++) {
      var lbl = labels[i];
      if (!lbl || lbl.length > 63) return false;
      if (i === 0 && lbl === '*') continue;
      if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(lbl)) return false;
    }
    return true;
  }

  function isSafeCaptureFile(file) {
    if (typeof file !== 'string' || !file) return false;
    if (file === '.' || file === '..') return false;
    if (file.indexOf('/') !== -1 || file.indexOf('\\') !== -1 || file.indexOf('\0') !== -1) return false;
    if (/^\s|\s$/.test(file)) return false;
    return true;
  }

  /* ---------------- Defanging & Markdown Export ---------------- */
  function defangDots(str) {
    return String(str).replace(/\[\.\]|\./g, '[.]');
  }

  function defangDomain(domain) {
    return defangDots(String(domain).trim());
  }

  function defangIP(ip) {
    return defangDots(String(ip).trim());
  }

  function defangURL(url) {
    var raw = String(url).trim();
    var m = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(.*)$/);
    if (m) {
      var scheme = m[1].toLowerCase();
      var rest = m[2];
      var defScheme = scheme;
      var sep = '://';
      if (scheme === 'http') defScheme = 'hxxp';
      else if (scheme === 'https') defScheme = 'hxxps';
      else if (scheme === 'ftp') defScheme = 'fxp';
      else if (scheme === 'ws') defScheme = 'wxxs';
      else if (scheme === 'wss') defScheme = 'wxxps';
      else sep = '[://]';

      var splitIdx = rest.search(/[/?#]/);
      if (splitIdx === -1) {
        return defScheme + sep + defangDots(rest);
      }
      var authority = rest.slice(0, splitIdx);
      var suffix = rest.slice(splitIdx);
      return defScheme + sep + defangDots(authority) + suffix;
    }
    var slashIdx = raw.search(/[/?#]/);
    if (slashIdx === -1) return defangDots(raw);
    return defangDots(raw.slice(0, slashIdx)) + raw.slice(slashIdx);
  }

  function escapeMarkdownCell(text) {
    return safeText(text)
      .replace(/[\r\n\t]+/g, ' ')
      .replace(/\|/g, '\\|')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  function buildIocsMarkdownTable(iocs) {
    var lines = ['| Type | Value |', '| --- | --- |'];
    var i;
    for (i = 0; i < iocs.domains.length; i++) {
      lines.push('| Domain | ' + escapeMarkdownCell(defangDomain(iocs.domains[i])) + ' |');
    }
    for (i = 0; i < iocs.ips.length; i++) {
      lines.push('| IP | ' + escapeMarkdownCell(defangIP(iocs.ips[i])) + ' |');
    }
    for (i = 0; i < iocs.urls.length; i++) {
      lines.push('| URL | ' + escapeMarkdownCell(defangURL(iocs.urls[i])) + ' |');
    }
    if (lines.length === 2) {
      lines.push('| — | لا توجد مؤشرات |');
    }
    return lines.join('\n');
  }

  /* ---------------- Clipboard & Toasts ---------------- */
  function copyText(text, successMsg) {
    var value = String(text);
    if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(value).then(function () {
        showToast(successMsg || 'تم النسخ إلى الحافظة', 'ok');
      }).catch(function () {
        fallbackCopy(value, successMsg);
      });
    }
    fallbackCopy(value, successMsg);
    return Promise.resolve();
  }

  function fallbackCopy(value, successMsg) {
    var ta = document.createElement('textarea');
    ta.value = value;
    ta.setAttribute('readonly', 'readonly');
    ta.className = 'sr-only';
    document.body.appendChild(ta);
    ta.select();
    try {
      var ok = document.execCommand('copy');
      if (ok) {
        showToast(successMsg || 'تم النسخ إلى الحافظة', 'ok');
      } else {
        showToast('تعذّر النسخ تلقائياً. يرجى النسخ يدوياً.', 'error');
      }
    } catch (_e) {
      showToast('تعذّر النسخ إلى الحافظة.', 'error');
    } finally {
      document.body.removeChild(ta);
    }
  }

  function showToast(message, kind) {
    var t = makeEl('div', 'toast' + (kind ? ' is-' + kind : ''), safeText(message));
    el['toast-host'].appendChild(t);
    window.setTimeout(function () {
      if (t.parentNode) t.parentNode.removeChild(t);
    }, 3200);
  }

  /* ---------------- API Client ---------------- */
  function apiFetch(path, options) {
    var opts = options || {};
    var method = (opts.method || 'GET').toUpperCase();
    var headers = { Accept: 'application/json' };
    var hasBody = opts.body !== undefined;

    if (method === 'POST' || method === 'PUT' || method === 'DELETE') {
      headers['X-Lab'] = '1';
    }
    if (hasBody) {
      headers['Content-Type'] = 'application/json';
    }

    if (IS_MOCK) {
      return mockHandleRequest(path, method, opts.body, headers);
    }

    var controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timerId = controller
      ? window.setTimeout(function () { controller.abort(); }, REQUEST_TIMEOUT_MS)
      : null;

    var fetchOpts = {
      method: method,
      headers: headers,
      credentials: 'same-origin'
    };
    if (hasBody) {
      fetchOpts.body = JSON.stringify(opts.body);
    }
    if (controller) {
      fetchOpts.signal = controller.signal;
    }

    return window.fetch(path, fetchOpts).then(function (res) {
      if (timerId !== null) window.clearTimeout(timerId);
      return res.text().then(function (raw) {
        var data = null;
        if (raw) {
          try {
            data = JSON.parse(raw);
          } catch (_e) {
            data = null;
          }
        }
        if (!res.ok) {
          var errMsg = (data && typeof data.error === 'string' && data.error)
            ? data.error
            : 'خطأ من الخادم (HTTP ' + res.status + ')';
          var err = new Error(errMsg);
          err.status = res.status;
          throw err;
        }
        return data !== null ? data : {};
      });
    }, function (err) {
      if (timerId !== null) window.clearTimeout(timerId);
      if (err && err.name === 'AbortError') {
        throw new Error('انتهت مهلة الاتصال بالخادم المحلي');
      }
      throw new Error(err && err.message ? err.message : 'تعذّر الاتصال بالخادم المحلي');
    });
  }

  /* ---------------- Navigation ---------------- */
  function switchView(viewName) {
    if (!VIEW_META[viewName]) return;
    state.activeView = viewName;

    var buttons = el['main-nav'].querySelectorAll('.nav-item');
    for (var i = 0; i < buttons.length; i++) {
      var btn = buttons[i];
      var isCurrent = btn.getAttribute('data-view') === viewName;
      btn.classList.toggle('is-active', isCurrent);
      if (isCurrent) {
        btn.setAttribute('aria-current', 'page');
      } else {
        btn.removeAttribute('aria-current');
      }
    }

    var keys = Object.keys(VIEW_META);
    for (var j = 0; j < keys.length; j++) {
      var section = document.getElementById('view-' + keys[j]);
      if (section) section.classList.toggle('is-active', keys[j] === viewName);
    }

    el['view-title'].textContent = VIEW_META[viewName].title;
    el['view-subtitle'].textContent = VIEW_META[viewName].subtitle;

    // Lazy load data on first visit
    if (viewName === 'live' && state.liveRenderDirty) {
      renderLiveTable();
    } else if (viewName === 'dns' && !state.dnsLoaded && !state.dnsLoading) {
      loadDnsRules();
    } else if (viewName === 'listeners') {
      if (!state.listenersLoaded && !state.listenersLoading) {
        loadListeners(false);
      }
      scheduleListenersPoll();
    } else if (viewName === 'captures' && !state.capturesLoaded && !state.capturesLoading) {
      loadCaptures();
    } else if (viewName === 'iocs' && !state.iocsLoaded && !state.iocsLoading) {
      loadIocs();
    }

    if (viewName !== 'listeners') {
      clearListenersPoll();
    }
  }

  /* ---------------- Polling ---------------- */
  function startPolling() {
    clearPolling();
    runPollCycle();
  }

  function clearPolling() {
    if (state.pollTimerId !== null) {
      window.clearTimeout(state.pollTimerId);
      state.pollTimerId = null;
    }
  }

  function scheduleNextPoll() {
    clearPolling();
    if (document.hidden) return;
    state.pollTimerId = window.setTimeout(runPollCycle, POLL_MS);
  }

  function runPollCycle() {
    if (state.pollInFlight || document.hidden) return;
    state.pollInFlight = true;

    if (!state.statusLoaded) {
      setHidden(el['session-loading'], false);
      setHidden(el['session-body'], true);
    }
    if (!state.eventsLoaded) {
      setHidden(el['live-loading'], false);
    }

    var afterId = state.lastEventId;
    var pStatus = apiFetch('/api/status').then(function (data) {
      state.status = data;
      state.statusLoaded = true;
      state.statusError = null;
      state.lastUpdatedAt = new Date();
      return true;
    }, function (err) {
      state.statusError = err.message;
      return false;
    });

    var pEvents = apiFetch('/api/events?after=' + encodeURIComponent(String(afterId))).then(function (data) {
      ingestEvents(data);
      state.eventsLoaded = true;
      state.eventsError = null;
      return true;
    }, function (err) {
      state.eventsError = err.message;
      return false;
    });

    Promise.all([pStatus, pEvents]).then(function (results) {
      state.pollInFlight = false;
      var okStatus = results[0];
      var okEvents = results[1];
      if (okStatus || okEvents) {
        state.pollConsecutiveErrors = 0;
      } else {
        state.pollConsecutiveErrors += 1;
      }
      renderChrome();
      renderSession();
      renderLiveStatusAndTable();
      scheduleNextPoll();
    });
  }

  function syncElapsedTimer() {
    var shouldTick = Boolean(state.status && state.status.running && state.status.started_at && !document.hidden);
    if (shouldTick && state.elapsedTimerId === null) {
      state.elapsedTimerId = window.setInterval(updateElapsedDisplays, 1000);
    } else if (!shouldTick && state.elapsedTimerId !== null) {
      window.clearInterval(state.elapsedTimerId);
      state.elapsedTimerId = null;
    }
  }

  function updateElapsedDisplays() {
    if (state.status && state.status.running && state.status.started_at) {
      var text = formatElapsed(state.status.started_at);
      el['metric-elapsed'].textContent = text;
      el['topbar-session-time'].textContent = text;
    } else {
      el['metric-elapsed'].textContent = '00:00:00';
      el['topbar-session-time'].textContent = 'متوقفة';
    }
  }

  function clearListenersPoll() {
    if (state.listenersTimerId !== null) {
      window.clearTimeout(state.listenersTimerId);
      state.listenersTimerId = null;
    }
  }

  function scheduleListenersPoll() {
    clearListenersPoll();
    if (document.hidden || state.activeView !== 'listeners' || !el['listeners-auto-refresh'].checked) {
      return;
    }
    state.listenersTimerId = window.setTimeout(function () {
      if (document.hidden || state.activeView !== 'listeners' || !el['listeners-auto-refresh'].checked) {
        return;
      }
      loadListeners(true).then(function () {
        scheduleListenersPoll();
      });
    }, LISTENERS_POLL_MS);
  }

  /* ---------------- Global Chrome Rendering ---------------- */
  function renderChrome() {
    // Poll state text
    var pollEl = el['poll-state-text'];
    pollEl.classList.remove('is-ok', 'is-error');
    if (state.statusError && state.eventsError) {
      pollEl.textContent = 'انقطع الاتصال';
      pollEl.classList.add('is-error');
    } else if (state.statusError || state.eventsError) {
      pollEl.textContent = 'خطأ جزئي';
      pollEl.classList.add('is-error');
    } else if (state.statusLoaded) {
      pollEl.textContent = 'متصل (2ث)';
      pollEl.classList.add('is-ok');
    } else {
      pollEl.textContent = 'جارٍ الاتصال...';
    }

    if (state.lastUpdatedAt) {
      el['sidebar-updated'].textContent = formatTimeShort(state.lastUpdatedAt.toISOString());
    }

    var s = state.status;
    el['sidebar-iface'].textContent = s && s.interface ? safeText(s.interface) : '—';
    el['sidebar-ip'].textContent = s && s.ip ? safeText(s.ip) : '—';

    // Topbar isolation badge + persistent warning banner
    var badge = el['topbar-isolation'];
    badge.classList.remove('is-isolated', 'is-exposed', 'is-unknown');
    if (s && s.isolated === true) {
      badge.classList.add('is-isolated');
      el['topbar-isolation-text'].textContent = 'معزول';
      setHidden(el['global-isolation-warning'], true);
    } else if (s && s.isolated === false) {
      badge.classList.add('is-exposed');
      el['topbar-isolation-text'].textContent = 'تحذير: غير معزول';
      setHidden(el['global-isolation-warning'], false);
    } else {
      badge.classList.add('is-unknown');
      el['topbar-isolation-text'].textContent = 'حالة العزل: غير معروفة';
      setHidden(el['global-isolation-warning'], true);
    }

    // Session chip & sidebar running dot
    var running = Boolean(s && s.running);
    el['topbar-session-dot'].classList.toggle('is-running', running);
    el['topbar-session-dot'].classList.toggle('is-idle', !running);
    setHidden(el['nav-dot-session'], !running);
    el['topbar-session-sample'].textContent = running && s.sample ? safeText(s.sample) : '—';
    updateElapsedDisplays();
    syncElapsedTimer();

    el['nav-badge-live'].textContent = String(state.events.length);
  }

  /* ---------------- 1. Session Screen ---------------- */
  function renderSession() {
    setHidden(el['session-loading'], true);
    setErrorBanner(el['session-error'], state.statusError);

    if (!state.statusLoaded) {
      setHidden(el['session-body'], true);
      return;
    }
    setHidden(el['session-body'], false);

    var s = state.status || {};
    var running = Boolean(s.running);

    // Isolation panel
    var panel = el['session-isolation-panel'];
    panel.classList.remove('is-isolated', 'is-exposed', 'is-unknown');
    if (s.isolated === true) {
      panel.classList.add('is-isolated');
      el['session-isolation-title'].textContent = 'البيئة معزولة عن الإنترنت الحقيقي';
      el['session-isolation-desc'].textContent = 'جميع الاتصالات مُوجَّهة إلى الشبكة الوهمية المحلية داخل المختبر.';
    } else if (s.isolated === false) {
      panel.classList.add('is-exposed');
      el['session-isolation-title'].textContent = 'تحذير حرج: البيئة غير معزولة!';
      el['session-isolation-desc'].textContent = 'قد تتمكن العينة من الوصول إلى شبكة خارجية. أوقف الجلسة وتحقق من قواعد التوجيه والعزل فوراً.';
    } else {
      panel.classList.add('is-unknown');
      el['session-isolation-title'].textContent = 'حالة العزل غير معروفة';
      el['session-isolation-desc'].textContent = 'لم يتم التحقق من حالة العزل من الخادم.';
    }

    // Metrics
    el['metric-state'].textContent = running ? 'نشطة' : 'متوقفة';
    el['metric-sample'].textContent = running && s.sample ? safeText(s.sample) : 'no active sample';
    el['metric-started'].textContent = running && s.started_at ? formatDateTime(s.started_at) : '—';
    el['metric-redirects'].textContent = Number.isFinite(Number(s.redirect_packets))
      ? Number(s.redirect_packets).toLocaleString('en-US')
      : '0';
    el['metric-iface'].textContent = s.interface ? safeText(s.interface) : '—';
    el['metric-ip'].textContent = s.ip ? safeText(s.ip) : '—';

    // Control card toggle
    var pill = el['control-state-pill'];
    pill.classList.remove('is-ok', 'is-idle');
    pill.classList.add(running ? 'is-ok' : 'is-idle');
    pill.textContent = running ? 'تعمل الآن' : 'متوقفة';

    setHidden(el['session-start-form'], running);
    setHidden(el['session-active-panel'], !running);
    if (running) {
      el['active-sample-name'].textContent = s.sample ? safeText(s.sample) : '—';
      el['active-started-at'].textContent = s.started_at ? formatDateTime(s.started_at) : '—';
    }

    // Services list
    clearNode(el['services-list']);
    var services = s.services && typeof s.services === 'object' ? s.services : {};
    var names = Object.keys(services);
    if (names.length === 0) {
      el['services-list'].appendChild(makeEl('div', 'empty-inline', 'لا توجد بيانات خدمات متاحة.'));
      return;
    }

    for (var i = 0; i < names.length; i++) {
      var svcName = names[i];
      var svcState = String(services[svcName] || 'unknown').toLowerCase();

      var row = makeEl('div', 'service-row');
      var info = makeEl('div', 'service-info');
      info.appendChild(makeEl('span', 'service-name', SERVICE_LABELS[svcName] || safeText(svcName)));
      var idEl = makeEl('span', 'service-id mono', safeText(svcName));
      idEl.setAttribute('dir', 'ltr');
      info.appendChild(idEl);

      var badge = makeEl('span', 'pill');
      if (svcState === 'active') {
        badge.classList.add('is-ok');
        badge.textContent = 'يعمل';
      } else if (svcState === 'inactive') {
        badge.classList.add('is-idle');
        badge.textContent = 'متوقف';
      } else if (svcState === 'failed') {
        badge.classList.add('is-danger');
        badge.textContent = 'فشل';
      } else {
        badge.classList.add('is-warn');
        badge.textContent = safeText(svcState);
      }

      row.appendChild(info);
      row.appendChild(badge);
      el['services-list'].appendChild(row);
    }
  }

  function handleStartSession(ev) {
    ev.preventDefault();
    var raw = el['sample-name-input'].value.trim();
    if (!raw) {
      setErrorBanner(el['sample-name-error'], 'يرجى إدخال اسم العينة أولاً.');
      return;
    }
    if (!SAMPLE_NAME_RE.test(raw)) {
      setErrorBanner(el['sample-name-error'], 'اسم غير صالح. المسموح فقط: A-Z a-z 0-9 . _ -');
      return;
    }
    setErrorBanner(el['sample-name-error'], '');
    setErrorBanner(el['session-error'], '');
    el['session-start-btn'].disabled = true;

    apiFetch('/api/session/start', {
      method: 'POST',
      body: { name: raw }
    }).then(function () {
      el['sample-name-input'].value = '';
      showToast('تم بدء الجلسة للعينة ' + safeText(raw), 'ok');
      return refreshStatusNow();
    }).catch(function (err) {
      setErrorBanner(el['session-error'], err.message);
    }).then(function () {
      el['session-start-btn'].disabled = false;
    });
  }

  function openStopConfirmModal() {
    state.lastFocusBeforeModal = document.activeElement;
    var sample = state.status && state.status.sample ? safeText(state.status.sample) : '—';
    el['confirm-stop-sample'].textContent = sample;
    setHidden(el['confirm-stop-modal'], false);
    el['confirm-stop-cancel-btn'].focus();
  }

  function closeStopConfirmModal() {
    setHidden(el['confirm-stop-modal'], true);
    if (state.lastFocusBeforeModal && typeof state.lastFocusBeforeModal.focus === 'function') {
      state.lastFocusBeforeModal.focus();
    }
  }

  function confirmStopSession() {
    el['confirm-stop-ok-btn'].disabled = true;
    el['session-stop-btn'].disabled = true;
    setErrorBanner(el['session-error'], '');

    apiFetch('/api/session/stop', {
      method: 'POST'
    }).then(function () {
      closeStopConfirmModal();
      showToast('تم إيقاف الجلسة بنجاح.', 'ok');
      return refreshStatusNow();
    }).catch(function (err) {
      closeStopConfirmModal();
      setErrorBanner(el['session-error'], err.message);
    }).then(function () {
      el['confirm-stop-ok-btn'].disabled = false;
      el['session-stop-btn'].disabled = false;
    });
  }

  function refreshStatusNow() {
    return apiFetch('/api/status').then(function (data) {
      state.status = data;
      state.statusLoaded = true;
      state.statusError = null;
      state.lastUpdatedAt = new Date();
      renderChrome();
      renderSession();
    }, function (err) {
      state.statusError = err.message;
      renderChrome();
      renderSession();
    });
  }

  /* ---------------- 2. Live Events Screen ---------------- */
  function ingestEvents(payload) {
    if (!payload || typeof payload !== 'object') return;
    var serverLastId = Number(payload.last_id);
    var incoming = Array.isArray(payload.events) ? payload.events : [];

    // Handle backend restart where last_id drops back below client cursor
    if (Number.isFinite(serverLastId) && serverLastId < state.lastEventId) {
      state.lastEventId = 0;
      state.liveRenderDirty = true;
    }

    var added = 0;
    for (var i = 0; i < incoming.length; i++) {
      var ev = incoming[i];
      if (!ev || typeof ev !== 'object') continue;
      var id = Number(ev.id);
      if (Number.isFinite(id)) {
        if (state.eventIds.has(id)) continue;
        state.eventIds.add(id);
        if (id > state.lastEventId) state.lastEventId = id;
      }
      state.events.push(ev);
      added += 1;
    }

    if (Number.isFinite(serverLastId) && serverLastId > state.lastEventId) {
      state.lastEventId = serverLastId;
    }

    if (state.events.length > MAX_EVENTS) {
      var overflow = state.events.length - MAX_EVENTS;
      var dropped = state.events.splice(0, overflow);
      for (var d = 0; d < dropped.length; d++) {
        var did = Number(dropped[d].id);
        if (Number.isFinite(did)) state.eventIds.delete(did);
      }
      if (state.selectedEventId !== null && !state.eventIds.has(state.selectedEventId)) {
        state.selectedEventId = null;
        setHidden(el['live-detail-drawer'], true);
      }
    }

    if (added > 0) {
      if (state.livePaused) {
        state.livePendingCount += added;
      } else {
        state.liveRenderDirty = true;
      }
    }
  }

  function renderLiveStatusAndTable() {
    setHidden(el['live-loading'], true);
    setErrorBanner(el['live-error'], state.eventsError);
    el['live-last-id'].textContent = 'last_id: ' + state.lastEventId;

    // Counts always reflect the buffered events
    var counts = { all: state.events.length, dns: 0, http: 0, conn: 0 };
    for (var i = 0; i < state.events.length; i++) {
      var t = String(state.events[i].type || '').toLowerCase();
      if (t === 'dns') counts.dns += 1;
      else if (t === 'http') counts.http += 1;
      else if (t === 'conn') counts.conn += 1;
    }
    el['count-all'].textContent = String(counts.all);
    el['count-dns'].textContent = String(counts.dns);
    el['count-http'].textContent = String(counts.http);
    el['count-conn'].textContent = String(counts.conn);

    // Paused banner
    setHidden(el['live-paused-banner'], !state.livePaused);
    el['live-pending-count'].textContent = String(state.livePendingCount);

    if (state.activeView === 'live' && state.liveRenderDirty && !state.livePaused) {
      renderLiveTable();
    }
  }

  function getFilteredEvents() {
    var filterType = state.liveFilterType;
    var q = state.liveSearch.trim().toLowerCase();
    var out = [];

    // Iterate newest first
    for (var i = state.events.length - 1; i >= 0; i--) {
      var ev = state.events[i];
      var evType = String(ev.type || '').toLowerCase();
      if (filterType !== 'all' && evType !== filterType) continue;

      if (q) {
        var hay = [
          ev.id,
          ev.type,
          ev.src,
          ev.summary,
          ev.detail ? JSON.stringify(ev.detail) : ''
        ].join(' ').toLowerCase();
        if (hay.indexOf(q) === -1) continue;
      }
      out.push(ev);
    }
    return out;
  }

  function formatEventDetailLines(ev) {
    var type = String(ev.type || '').toLowerCase();
    var d = ev.detail && typeof ev.detail === 'object' ? ev.detail : {};
    var main = '';
    var sub = '';

    if (type === 'dns') {
      var qtype = d.qtype ? safeText(d.qtype) : 'DNS';
      var name = d.name ? safeText(d.name) : safeText(ev.summary);
      var ans = d.answer ? safeText(d.answer) : '';
      main = qtype + ' ' + name + (ans ? ' -> ' + ans : '');
    } else if (type === 'http') {
      var method = d.method ? safeText(d.method) : '';
      var url = d.url ? safeText(d.url) : safeText(ev.summary);
      main = (method ? method + ' ' : '') + url;
      if (d.user_agent) sub = 'UA: ' + safeText(d.user_agent);
    } else if (type === 'conn') {
      var proto = d.proto ? safeText(d.proto) : '';
      var dst = d.dst_ip ? safeText(d.dst_ip) : '';
      var port = d.dst_port !== undefined && d.dst_port !== null ? ':' + safeText(d.dst_port) : '';
      main = (proto ? proto + ' ' : '') + (dst ? dst + port : safeText(ev.summary));
    } else {
      main = safeText(ev.summary || '');
    }
    return { main: main || safeText(ev.summary || '—'), sub: sub };
  }

  function formatEventPlainLine(ev) {
    var lines = formatEventDetailLines(ev);
    return '[' + formatTimeShort(ev.time) + '] #' + safeText(ev.id) + ' ' +
      safeText(String(ev.type || '').toUpperCase()) + ' src=' + safeText(ev.src || '—') +
      ' ' + lines.main + (lines.sub ? ' | ' + lines.sub : '');
  }

  function renderLiveTable() {
    state.liveRenderDirty = false;
    var filtered = getFilteredEvents();
    var visible = filtered.slice(0, MAX_VISIBLE_ROWS);
    state.liveRenderedCount = visible.length;

    clearNode(el['live-tbody']);
    if (visible.length === 0) {
      setHidden(el['live-empty'], false);
      el['live-empty'].textContent = state.events.length === 0
        ? (state.status && state.status.running ? 'في انتظار الأحداث الجديدة من العينة...' : 'لا توجد أحداث مسجلة حالياً.')
        : 'لا توجد أحداث تطابق معايير التصفية الحالية.';
      el['live-summary-text'].textContent = 'الأحدث أولاً · نص خام غير قابل للنقر';
      return;
    }

    setHidden(el['live-empty'], true);
    if (filtered.length > visible.length) {
      el['live-summary-text'].textContent =
        'عرض أحدث ' + visible.length + ' من أصل ' + filtered.length + ' حدث مطابق · نص خام غير قابل للنقر';
    } else {
      el['live-summary-text'].textContent =
        'عرض ' + visible.length + ' حدث · الأحدث أولاً · نص خام غير قابل للنقر';
    }

    var frag = document.createDocumentFragment();
    for (var i = 0; i < visible.length; i++) {
      var ev = visible[i];
      var evId = Number(ev.id);
      var evType = String(ev.type || '').toLowerCase();

      var tr = document.createElement('tr');
      if (state.selectedEventId !== null && evId === state.selectedEventId) {
        tr.className = 'is-selected';
      }

      var tdId = makeEl('td', 'col-id mono', safeText(ev.id));
      tdId.setAttribute('dir', 'ltr');

      var tdTime = makeEl('td', 'col-time mono', formatTimeShort(ev.time));
      tdTime.setAttribute('dir', 'ltr');
      tdTime.title = ev.time ? safeText(ev.time) : '';

      var tdType = makeEl('td', 'col-type');
      var typeClass = (evType === 'dns' || evType === 'http' || evType === 'conn') ? ' is-' + evType : '';
      var tag = makeEl('span', 'type-tag mono' + typeClass, safeText(evType || 'other'));
      tag.setAttribute('dir', 'ltr');
      tdType.appendChild(tag);

      var tdSrc = makeEl('td', 'col-src mono', safeText(ev.src || '—'));
      tdSrc.setAttribute('dir', 'ltr');

      var tdDetail = makeEl('td', 'col-detail');
      var detailWrap = makeEl('div', 'detail-line');
      var lines = formatEventDetailLines(ev);
      var mainSpan = makeEl('span', 'detail-main mono', lines.main);
      mainSpan.setAttribute('dir', 'ltr');
      detailWrap.appendChild(mainSpan);
      if (lines.sub) {
        var subSpan = makeEl('span', 'detail-sub mono', lines.sub);
        subSpan.setAttribute('dir', 'ltr');
        detailWrap.appendChild(subSpan);
      }
      tdDetail.appendChild(detailWrap);

      var tdActions = makeEl('td', 'col-actions');
      var actWrap = makeEl('div', 'row-actions');

      var btnInspect = makeEl('button', 'btn btn-xs btn-ghost', 'عرض');
      btnInspect.type = 'button';
      btnInspect.addEventListener('click', makeEventInspectorHandler(ev));

      var btnCopy = makeEl('button', 'btn btn-xs btn-ghost', 'نسخ');
      btnCopy.type = 'button';
      btnCopy.addEventListener('click', makeEventCopyHandler(ev));

      actWrap.appendChild(btnInspect);
      actWrap.appendChild(btnCopy);
      tdActions.appendChild(actWrap);

      tr.appendChild(tdId);
      tr.appendChild(tdTime);
      tr.appendChild(tdType);
      tr.appendChild(tdSrc);
      tr.appendChild(tdDetail);
      tr.appendChild(tdActions);
      frag.appendChild(tr);
    }

    el['live-tbody'].appendChild(frag);
  }

  function makeEventInspectorHandler(ev) {
    return function () {
      state.selectedEventId = Number(ev.id);
      openEventDrawer(ev);
      renderLiveTable();
    };
  }

  function makeEventCopyHandler(ev) {
    return function () {
      copyText(formatEventPlainLine(ev), 'تم نسخ الحدث #' + safeText(ev.id));
    };
  }

  function openEventDrawer(ev) {
    el['drawer-event-id'].textContent = '#' + safeText(ev.id);
    clearNode(el['drawer-fields']);

    var pairs = [
      ['time', ev.time || '—'],
      ['type', String(ev.type || '—').toUpperCase()],
      ['src', ev.src || '—'],
      ['summary', ev.summary || '—']
    ];
    if (ev.detail && typeof ev.detail === 'object') {
      var dKeys = Object.keys(ev.detail);
      for (var i = 0; i < dKeys.length; i++) {
        var k = dKeys[i];
        pairs.push(['detail.' + k, ev.detail[k] === null || ev.detail[k] === undefined ? '—' : String(ev.detail[k])]);
      }
    }

    for (var j = 0; j < pairs.length; j++) {
      var box = makeEl('div', 'drawer-field');
      var kEl = makeEl('span', 'drawer-field-key mono', safeText(pairs[j][0]));
      kEl.setAttribute('dir', 'ltr');
      var vEl = makeEl('span', 'drawer-field-val mono', safeText(pairs[j][1]));
      vEl.setAttribute('dir', 'ltr');
      box.appendChild(kEl);
      box.appendChild(vEl);
      el['drawer-fields'].appendChild(box);
    }

    el['drawer-raw-json'].textContent = safeMultilineText(JSON.stringify(ev, null, 2));
    setHidden(el['live-detail-drawer'], false);
  }

  function toggleLivePause(forceState) {
    state.livePaused = typeof forceState === 'boolean' ? forceState : !state.livePaused;
    el['live-pause-label'].textContent = state.livePaused ? 'استئناف' : 'إيقاف مؤقت';
    setHidden(el['live-pause-icon'], state.livePaused);
    setHidden(el['live-play-icon'], !state.livePaused);
    el['live-pause-btn'].classList.toggle('btn-primary', state.livePaused);
    el['live-pause-btn'].classList.toggle('btn-ghost', !state.livePaused);

    if (!state.livePaused) {
      state.livePendingCount = 0;
      state.liveRenderDirty = true;
    }
    renderLiveStatusAndTable();
  }

  /* ---------------- 3. DNS Rules Screen ---------------- */
  function loadDnsRules() {
    state.dnsLoading = true;
    setHidden(el['dns-loading'], false);
    setErrorBanner(el['dns-error'], '');

    return apiFetch('/api/dns/rules').then(function (data) {
      var list = data && Array.isArray(data.rules) ? data.rules : [];
      state.dnsServerRules = list.map(normalizeDnsRule);
      state.dnsDraftRules = state.dnsServerRules.map(cloneObj);
      state.dnsLoaded = true;
      state.dnsDirty = false;
      state.dnsEditingIndex = -1;
      state.dnsError = null;
      el['nav-badge-dns'].textContent = String(state.dnsServerRules.length);
      setHidden(el['nav-badge-dns'], state.dnsServerRules.length === 0);
    }).catch(function (err) {
      state.dnsError = err.message;
    }).then(function () {
      state.dnsLoading = false;
      setHidden(el['dns-loading'], true);
      renderDnsRules();
    });
  }

  function normalizeDnsRule(r) {
    return {
      domain: String(r && r.domain ? r.domain : '').trim().toLowerCase(),
      action: r && r.action === 'ip' ? 'ip' : 'nxdomain',
      ip: r && r.action === 'ip' && r.ip ? String(r.ip).trim() : null
    };
  }

  function renderDnsRules() {
    setErrorBanner(el['dns-error'], state.dnsError);
    setHidden(el['dns-dirty-pill'], !state.dnsDirty);
    setHidden(el['dns-revert-btn'], !state.dnsDirty);
    el['dns-save-btn'].disabled = !state.dnsDirty || state.dnsSaving;
    el['dns-save-btn'].textContent = state.dnsSaving ? 'جارٍ الحفظ...' : 'حفظ القواعد';

    clearNode(el['dns-tbody']);
    if (state.dnsDraftRules.length === 0) {
      setHidden(el['dns-empty'], !state.dnsLoaded);
      return;
    }
    setHidden(el['dns-empty'], true);

    var frag = document.createDocumentFragment();
    for (var i = 0; i < state.dnsDraftRules.length; i++) {
      frag.appendChild(buildDnsRow(state.dnsDraftRules[i], i));
    }
    el['dns-tbody'].appendChild(frag);
  }

  function buildDnsRow(rule, index) {
    var tr = document.createElement('tr');
    if (state.dnsEditingIndex === index) {
      var tdDom = document.createElement('td');
      var domInput = makeEl('input', 'input inline-edit-input mono');
      domInput.type = 'text';
      domInput.value = rule.domain;
      domInput.setAttribute('dir', 'ltr');
      domInput.setAttribute('aria-label', 'تعديل النطاق');
      tdDom.appendChild(domInput);

      var tdAct = document.createElement('td');
      var actSelect = makeEl('select', 'input inline-edit-input');
      actSelect.setAttribute('aria-label', 'تعديل الإجراء');
      var optNx = makeEl('option', '', 'غير موجود (NXDOMAIN)');
      optNx.value = 'nxdomain';
      var optIp = makeEl('option', '', 'عنوان IP مخصص');
      optIp.value = 'ip';
      actSelect.appendChild(optNx);
      actSelect.appendChild(optIp);
      actSelect.value = rule.action;
      tdAct.appendChild(actSelect);

      var tdIp = document.createElement('td');
      var ipInput = makeEl('input', 'input inline-edit-input mono');
      ipInput.type = 'text';
      ipInput.value = rule.ip || '';
      ipInput.placeholder = '192.168.56.10';
      ipInput.disabled = rule.action !== 'ip';
      ipInput.setAttribute('dir', 'ltr');
      ipInput.setAttribute('aria-label', 'تعديل عنوان IP');
      tdIp.appendChild(ipInput);

      actSelect.addEventListener('change', function () {
        var needsIp = actSelect.value === 'ip';
        ipInput.disabled = !needsIp;
        if (!needsIp) ipInput.value = '';
      });

      var tdOps = makeEl('td', 'col-actions-wide');
      var ops = makeEl('div', 'row-actions');
      var btnApply = makeEl('button', 'btn btn-xs btn-primary', 'تطبيق');
      btnApply.type = 'button';
      btnApply.addEventListener('click', function () {
        var d = domInput.value.trim().toLowerCase();
        var a = actSelect.value;
        var ip = ipInput.value.trim();
        if (!isValidDomain(d)) {
          setErrorBanner(el['dns-form-error'], 'صيغة النطاق غير صالحة في التعديل.');
          return;
        }
        var dup = state.dnsDraftRules.some(function (item, idx) {
          return idx !== index && item.domain.toLowerCase() === d;
        });
        if (dup) {
          setErrorBanner(el['dns-form-error'], 'النطاق موجود مسبقاً في قاعدة أخرى.');
          return;
        }
        if (a === 'ip' && !isValidIP(ip)) {
          setErrorBanner(el['dns-form-error'], 'عنوان IP غير صالح في التعديل.');
          return;
        }
        setErrorBanner(el['dns-form-error'], '');
        state.dnsDraftRules[index] = { domain: d, action: a, ip: a === 'ip' ? ip : null };
        state.dnsEditingIndex = -1;
        state.dnsDirty = true;
        renderDnsRules();
      });

      var btnCancel = makeEl('button', 'btn btn-xs btn-ghost', 'إلغاء');
      btnCancel.type = 'button';
      btnCancel.addEventListener('click', function () {
        state.dnsEditingIndex = -1;
        setErrorBanner(el['dns-form-error'], '');
        renderDnsRules();
      });

      ops.appendChild(btnApply);
      ops.appendChild(btnCancel);
      tdOps.appendChild(ops);

      tr.appendChild(tdDom);
      tr.appendChild(tdAct);
      tr.appendChild(tdIp);
      tr.appendChild(tdOps);
      return tr;
    }

    var tdDomain = makeEl('td', 'mono', safeText(rule.domain));
    tdDomain.setAttribute('dir', 'ltr');

    var tdAction = document.createElement('td');
    var pill = makeEl('span', 'pill ' + (rule.action === 'nxdomain' ? 'is-warn' : 'is-info'));
    pill.textContent = rule.action === 'nxdomain' ? 'NXDOMAIN' : 'IP مخصص';
    tdAction.appendChild(pill);

    var tdIpVal = makeEl('td', 'mono', rule.action === 'ip' && rule.ip ? safeText(rule.ip) : '—');
    tdIpVal.setAttribute('dir', 'ltr');

    var tdActions = makeEl('td', 'col-actions-wide');
    var actWrap = makeEl('div', 'row-actions');

    var btnEdit = makeEl('button', 'btn btn-xs btn-ghost', 'تعديل');
    btnEdit.type = 'button';
    btnEdit.addEventListener('click', function () {
      state.dnsEditingIndex = index;
      renderDnsRules();
    });

    var btnDel = makeEl('button', 'btn btn-xs btn-ghost', 'حذف');
    btnDel.type = 'button';
    btnDel.addEventListener('click', function () {
      state.dnsDraftRules.splice(index, 1);
      if (state.dnsEditingIndex === index) state.dnsEditingIndex = -1;
      else if (state.dnsEditingIndex > index) state.dnsEditingIndex -= 1;
      state.dnsDirty = true;
      renderDnsRules();
    });

    actWrap.appendChild(btnEdit);
    actWrap.appendChild(btnDel);
    tdActions.appendChild(actWrap);

    tr.appendChild(tdDomain);
    tr.appendChild(tdAction);
    tr.appendChild(tdIpVal);
    tr.appendChild(tdActions);
    return tr;
  }

  function handleDnsAdd(ev) {
    ev.preventDefault();
    var domain = el['dns-domain-input'].value.trim().toLowerCase();
    var action = el['dns-action-select'].value;
    var ip = el['dns-ip-input'].value.trim();

    if (!isValidDomain(domain)) {
      setErrorBanner(el['dns-form-error'], 'أدخل نطاقاً صالحاً بدون بروتوكول أو مسافات (مثل c2.example.com).');
      return;
    }
    var exists = state.dnsDraftRules.some(function (r) { return r.domain.toLowerCase() === domain; });
    if (exists) {
      setErrorBanner(el['dns-form-error'], 'توجد قاعدة لهذا النطاق بالفعل. يمكنك تعديلها من الجدول.');
      return;
    }
    if (action === 'ip' && !isValidIP(ip)) {
      setErrorBanner(el['dns-form-error'], 'أدخل عنوان IPv4 أو IPv6 صالحاً.');
      return;
    }

    setErrorBanner(el['dns-form-error'], '');
    state.dnsDraftRules.push({ domain: domain, action: action, ip: action === 'ip' ? ip : null });
    state.dnsDirty = true;
    el['dns-domain-input'].value = '';
    el['dns-ip-input'].value = '';
    renderDnsRules();
    showToast('أُضيفت القاعدة مؤقتاً — اضغط "حفظ القواعد" لتطبيقها.', 'warn');
  }

  function handleDnsSave() {
    state.dnsSaving = true;
    setErrorBanner(el['dns-error'], '');
    renderDnsRules();

    apiFetch('/api/dns/rules', {
      method: 'PUT',
      body: { rules: state.dnsDraftRules.map(normalizeDnsRule) }
    }).then(function (data) {
      var list = data && Array.isArray(data.rules) ? data.rules : state.dnsDraftRules;
      state.dnsServerRules = list.map(normalizeDnsRule);
      state.dnsDraftRules = state.dnsServerRules.map(cloneObj);
      state.dnsDirty = false;
      state.dnsEditingIndex = -1;
      el['nav-badge-dns'].textContent = String(state.dnsServerRules.length);
      setHidden(el['nav-badge-dns'], state.dnsServerRules.length === 0);
      showToast('تم حفظ قواعد DNS بنجاح.', 'ok');
    }).catch(function (err) {
      state.dnsError = err.message;
    }).then(function () {
      state.dnsSaving = false;
      renderDnsRules();
    });
  }

  /* ---------------- 4. Listeners Screen ---------------- */
  function loadListeners(silent) {
    if (state.listenersFetchInFlight) return Promise.resolve();
    state.listenersFetchInFlight = true;
    if (!silent) {
      state.listenersLoading = true;
      setHidden(el['listeners-loading'], false);
    }
    setErrorBanner(el['listeners-error'], '');

    return apiFetch('/api/listeners').then(function (data) {
      var list = data && Array.isArray(data.listeners) ? data.listeners : [];
      state.listeners = list;
      state.listenersLoaded = true;
      state.listenersError = null;

      if (state.selectedListenerPort !== null) {
        var stillExists = list.some(function (l) { return Number(l.port) === state.selectedListenerPort; });
        if (!stillExists) {
          state.selectedListenerPort = list.length > 0 ? Number(list[0].port) : null;
        }
      } else if (list.length > 0) {
        state.selectedListenerPort = Number(list[0].port);
      }

      el['nav-badge-listeners'].textContent = String(list.length);
      setHidden(el['nav-badge-listeners'], list.length === 0);
    }).catch(function (err) {
      state.listenersError = err.message;
    }).then(function () {
      state.listenersFetchInFlight = false;
      state.listenersLoading = false;
      setHidden(el['listeners-loading'], true);
      renderListeners();
    });
  }

  function renderListeners() {
    setErrorBanner(el['listeners-error'], state.listenersError);
    el['listeners-count'].textContent = String(state.listeners.length);

    clearNode(el['listeners-list']);
    if (state.listeners.length === 0) {
      setHidden(el['listeners-empty'], !state.listenersLoaded);
    } else {
      setHidden(el['listeners-empty'], true);
      var frag = document.createDocumentFragment();
      for (var i = 0; i < state.listeners.length; i++) {
        frag.appendChild(buildListenerItem(state.listeners[i]));
      }
      el['listeners-list'].appendChild(frag);
    }

    renderSelectedListenerPayload();
  }

  function buildListenerItem(item) {
    var port = Number(item.port);
    var wrap = makeEl('div', 'listener-item' + (state.selectedListenerPort === port ? ' is-selected' : ''));

    var mainBtn = makeEl('button', 'listener-item-main');
    mainBtn.type = 'button';
    var portSpan = makeEl('span', 'listener-port mono', 'TCP :' + safeText(port));
    portSpan.setAttribute('dir', 'ltr');
    var bytesSpan = makeEl('span', 'listener-bytes mono', formatBytes(item.bytes));
    bytesSpan.setAttribute('dir', 'ltr');
    mainBtn.appendChild(portSpan);
    mainBtn.appendChild(bytesSpan);
    mainBtn.addEventListener('click', function () {
      state.selectedListenerPort = port;
      renderListeners();
    });

    var isClosing = state.listenerClosingPorts.has(port);
    var closeBtn = makeEl('button', 'btn btn-xs btn-ghost', isClosing ? 'جارٍ...' : 'إغلاق');
    closeBtn.type = 'button';
    closeBtn.disabled = isClosing;
    closeBtn.addEventListener('click', function (ev) {
      ev.stopPropagation();
      closeListenerPort(port);
    });

    wrap.appendChild(mainBtn);
    wrap.appendChild(closeBtn);
    return wrap;
  }

  function renderSelectedListenerPayload() {
    var selected = null;
    if (state.selectedListenerPort !== null) {
      selected = state.listeners.find(function (l) { return Number(l.port) === state.selectedListenerPort; }) || null;
    }

    if (!selected) {
      setHidden(el['listener-selected-port'], true);
      setHidden(el['listener-payload-empty'], false);
      setHidden(el['listener-payload-panes'], true);
      el['copy-listener-hex-btn'].disabled = true;
      el['copy-listener-text-btn'].disabled = true;
      return;
    }

    setHidden(el['listener-selected-port'], false);
    el['listener-selected-port'].textContent = 'TCP :' + safeText(selected.port);
    setHidden(el['listener-payload-empty'], true);
    setHidden(el['listener-payload-panes'], false);

    el['listener-payload-bytes'].textContent = formatBytes(selected.bytes) + ' (' + Number(selected.bytes || 0) + ' bytes)';
    var hexStr = selected.hex ? safeMultilineText(selected.hex) : '';
    var txtStr = selected.text ? safeMultilineText(selected.text) : '';

    el['listener-hex-box'].textContent = hexStr || '— لم يتم استقبال أي بيانات بعد —';
    el['listener-text-box'].textContent = txtStr || '— لم يتم استقبال أي بيانات بعد —';
    el['copy-listener-hex-btn'].disabled = !selected.hex;
    el['copy-listener-text-btn'].disabled = !selected.text;
  }

  function handleOpenListener(ev) {
    ev.preventDefault();
    var raw = el['listener-port-input'].value.trim();
    if (!PORT_RE.test(raw)) {
      setErrorBanner(el['listener-form-error'], 'أدخل رقم منفذ صحيح بين 1 و 65535.');
      return;
    }
    var port = Number(raw);
    if (port < 1 || port > 65535) {
      setErrorBanner(el['listener-form-error'], 'رقم المنفذ يجب أن يكون بين 1 و 65535.');
      return;
    }
    setErrorBanner(el['listener-form-error'], '');
    setErrorBanner(el['listeners-error'], '');
    el['listener-open-btn'].disabled = true;

    apiFetch('/api/listeners', {
      method: 'POST',
      body: { port: port }
    }).then(function () {
      el['listener-port-input'].value = '';
      state.selectedListenerPort = port;
      showToast('تم فتح المستمع على المنفذ TCP :' + port, 'ok');
      return loadListeners(false);
    }).catch(function (err) {
      setErrorBanner(el['listeners-error'], err.message);
    }).then(function () {
      el['listener-open-btn'].disabled = false;
    });
  }

  function closeListenerPort(port) {
    state.listenerClosingPorts.add(port);
    setErrorBanner(el['listeners-error'], '');
    renderListeners();

    apiFetch('/api/listeners/' + encodeURIComponent(String(port)), {
      method: 'DELETE'
    }).then(function () {
      showToast('تم إغلاق المستمع على المنفذ TCP :' + port, 'ok');
      state.listenerClosingPorts.delete(port);
      return loadListeners(false);
    }).catch(function (err) {
      state.listenerClosingPorts.delete(port);
      setErrorBanner(el['listeners-error'], err.message);
      renderListeners();
    });
  }

  /* ---------------- 5. Captures Screen ---------------- */
  function loadCaptures() {
    state.capturesLoading = true;
    setHidden(el['captures-loading'], false);
    setErrorBanner(el['captures-error'], '');

    return apiFetch('/api/captures').then(function (data) {
      state.captures = data && Array.isArray(data.captures) ? data.captures : [];
      state.capturesLoaded = true;
      state.capturesError = null;
      el['nav-badge-captures'].textContent = String(state.captures.length);
      setHidden(el['nav-badge-captures'], state.captures.length === 0);
    }).catch(function (err) {
      state.capturesError = err.message;
    }).then(function () {
      state.capturesLoading = false;
      setHidden(el['captures-loading'], true);
      renderCaptures();
    });
  }

  function renderCaptures() {
    setErrorBanner(el['captures-error'], state.capturesError);
    var q = state.capturesSearch.trim().toLowerCase();
    var list = state.captures.filter(function (c) {
      if (!q) return true;
      return String(c.file || '').toLowerCase().indexOf(q) !== -1;
    });

    list.sort(function (a, b) {
      if (state.capturesSort === 'name') {
        return String(a.file || '').localeCompare(String(b.file || ''));
      }
      if (state.capturesSort === 'largest') {
        return Number(b.size || 0) - Number(a.size || 0);
      }
      var ta = new Date(a.modified || 0).getTime() || 0;
      var tb = new Date(b.modified || 0).getTime() || 0;
      return state.capturesSort === 'oldest' ? ta - tb : tb - ta;
    });

    clearNode(el['captures-tbody']);
    if (list.length === 0) {
      setHidden(el['captures-empty'], !state.capturesLoaded);
      el['captures-empty'].textContent = state.captures.length === 0
        ? 'لا توجد ملفات التقاط pcap حالياً.'
        : 'لا توجد ملفات مطابقة للبحث.';
      return;
    }
    setHidden(el['captures-empty'], true);

    var frag = document.createDocumentFragment();
    for (var i = 0; i < list.length; i++) {
      var cap = list[i];
      var fileName = String(cap.file || '');
      var tr = document.createElement('tr');

      var tdFile = makeEl('td', 'mono', safeText(fileName));
      tdFile.setAttribute('dir', 'ltr');

      var tdSize = makeEl('td', 'mono', formatBytes(cap.size));
      tdSize.setAttribute('dir', 'ltr');
      tdSize.title = Number.isFinite(Number(cap.size)) ? Number(cap.size) + ' bytes' : '';

      var tdDate = makeEl('td', 'mono', formatDateTime(cap.modified));
      tdDate.setAttribute('dir', 'ltr');
      tdDate.title = cap.modified ? safeText(cap.modified) : '';

      var tdAct = makeEl('td', 'col-actions');
      if (isSafeCaptureFile(fileName)) {
        var dl = makeEl('a', 'btn btn-xs btn-ghost', 'تنزيل');
        if (IS_MOCK) {
          dl.href = '#';
          dl.addEventListener('click', function (ev) {
            ev.preventDefault();
            showToast('وضع المحاكاة: لا يوجد ملف pcap حقيقي للتنزيل.', 'warn');
          });
        } else {
          dl.href = '/api/captures/' + encodeURIComponent(fileName);
          dl.setAttribute('download', fileName);
        }
        tdAct.appendChild(dl);
      } else {
        tdAct.appendChild(makeEl('span', 'pill is-danger', 'اسم غير آمن'));
      }

      tr.appendChild(tdFile);
      tr.appendChild(tdSize);
      tr.appendChild(tdDate);
      tr.appendChild(tdAct);
      frag.appendChild(tr);
    }
    el['captures-tbody'].appendChild(frag);
  }

  /* ---------------- 6. IOCs Screen ---------------- */
  function dedupeList(items, caseInsensitive) {
    var seen = new Set();
    var out = [];
    if (!Array.isArray(items)) return out;
    for (var i = 0; i < items.length; i++) {
      var val = typeof items[i] === 'string' ? items[i].trim() : '';
      if (!val) continue;
      var key = caseInsensitive ? val.toLowerCase() : val;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(caseInsensitive ? val.toLowerCase() : val);
    }
    return out;
  }

  function loadIocs() {
    state.iocsLoading = true;
    setHidden(el['iocs-loading'], false);
    setErrorBanner(el['iocs-error'], '');

    return apiFetch('/api/iocs').then(function (data) {
      state.iocs = {
        domains: dedupeList(data && data.domains, true),
        ips: dedupeList(data && data.ips, true),
        urls: dedupeList(data && data.urls, false)
      };
      state.iocsLoaded = true;
      state.iocsError = null;
      var total = state.iocs.domains.length + state.iocs.ips.length + state.iocs.urls.length;
      el['nav-badge-iocs'].textContent = String(total);
      setHidden(el['nav-badge-iocs'], total === 0);
    }).catch(function (err) {
      state.iocsError = err.message;
    }).then(function () {
      state.iocsLoading = false;
      setHidden(el['iocs-loading'], true);
      renderIocs();
    });
  }

  function getFilteredIocs() {
    var q = state.iocsSearch.trim().toLowerCase();
    var match = function (v) { return !q || v.toLowerCase().indexOf(q) !== -1; };
    return {
      domains: state.iocs.domains.filter(match),
      ips: state.iocs.ips.filter(match),
      urls: state.iocs.urls.filter(match)
    };
  }

  function renderIocs() {
    setErrorBanner(el['iocs-error'], state.iocsError);
    el['ioc-count-domains'].textContent = String(state.iocs.domains.length);
    el['ioc-count-ips'].textContent = String(state.iocs.ips.length);
    el['ioc-count-urls'].textContent = String(state.iocs.urls.length);

    var filtered = getFilteredIocs();
    renderIocCategory(el['ioc-list-domains'], el['ioc-empty-domains'], filtered.domains, defangDomain);
    renderIocCategory(el['ioc-list-ips'], el['ioc-empty-ips'], filtered.ips, defangIP);
    renderIocCategory(el['ioc-list-urls'], el['ioc-empty-urls'], filtered.urls, defangURL);

    if (!el['ioc-md-preview-card'].classList.contains('is-hidden')) {
      el['ioc-md-preview-box'].textContent = buildIocsMarkdownTable(filtered);
    }
  }

  function renderIocCategory(listEl, emptyEl, items, defangFn) {
    clearNode(listEl);
    if (items.length === 0) {
      setHidden(emptyEl, false);
      return;
    }
    setHidden(emptyEl, true);

    var frag = document.createDocumentFragment();
    for (var i = 0; i < items.length; i++) {
      var raw = items[i];
      var displayVal = state.iocsDefangView ? defangFn(raw) : raw;

      var li = makeEl('li', 'ioc-item');
      var span = makeEl('span', 'ioc-value mono', safeText(displayVal));
      span.setAttribute('dir', 'ltr');

      var btn = makeEl('button', 'btn btn-xs btn-ghost', 'نسخ');
      btn.type = 'button';
      btn.addEventListener('click', makeIocCopyHandler(displayVal));

      li.appendChild(span);
      li.appendChild(btn);
      frag.appendChild(li);
    }
    listEl.appendChild(frag);
  }

  function makeIocCopyHandler(val) {
    return function () {
      copyText(val, 'تم نسخ المؤشر.');
    };
  }

  /* ---------------- Event Binding ---------------- */
  function bindEvents() {
    // Navigation
    el['main-nav'].addEventListener('click', function (ev) {
      var target = ev.target.closest('.nav-item');
      if (!target) return;
      var view = target.getAttribute('data-view');
      if (view) switchView(view);
    });

    // Global refresh
    el['global-refresh-btn'].addEventListener('click', function () {
      if (state.activeView === 'dns') loadDnsRules();
      else if (state.activeView === 'listeners') loadListeners(false);
      else if (state.activeView === 'captures') loadCaptures();
      else if (state.activeView === 'iocs') loadIocs();
      runPollCycle();
      showToast('تم تحديث البيانات.', 'ok');
    });

    // Session
    el['session-start-form'].addEventListener('submit', handleStartSession);
    el['session-stop-btn'].addEventListener('click', openStopConfirmModal);
    el['jump-live-btn'].addEventListener('click', function () { switchView('live'); });

    el['confirm-stop-cancel-btn'].addEventListener('click', closeStopConfirmModal);
    el['confirm-stop-ok-btn'].addEventListener('click', confirmStopSession);
    el['confirm-stop-modal'].addEventListener('click', function (ev) {
      if (ev.target === el['confirm-stop-modal']) closeStopConfirmModal();
    });
    document.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape' && !el['confirm-stop-modal'].classList.contains('is-hidden')) {
        closeStopConfirmModal();
      }
    });

    // Mock-only diagnostic toggles
    if (IS_MOCK) {
      setHidden(el['mock-indicator'], false);
      setHidden(el['mock-toggle-isolation-btn'], false);
      setHidden(el['mock-toggle-fail-btn'], false);

      el['mock-toggle-isolation-btn'].addEventListener('click', function () {
        if (!mockStore) mockStore = createMockStore();
        mockStore.isolated = !mockStore.isolated;
        refreshStatusNow();
      });
      el['mock-toggle-fail-btn'].addEventListener('click', function () {
        if (!mockStore) mockStore = createMockStore();
        mockStore.failSimulated = !mockStore.failSimulated;
        mockStore.services.inetsim = mockStore.failSimulated
          ? 'failed'
          : (mockStore.running ? 'active' : 'inactive');
        refreshStatusNow();
      });
    }

    // Live events
    el['live-type-filters'].addEventListener('click', function (ev) {
      var btn = ev.target.closest('.seg-btn');
      if (!btn) return;
      var type = btn.getAttribute('data-type');
      state.liveFilterType = type || 'all';
      var buttons = el['live-type-filters'].querySelectorAll('.seg-btn');
      for (var i = 0; i < buttons.length; i++) {
        buttons[i].classList.toggle('is-active', buttons[i] === btn);
      }
      renderLiveTable();
    });

    var liveSearchTimer = null;
    el['live-search-input'].addEventListener('input', function () {
      if (liveSearchTimer !== null) window.clearTimeout(liveSearchTimer);
      liveSearchTimer = window.setTimeout(function () {
        state.liveSearch = el['live-search-input'].value;
        renderLiveTable();
      }, 120);
    });

    el['live-pause-btn'].addEventListener('click', function () { toggleLivePause(); });
    el['live-resume-inline-btn'].addEventListener('click', function () { toggleLivePause(false); });

    el['live-copy-btn'].addEventListener('click', function () {
      var filtered = getFilteredEvents();
      if (filtered.length === 0) {
        showToast('لا توجد أحداث لنسخها.', 'warn');
        return;
      }
      var lines = filtered.map(formatEventPlainLine);
      copyText(lines.join('\n'), 'تم نسخ ' + filtered.length + ' حدث.');
    });

    el['live-clear-btn'].addEventListener('click', function () {
      state.events = [];
      state.eventIds.clear();
      state.livePendingCount = 0;
      state.selectedEventId = null;
      setHidden(el['live-detail-drawer'], true);
      renderChrome();
      renderLiveStatusAndTable();
      renderLiveTable();
      showToast('تم مسح العرض المحلي فقط (لم يُحذف شيء من الخادم).', 'ok');
    });

    el['drawer-close-btn'].addEventListener('click', function () {
      state.selectedEventId = null;
      setHidden(el['live-detail-drawer'], true);
      renderLiveTable();
    });

    el['drawer-copy-btn'].addEventListener('click', function () {
      var text = el['drawer-raw-json'].textContent || '';
      if (text) copyText(text, 'تم نسخ تفاصيل الحدث (JSON).');
    });

    // DNS rules
    el['dns-action-select'].addEventListener('change', function () {
      var needsIp = el['dns-action-select'].value === 'ip';
      el['dns-ip-input'].disabled = !needsIp;
      if (!needsIp) el['dns-ip-input'].value = '';
    });
    el['dns-add-form'].addEventListener('submit', handleDnsAdd);
    el['dns-save-btn'].addEventListener('click', handleDnsSave);
    el['dns-reload-btn'].addEventListener('click', function () { loadDnsRules(); });
    el['dns-revert-btn'].addEventListener('click', function () {
      state.dnsDraftRules = state.dnsServerRules.map(cloneObj);
      state.dnsDirty = false;
      state.dnsEditingIndex = -1;
      setErrorBanner(el['dns-form-error'], '');
      renderDnsRules();
    });

    // Listeners
    el['listener-add-form'].addEventListener('submit', handleOpenListener);
    el['listeners-refresh-btn'].addEventListener('click', function () { loadListeners(false); });
    el['listeners-auto-refresh'].addEventListener('change', function () { scheduleListenersPoll(); });

    el['copy-listener-hex-btn'].addEventListener('click', function () {
      var sel = state.listeners.find(function (l) { return Number(l.port) === state.selectedListenerPort; });
      if (sel && sel.hex) copyText(sel.hex, 'تم نسخ بيانات Hex.');
    });
    el['copy-listener-text-btn'].addEventListener('click', function () {
      var sel = state.listeners.find(function (l) { return Number(l.port) === state.selectedListenerPort; });
      if (sel && sel.text) copyText(sel.text, 'تم نسخ بيانات Text.');
    });

    // Captures
    el['captures-search-input'].addEventListener('input', function () {
      state.capturesSearch = el['captures-search-input'].value;
      renderCaptures();
    });
    el['captures-sort-select'].addEventListener('change', function () {
      state.capturesSort = el['captures-sort-select'].value;
      renderCaptures();
    });
    el['captures-refresh-btn'].addEventListener('click', function () { loadCaptures(); });

    // IOCs
    el['iocs-search-input'].addEventListener('input', function () {
      state.iocsSearch = el['iocs-search-input'].value;
      renderIocs();
    });
    el['iocs-defang-view-toggle'].addEventListener('change', function () {
      state.iocsDefangView = el['iocs-defang-view-toggle'].checked;
      renderIocs();
    });
    el['iocs-refresh-btn'].addEventListener('click', function () { loadIocs(); });
    el['iocs-copy-md-btn'].addEventListener('click', function () {
      var md = buildIocsMarkdownTable(getFilteredIocs());
      copyText(md, 'تم نسخ جدول Markdown المعطّل الروابط.');
    });
    el['iocs-preview-md-btn'].addEventListener('click', function () {
      var willShow = el['ioc-md-preview-card'].classList.contains('is-hidden');
      setHidden(el['ioc-md-preview-card'], !willShow);
      if (willShow) {
        el['ioc-md-preview-box'].textContent = buildIocsMarkdownTable(getFilteredIocs());
      }
    });
    el['ioc-md-preview-close-btn'].addEventListener('click', function () {
      setHidden(el['ioc-md-preview-card'], true);
    });

    el['copy-iocs-domains-btn'].addEventListener('click', function () {
      var items = getFilteredIocs().domains;
      if (!items.length) return showToast('لا توجد نطاقات للنسخ.', 'warn');
      copyText(items.map(defangDomain).join('\n'), 'تم نسخ النطاقات (Defanged).');
    });
    el['copy-iocs-ips-btn'].addEventListener('click', function () {
      var items = getFilteredIocs().ips;
      if (!items.length) return showToast('لا توجد عناوين IP للنسخ.', 'warn');
      copyText(items.map(defangIP).join('\n'), 'تم نسخ عناوين IP (Defanged).');
    });
    el['copy-iocs-urls-btn'].addEventListener('click', function () {
      var items = getFilteredIocs().urls;
      if (!items.length) return showToast('لا توجد روابط للنسخ.', 'warn');
      copyText(items.map(defangURL).join('\n'), 'تم نسخ الروابط (Defanged).');
    });

    // Pause polling when tab is hidden to save CPU/RAM
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) {
        clearPolling();
        clearListenersPoll();
        syncElapsedTimer();
      } else {
        startPolling();
        if (state.activeView === 'listeners') scheduleListenersPoll();
        syncElapsedTimer();
      }
    });
  }

  /* ---------------- Init ---------------- */
  function init() {
    cacheElements();
    bindEvents();
    renderChrome();
    startPolling();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
}());
