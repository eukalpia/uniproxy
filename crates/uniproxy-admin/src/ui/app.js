/*
 * UniProxy dashboard: plain script, no dependencies, served from this origin only.
 * Server data reaches the page through textContent, attributes and canvas drawing only.
 * Rows and cards are created once and updated in place, so focus survives each refresh.
 */
(function () {
  'use strict';

  var REFRESH_MS = 2000;
  var HISTORY = 150; // 150 samples at 2 s: five minutes
  var TOKEN_KEY = 'uniproxy.apiToken';
  // Names go into API command lines: only characters that can neither split nor end a command. (The
  // backend of a TCP route is <listener>/<route>, and a server may be called by the path of its socket.)
  var SAFE_NAME = /^[A-Za-z0-9._:#\/\[\]-]{1,200}$/;
  var ERROR_WORDS = /denied|no such|too high|not supported|unknown|invalid|error|usage|cannot|failed/i;

  function $(id) {
    return document.getElementById(id);
  }

  var ui = {
    version: $('version'),
    node: $('node'),
    description: $('description'),
    conn: $('conn'),
    updated: $('updated'),
    refresh: $('refresh'),
    pause: $('pause'),
    uptime: $('f-uptime'),
    conns: $('f-conns'),
    threads: $('f-threads'),
    rate: $('f-rate'),
    spark: $('spark-total'),
    filter: $('filter'),
    token: $('token'),
    msg: $('msg'),
    feHead: $('fe-head'),
    feBody: $('fe-body'),
    backends: $('backends'),
    empty: $('empty'),
    dlg: $('dlg'),
    dlgTitle: $('dlg-title'),
    dlgText: $('dlg-text'),
    dlgLabel: $('dlg-label'),
    dlgLabelText: $('dlg-label-text'),
    dlgInput: $('dlg-input'),
    dlgError: $('dlg-error'),
    dlgOk: $('dlg-ok'),
    dlgCancel: $('dlg-cancel'),
    sessBody: $('sess-body'),
    sessEmpty: $('sess-empty'),
    sessNote: $('sess-note'),
    errBox: $('err-box'),
    errText: $('err-text')
  };

  // ---- small helpers -------------------------------------------------------

  function el(tag, attrs, text) {
    var n = document.createElement(tag);
    if (attrs) {
      for (var k in attrs) {
        if (Object.prototype.hasOwnProperty.call(attrs, k)) n.setAttribute(k, attrs[k]);
      }
    }
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function num(v) {
    return typeof v === 'number' && isFinite(v) ? Math.round(v).toLocaleString('en-US') : '-';
  }

  function pad2(n) {
    return n < 10 ? '0' + n : String(n);
  }

  function since(secs) {
    if (typeof secs !== 'number') return '-';
    if (secs < 60) return secs + 's';
    if (secs < 3600) return Math.floor(secs / 60) + 'm ' + pad2(secs % 60) + 's';
    if (secs < 86400) return Math.floor(secs / 3600) + 'h ' + pad2(Math.floor((secs % 3600) / 60)) + 'm';
    return Math.floor(secs / 86400) + 'd ' + Math.floor((secs % 86400) / 3600) + 'h';
  }

  // Latency from a histogram object of the stats JSON; '-' when there is no sample.
  function latency(h, key) {
    if (!h || !h.count || typeof h[key] !== 'number') return '-';
    var v = h[key];
    return v < 10 ? v.toFixed(1) : String(Math.round(v));
  }

  function cls(code) {
    return function (o) {
      return num(o.responses ? o.responses[code] : undefined);
    };
  }

  function matches(name, filter) {
    return !filter || name.toLowerCase().indexOf(filter) !== -1;
  }

  // ---- session token: kept in sessionStorage only (not in browser-wide storage, cookies or URLs) ----

  function loadToken() {
    try {
      return sessionStorage.getItem(TOKEN_KEY) || '';
    } catch (e) {
      return '';
    }
  }

  function saveToken(v) {
    try {
      if (v) sessionStorage.setItem(TOKEN_KEY, v);
      else sessionStorage.removeItem(TOKEN_KEY);
    } catch (e) {
      // Storage blocked: the field still holds the token for this page.
    }
  }

  ui.token.value = loadToken();
  ui.token.addEventListener('input', function () {
    saveToken(ui.token.value.trim());
  });

  // ---- requests: same origin, no cookies, Bearer header when a token is set ----

  function headers(extra) {
    var h = extra || {};
    var t = ui.token.value.trim();
    if (t) h.Authorization = 'Bearer ' + t;
    return h;
  }

  function getJson(path) {
    return fetch(path, { credentials: 'omit', cache: 'no-store', headers: headers() }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status + ' for ' + path);
      return r.json();
    });
  }

  // One API line. Command failures come back as 200 text, so the caller reads the text.
  function api(cmd) {
    var h = headers({ 'Content-Type': 'text/plain; charset=utf-8' });
    return fetch('/api', { method: 'POST', credentials: 'omit', cache: 'no-store', headers: h, body: cmd }).then(function (r) {
      return r.text().then(function (text) {
        if (!r.ok) throw new Error(text.trim() || 'HTTP ' + r.status);
        return text;
      });
    });
  }

  // "show info": lines of "Name: value".
  function parseInfo(text) {
    var out = Object.create(null);
    text.split('\n').forEach(function (line) {
      var i = line.indexOf(': ');
      if (i > 0) out[line.slice(0, i)] = line.slice(i + 2).trim();
    });
    return out;
  }

  // "show servers state" (version 1): be_id be_name srv_id srv_name srv_addr srv_op_state
  // srv_admin_state ... Admin bits: 1 = maint, 8 = drain. Keyed "backend server".
  function parseAdmin(text) {
    var out = new Map();
    text.split('\n').forEach(function (line) {
      if (!line || line.charAt(0) === '#') return;
      var f = line.split(' ');
      if (f.length < 7) return;
      var bits = parseInt(f[6], 10);
      if (isNaN(bits)) return;
      out.set(f[1] + ' ' + f[3], bits & 1 ? 'maint' : bits & 8 ? 'drain' : 'ready');
    });
    return out;
  }

  // ---- sparklines: client-side history, drawn on a canvas ----

  var history = new Map();

  function pushSample(key, v) {
    var a = history.get(key);
    if (!a) {
      a = [];
      history.set(key, a);
    }
    a.push(v);
    if (a.length > HISTORY) a.splice(0, a.length - HISTORY);
  }

  function drawSpark(canvas, values) {
    var w = canvas.clientWidth;
    var h = canvas.clientHeight;
    var ctx = canvas.getContext ? canvas.getContext('2d') : null;
    if (!w || !h || !ctx) return;
    var dpr = window.devicePixelRatio || 1;
    var bw = Math.round(w * dpr);
    var bh = Math.round(h * dpr);
    if (canvas.width !== bw || canvas.height !== bh) {
      canvas.width = bw;
      canvas.height = bh;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    var css = window.getComputedStyle(canvas);
    ctx.lineWidth = 1;
    ctx.strokeStyle = css.getPropertyValue('--line').trim() || 'gray';
    ctx.beginPath();
    ctx.moveTo(0, h - 0.5);
    ctx.lineTo(w, h - 0.5);
    ctx.stroke();

    var n = values ? values.length : 0;
    if (n < 2) return;
    var max = 1;
    for (var i = 0; i < n; i++) {
      if (values[i] > max) max = values[i];
    }
    var step = w / (HISTORY - 1);
    ctx.strokeStyle = css.getPropertyValue('--accent').trim() || 'black';
    ctx.lineWidth = 1.5;
    ctx.lineJoin = 'round';
    ctx.beginPath();
    for (i = 0; i < n; i++) {
      var x = w - (n - 1 - i) * step;
      var y = h - 2 - (values[i] / max) * (h - 4);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();
  }

  function describeSeries(values) {
    if (!values || !values.length) return 'Requests per second: no data yet';
    var peak = 0;
    values.forEach(function (v) {
      if (v > peak) peak = v;
    });
    return 'Requests per second over the last 5 minutes: now ' + num(values[values.length - 1]) + ', peak ' + num(peak);
  }

  // ---- connection state and messages ----

  function setConn(kind, text, detail) {
    ui.conn.className = 'conn ' + kind;
    ui.conn.textContent = text;
    ui.conn.title = detail || '';
  }

  var msgTimer = 0;

  function flash(text, kind) {
    ui.msg.textContent = text;
    ui.msg.className = 'msg ' + (kind || '');
    ui.msg.hidden = !text;
    clearTimeout(msgTimer);
    msgTimer = setTimeout(function () {
      ui.msg.hidden = true;
    }, 10000);
  }

  // ---- confirmation and input dialog ----

  var pending = null;
  var returnFocus = null;

  function ask(o) {
    return new Promise(function (resolve) {
      if (pending) pending.resolve(null);
      pending = { resolve: resolve, validate: o.validate || null, input: !!o.input };
      returnFocus = document.activeElement;
      ui.dlgTitle.textContent = o.title;
      ui.dlgText.textContent = o.text || '';
      ui.dlgOk.textContent = o.ok || 'Confirm';
      ui.dlgOk.className = 'btn ' + (o.danger ? 'danger' : 'primary');
      ui.dlgLabel.hidden = !o.input;
      ui.dlgInput.hidden = !o.input;
      ui.dlgLabelText.textContent = o.label || '';
      ui.dlgInput.value = o.value || '';
      ui.dlgError.textContent = '';
      if (!ui.dlg.open) ui.dlg.showModal();
      (o.input ? ui.dlgInput : ui.dlgCancel).focus();
    });
  }

  ui.dlg.addEventListener('close', function () {
    var p = pending;
    pending = null;
    if (p) p.resolve(null);
    if (returnFocus && typeof returnFocus.focus === 'function' && document.contains(returnFocus)) {
      returnFocus.focus();
    }
    returnFocus = null;
  });

  ui.dlgOk.addEventListener('click', function () {
    if (!pending) return;
    var v = pending.input ? ui.dlgInput.value.trim() : true;
    var err = pending.validate ? pending.validate(v) : null;
    if (err) {
      ui.dlgError.textContent = err;
      ui.dlgInput.focus();
      return;
    }
    var p = pending;
    pending = null;
    p.resolve(v);
    ui.dlg.close();
  });

  ui.dlgCancel.addEventListener('click', function () {
    ui.dlg.close();
  });

  ui.dlgInput.addEventListener('keydown', function (e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      ui.dlgOk.click();
    }
  });

  // Runs one API command, after a confirmation or an input dialog when `confirm` or `input` is set.
  function run(o) {
    var answer = o.confirm || o.input ? ask(o) : Promise.resolve(true);
    return answer.then(function (value) {
      if (value === null) return null;
      var cmd = typeof o.cmd === 'function' ? o.cmd(value) : o.cmd;
      return api(cmd).then(
        function (text) {
          var t = text.trim();
          if (ERROR_WORDS.test(t)) {
            flash(t + (t === 'Permission denied' ? ' Enter the API token above.' : ''), 'err');
          } else {
            flash(t || o.done, 'ok');
          }
          tick();
        },
        function (e) {
          flash(String(e && e.message ? e.message : e), 'err');
        }
      );
    });
  }

  function validWeight(v) {
    var m = /^(\d{1,3})(%?)$/.exec(v);
    if (!m) return 'Use a number such as 10, or a percentage such as 50%.';
    var n = parseInt(m[1], 10);
    if (m[2]) return n <= 100 ? null : 'A percentage must be 0-100.';
    return n <= 256 ? null : 'A weight must be 0-256.';
  }

  // ---- frontends table ----

  var FE_COLS = [
    { h: 'Conn now', v: function (f) { return num(f.connections_current); } },
    { h: 'Conn total', v: function (f) { return num(f.connections_total); } },
    { h: 'Req/s', v: function (f) { return num(f.requests_rate); } },
    { h: '1xx', v: cls('1xx') },
    { h: '2xx', v: cls('2xx') },
    { h: '3xx', v: cls('3xx') },
    { h: '4xx', v: cls('4xx') },
    { h: '5xx', v: cls('5xx'), hot: function (f) { return !!(f.responses && f.responses['5xx'] > 0); } },
    { h: 'Other', v: cls('other') },
    { h: 'Denied', v: function (f) { return num(f.denied); } },
    { h: 'Errors', v: function (f) { return num(f.errors); }, hot: function (f) { return f.errors > 0; } }
  ];

  (function buildFrontendHead() {
    var tr = el('tr');
    tr.appendChild(el('th', { scope: 'col', class: 'left' }, 'Frontend'));
    FE_COLS.forEach(function (c) {
      tr.appendChild(el('th', { scope: 'col' }, c.h));
    });
    ui.feHead.appendChild(tr);
  })();

  function makeFrontendRow(name) {
    var tr = el('tr');
    tr.appendChild(el('th', { scope: 'row', class: 'name' }, name));
    var cells = FE_COLS.map(function () {
      var td = el('td');
      tr.appendChild(td);
      return td;
    });
    return {
      tr: tr,
      fill: function (f) {
        FE_COLS.forEach(function (c, i) {
          cells[i].textContent = c.v(f);
          if (c.hot) cells[i].classList.toggle('warn', c.hot(f));
        });
      }
    };
  }

  // ---- backend cards with their server rows ----

  var SERVER_HEAD = ['Server', 'State', 'Weight', 'Sessions', 'Req/s', '2xx', '4xx', '5xx', 'Mean ms', 'p99 ms', 'Last change', 'Actions'];
  var LEFT_COLUMNS = { 0: true, 1: true, 11: true };

  function makeCard(name) {
    var card = { name: name, safe: SAFE_NAME.test(name), servers: new Map() };
    card.root = el('section', { class: 'card', 'aria-label': 'Backend ' + name });
    card.title = el('h3', { class: 'card-title' }, name);
    card.badge = el('span', { class: 'badge' });
    card.meta = el('span', { class: 'card-meta' });
    card.spark = el('canvas', { class: 'spark', role: 'img', 'aria-label': 'Requests per second: no data yet' });
    var head = el('div', { class: 'card-head' });
    head.appendChild(card.title);
    head.appendChild(card.badge);
    head.appendChild(card.meta);
    head.appendChild(card.spark);

    var table = el('table', { class: 'grid' });
    var thead = el('thead');
    var hr = el('tr');
    SERVER_HEAD.forEach(function (h, i) {
      hr.appendChild(el('th', LEFT_COLUMNS[i] ? { scope: 'col', class: 'left' } : { scope: 'col' }, h));
    });
    thead.appendChild(hr);
    card.tbody = el('tbody');
    table.appendChild(thead);
    table.appendChild(card.tbody);
    var wrap = el('div', { class: 'scroll' });
    wrap.appendChild(table);

    card.root.appendChild(head);
    card.root.appendChild(wrap);
    return card;
  }

  function actionButton(label, who, disabled, onClick) {
    var b = el('button', { type: 'button', class: 'btn small-btn', 'aria-label': label + ': ' + who }, label);
    b.disabled = disabled;
    b.addEventListener('click', onClick);
    return b;
  }

  function makeServerRow(card, srvName) {
    var target = card.name + '/' + srvName;
    var safe = card.safe && SAFE_NAME.test(srvName);
    var row = { tr: el('tr'), weight: 0 };
    var state = el('span', { class: 'badge' });
    var c = {};

    row.tr.appendChild(el('th', { scope: 'row', class: 'name' }, srvName));
    var stateCell = el('td', { class: 'left' });
    stateCell.appendChild(state);
    row.tr.appendChild(stateCell);
    ['weight', 'sess', 'rate', 'c2', 'c4', 'c5', 'mean', 'p99', 'last'].forEach(function (k) {
      c[k] = el('td');
      row.tr.appendChild(c[k]);
    });
    var actions = el('td', { class: 'left' });
    actions.appendChild(actionButton('Ready', srvName, !safe, function () {
      run({ cmd: 'set server ' + target + ' state ready', done: 'Set ready: ' + target });
    }));
    actions.appendChild(actionButton('Drain', srvName, !safe, function () {
      run({ cmd: 'set server ' + target + ' state drain', done: 'Set drain: ' + target });
    }));
    actions.appendChild(actionButton('Maint', srvName, !safe, function () {
      run({
        confirm: true,
        title: 'Put the server into maintenance?',
        text: 'New requests to ' + target + ' stop until it is set back to ready.',
        ok: 'Set maint',
        danger: true,
        cmd: 'set server ' + target + ' state maint',
        done: 'Set maint: ' + target
      });
    }));
    actions.appendChild(actionButton('Weight', srvName, !safe, function () {
      run({
        input: true,
        label: 'Weight',
        title: 'Change the weight',
        text: 'Enter 0-256, or a percentage of the initial weight (0-100%).',
        value: String(row.weight),
        ok: 'Set weight',
        validate: validWeight,
        cmd: function (v) {
          return 'set weight ' + target + ' ' + v;
        },
        done: 'Weight changed: ' + target
      });
    }));
    actions.appendChild(actionButton('Health off', srvName, !safe, function () {
      run({
        confirm: true,
        title: 'Disable health checks?',
        text: 'Checks on ' + target + ' stop. The server keeps its current state until checks are enabled again.',
        ok: 'Disable checks',
        danger: true,
        cmd: 'disable health ' + target,
        done: 'Health checks disabled: ' + target
      });
    }));
    actions.appendChild(actionButton('Health on', srvName, !safe, function () {
      run({ cmd: 'enable health ' + target, done: 'Health checks enabled: ' + target });
    }));
    row.tr.appendChild(actions);

    row.fill = function (s, admin) {
      var label = 'UP';
      var kind = 'up';
      if (admin === 'maint') {
        label = 'MAINT';
        kind = 'maint';
      } else if (s.status === 'NOLB') {
        label = 'NOLB';
        kind = 'drain';
      } else if (admin === 'drain') {
        label = 'DRAIN';
        kind = 'drain';
      } else if (!s.up) {
        label = 'DOWN';
        kind = 'down';
      }
      state.className = 'badge ' + kind;
      state.textContent = label;
      state.title = 'Health ' + (s.up ? 'up' : 'down') + ', check failures ' + num(s.check_failures) +
        ', down transitions ' + num(s.down_transitions);
      row.weight = s.weight;
      c.weight.textContent = num(s.weight);
      c.sess.textContent = num(s.sessions_current) + ' / ' + num(s.sessions_total);
      c.rate.textContent = num(s.requests_rate);
      c.c2.textContent = num(s.responses ? s.responses['2xx'] : undefined);
      c.c4.textContent = num(s.responses ? s.responses['4xx'] : undefined);
      c.c5.textContent = num(s.responses ? s.responses['5xx'] : undefined);
      c.c5.classList.toggle('warn', !!(s.responses && s.responses['5xx'] > 0));
      c.mean.textContent = latency(s.total_time, 'mean_ms');
      c.p99.textContent = latency(s.total_time, 'p99_ms');
      c.last.textContent = since(s.last_change_secs);
    };
    return row;
  }

  // Fills one card; returns how many of its servers pass the filter.
  function updateCard(card, b, servers, admin, serverFilter) {
    var up = b.status === 'UP';
    card.badge.className = 'badge ' + (up ? 'up' : 'down');
    card.badge.textContent = up ? 'UP' : 'DOWN';
    var meta = (b.servers_up || 0) + ' of ' + (b.servers || 0) + ' up / ' + num(b.sessions_current) +
      ' sessions / ' + num(b.requests_rate) + ' req/s';
    if (!card.safe) meta += ' / actions off: name has characters the API cannot take';
    card.meta.textContent = meta;

    var seen = new Set();
    var shown = 0;
    servers.forEach(function (s) {
      seen.add(s.name);
      var row = card.servers.get(s.name);
      if (!row) {
        row = makeServerRow(card, s.name);
        card.servers.set(s.name, row);
        card.tbody.appendChild(row.tr);
      }
      row.fill(s, admin.get(card.name + ' ' + s.name) || 'ready');
      var ok = matches(s.name, serverFilter);
      row.tr.hidden = !ok;
      if (ok) shown++;
    });
    card.servers.forEach(function (row, name) {
      if (!seen.has(name)) {
        row.tr.remove();
        card.servers.delete(name);
      }
    });
    return shown;
  }

  // ---- render ----

  var paused = false;
  var busy = false;
  var timer = 0;
  var last = null;
  var frontendRows = new Map();
  var cards = new Map();

  function render(d) {
    var stats = d.stats;
    var info = d.info;
    var filter = ui.filter.value.trim().toLowerCase();
    var shown = 0;

    ui.version.textContent = info.Version ? 'v' + info.Version : '';
    ui.node.textContent = info.node || '';
    ui.description.textContent = info.description || '';
    ui.description.hidden = !info.description;
    ui.uptime.textContent = info.Uptime || '-';
    ui.conns.textContent = (info.CurrConns || '0') + ' / ' + (info.Maxconn || '-');
    ui.threads.textContent = info.Nbthread || '-';

    var total = 0;
    (stats.frontends || []).forEach(function (f) {
      total += f.requests_rate || 0;
    });
    ui.rate.textContent = num(total);
    ui.spark.setAttribute('aria-label', describeSeries(history.get('total')));
    drawSpark(ui.spark, history.get('total'));

    var feSeen = new Set();
    (stats.frontends || []).forEach(function (f) {
      feSeen.add(f.name);
      var row = frontendRows.get(f.name);
      if (!row) {
        row = makeFrontendRow(f.name);
        frontendRows.set(f.name, row);
        ui.feBody.appendChild(row.tr);
      }
      row.fill(f);
      var ok = matches(f.name, filter);
      row.tr.hidden = !ok;
      if (ok) shown++;
    });
    frontendRows.forEach(function (row, name) {
      if (!feSeen.has(name)) {
        row.tr.remove();
        frontendRows.delete(name);
      }
    });

    var byBackend = new Map();
    (stats.servers || []).forEach(function (s) {
      if (!byBackend.has(s.backend)) byBackend.set(s.backend, []);
      byBackend.get(s.backend).push(s);
    });
    var beSeen = new Set();
    (stats.backends || []).forEach(function (b) {
      beSeen.add(b.name);
      var card = cards.get(b.name);
      if (!card) {
        card = makeCard(b.name);
        cards.set(b.name, card);
        ui.backends.appendChild(card.root);
      }
      var beMatch = matches(b.name, filter);
      var n = updateCard(card, b, byBackend.get(b.name) || [], d.admin, beMatch ? '' : filter);
      var show = !filter || beMatch || n > 0;
      card.root.hidden = !show;
      if (show) shown++;
      card.spark.setAttribute('aria-label', describeSeries(history.get('b:' + b.name)));
      drawSpark(card.spark, history.get('b:' + b.name));
    });
    cards.forEach(function (card, name) {
      if (!beSeen.has(name)) {
        card.root.remove();
        cards.delete(name);
      }
    });

    ui.empty.hidden = shown > 0 || !filter;
  }

  // Samples are taken once per fetch, not per render, so filtering does not add points.
  function sample(stats) {
    var total = 0;
    (stats.frontends || []).forEach(function (f) {
      total += f.requests_rate || 0;
    });
    pushSample('total', total);
    var keep = new Set(['total']);
    (stats.backends || []).forEach(function (b) {
      pushSample('b:' + b.name, b.requests_rate || 0);
      keep.add('b:' + b.name);
    });
    history.forEach(function (_, k) {
      if (!keep.has(k)) history.delete(k);
    });
  }

  // ---- sessions and errors ----

  // The endpoint lists up to a thousand connections; the page draws this many.
  var SESSION_ROWS = 200;
  // Rows are kept by id and updated in place, so focus on a button survives each refresh.
  var sessRows = new Map();

  // "0x7: proto=tcpv4 src=192.0.2.9:5000 fe=https be=site srv=s1 age=3s requests=2"
  function parseSession(line) {
    var m = /^(0x[0-9a-f]{1,16}): (.*)$/.exec(line);
    if (!m) return null;
    var f = { id: m[1] };
    m[2].split(' ').forEach(function (kv) {
      var i = kv.indexOf('=');
      if (i > 0) f[kv.slice(0, i)] = kv.slice(i + 1);
    });
    return f;
  }

  function endSession(id) {
    run({
      confirm: true,
      danger: true,
      title: 'End session ' + id + '?',
      text: 'The connection is closed at once. Its client sees the connection end.',
      ok: 'End session',
      cmd: 'shutdown session ' + id,
      done: 'Session ' + id + ' ended'
    });
  }

  function sessionRow(id) {
    var row = { tr: el('tr'), id: id };
    row.th = el('th', { scope: 'row', class: 'name' }, id);
    row.frontend = el('td', { class: 'left name' });
    row.client = el('td', { class: 'left name' });
    row.server = el('td', { class: 'left name' });
    row.age = el('td');
    row.requests = el('td');
    row.end = el('button', { type: 'button', class: 'btn small-btn', 'aria-label': 'End session ' + id }, 'End');
    row.end.addEventListener('click', function () {
      endSession(id);
    });
    var action = el('td', { class: 'left' });
    action.appendChild(row.end);
    [row.th, row.frontend, row.client, row.server, row.age, row.requests, action].forEach(function (c) {
      row.tr.appendChild(c);
    });
    return row;
  }

  function fillSession(row, f) {
    row.frontend.textContent = f.fe || '-';
    row.client.textContent = f.src || '-';
    row.server.textContent = f.be === '<NONE>' ? '-' : f.be + '/' + f.srv;
    row.age.textContent = f.age || '-';
    row.requests.textContent = f.requests || '-';
  }

  function renderSessions(text) {
    var t = text.trim();
    if (t === 'Permission denied') {
      ui.sessNote.textContent = 'Sessions are shown at operator level: enter the API token above.';
      ui.sessNote.hidden = false;
      sessRows.forEach(function (row) {
        row.tr.remove();
      });
      sessRows.clear();
      ui.sessEmpty.hidden = true;
      return;
    }
    var seen = new Set();
    var more = false;
    (t ? t.split('\n') : []).forEach(function (line) {
      if (line.charAt(0) === '#') {
        more = true;
        return;
      }
      var f = parseSession(line);
      if (!f) return;
      if (seen.size >= SESSION_ROWS) {
        more = true;
        return;
      }
      seen.add(f.id);
      var row = sessRows.get(f.id);
      if (!row) {
        row = sessionRow(f.id);
        sessRows.set(f.id, row);
        ui.sessBody.appendChild(row.tr);
      }
      fillSession(row, f);
    });
    sessRows.forEach(function (row, id) {
      if (!seen.has(id)) {
        row.tr.remove();
        sessRows.delete(id);
      }
    });
    ui.sessEmpty.hidden = seen.size > 0;
    ui.sessNote.hidden = !more;
    if (more) ui.sessNote.textContent = 'Showing ' + SESSION_ROWS + ' connections; more are open.';
  }

  function renderErrors(text) {
    var t = text.trim();
    ui.errText.textContent = t === 'Permission denied'
      ? 'Shown at operator level: enter the API token above.'
      : t || 'No bad request or response so far.';
  }

  ui.errBox.addEventListener('toggle', function () {
    if (ui.errBox.open) tick();
  });

  // ---- refresh loop ----

  function schedule() {
    clearTimeout(timer);
    if (!paused) timer = setTimeout(tick, REFRESH_MS);
  }

  function tick() {
    if (busy) return;
    busy = true;
    clearTimeout(timer);
    var calls = [getJson('/stats.json'), api('show info'), api('show servers state'), api('show sess')];
    if (ui.errBox.open) calls.push(api('show errors'));
    Promise.all(calls)
      .then(function (r) {
        var data = { stats: r[0], info: parseInfo(r[1]), admin: parseAdmin(r[2]) };
        sample(data.stats);
        last = data;
        render(data);
        renderSessions(r[3]);
        if (r[4] !== undefined) renderErrors(r[4]);
        if (!paused) setConn('live', 'Live');
        ui.updated.textContent = 'Updated ' + new Date().toLocaleTimeString('en-GB');
      })
      .catch(function (e) {
        if (!paused) setConn('error', 'Disconnected', String(e && e.message ? e.message : e));
      })
      .then(function () {
        busy = false;
        schedule();
      });
  }

  ui.refresh.addEventListener('click', function () {
    tick();
  });

  ui.pause.addEventListener('click', function () {
    paused = !paused;
    ui.pause.textContent = paused ? 'Resume' : 'Pause';
    ui.pause.setAttribute('aria-pressed', paused ? 'true' : 'false');
    if (paused) {
      clearTimeout(timer);
      setConn('paused', 'Paused');
    } else {
      tick();
    }
  });

  ui.filter.addEventListener('input', function () {
    if (last) render(last);
  });

  // "/" moves focus to the filter, as in most tools with a table.
  document.addEventListener('keydown', function (e) {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
    var t = e.target;
    var tag = t && t.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || (t && t.isContentEditable) || ui.dlg.open) return;
    e.preventDefault();
    ui.filter.focus();
    ui.filter.select();
  });

  tick();
})();
