#pragma once

#include <string_view>

namespace nxdrop {

inline constexpr std::string_view kWebUiHtml = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>nxdrop</title>
<style>
:root{--bg:#f6f8fa;--card:#ffffff;--fg:#1f2328;--muted:#59636e;--border:#d1d9e0;--accent:#0969da;--ok:#1a7f37;--block:#cf222e;--rewrite:#9a6700;--code:#f0f3f6}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#161b22;--fg:#e6edf3;--muted:#8b949e;--border:#30363d;--accent:#58a6ff;--ok:#3fb950;--block:#f85149;--rewrite:#d29922;--code:#21262d}}
*{box-sizing:border-box}
body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}
.wrap{max-width:1120px;margin:0 auto;padding:20px}
header{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}
h1{margin:0;font-size:20px;letter-spacing:-0.01em}
.sub{color:var(--muted);font-size:12px}
.row{display:flex;flex-wrap:wrap;gap:10px;align-items:center}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:18px}
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:12px 14px}
.k{font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.v{font-size:22px;font-weight:600;margin-top:2px;font-variant-numeric:tabular-nums}
.panel{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:14px;margin-bottom:16px}
.panel h2{margin:0 0 10px;font-size:14px}
input,select,button{font:inherit;padding:6px 10px;border-radius:6px;border:1px solid var(--border);background:var(--bg);color:var(--fg)}
button{cursor:pointer;background:var(--accent);color:#fff;border-color:transparent;font-weight:500}
button.sec{background:var(--card);color:var(--fg);border-color:var(--border)}
button:hover{opacity:.92}
.status{font-size:12px;color:var(--muted);margin-left:6px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;background:var(--code);padding:1px 5px;border-radius:4px;word-break:break-all}
.badge{display:inline-block;padding:1px 7px;border-radius:999px;font-size:11px;font-weight:600;text-transform:uppercase}
.b-allow{color:var(--ok);border:1px solid var(--ok)}
.b-block{color:var(--block);border:1px solid var(--block)}
.b-rewrite{color:var(--rewrite);border:1px solid var(--rewrite)}
.tbl-wrap{overflow-x:auto}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>nxdrop</h1>
      <div class="sub" id="meta">Loading status...</div>
    </div>
    <div class="row">
      <input id="token" type="password" placeholder="Bearer token (optional)" size="20">
      <button class="sec" id="saveToken" type="button">Auth</button>
      <button class="sec" id="refreshBtn" type="button">Refresh</button>
    </div>
  </header>

  <section class="grid" id="statsGrid">
    <div class="card"><div class="k">Queries</div><div class="v" id="s_queries">-</div></div>
    <div class="card"><div class="k">Blocked</div><div class="v" id="s_blocked">-</div></div>
    <div class="card"><div class="k">Rewritten</div><div class="v" id="s_rewritten">-</div></div>
    <div class="card"><div class="k">Cache Hits</div><div class="v" id="s_cache">-</div></div>
    <div class="card"><div class="k">Stale Hits</div><div class="v" id="s_stale">-</div></div>
    <div class="card"><div class="k">Upstream Err</div><div class="v" id="s_err">-</div></div>
    <div class="card"><div class="k">Avg Latency</div><div class="v" id="s_lat">-</div></div>
    <div class="card"><div class="k">Active Rules</div><div class="v" id="s_rules">-</div></div>
  </section>

  <section class="panel">
    <h2>Controls</h2>
    <div class="row" style="margin-bottom:10px">
      <label for="policy">Upstream mode:</label>
      <select id="policy">
        <option value="fastest">fastest (EWMA)</option>
        <option value="parallel">parallel</option>
        <option value="round_robin">round_robin</option>
      </select>
      <button id="applyPolicy" type="button">Apply</button>
      <button class="sec" id="reloadBtn" type="button">Reload Filter Lists</button>
      <span class="status" id="ctrlStatus"></span>
    </div>
    <form class="row" id="ruleForm">
      <input id="ruleInput" type="text" placeholder="||ads.example.com^ or @@||allow.example.com^" style="flex:1;min-width:240px">
      <button type="submit">Add Custom Rule</button>
    </form>
  </section>

  <section class="panel">
    <h2>Recent Queries</h2>
    <div class="tbl-wrap">
      <table>
        <thead>
          <tr><th>Time</th><th>Client</th><th>Domain</th><th>Type</th><th>Action</th><th>Cache</th><th>Latency</th><th>Rule</th></tr>
        </thead>
        <tbody id="logBody"></tbody>
      </table>
    </div>
  </section>
</div>
<script>
(() => {
  const $ = (id) => document.getElementById(id);
  const tokenInput = $('token');
  tokenInput.value = localStorage.getItem('nxdrop_token') || '';

  function authHeaders(extra = {}) {
    const t = tokenInput.value.trim();
    return t ? Object.assign({}, extra, { Authorization: 'Bearer ' + t }) : extra;
  }

  function setStatus(msg) { $('ctrlStatus').textContent = msg; }

  async function fetchJson(url, opts = {}) {
    opts.headers = authHeaders(opts.headers || {});
    const res = await fetch(url, opts);
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return res.json();
  }

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }

  async function refresh() {
    try {
      const [stats, logs] = await Promise.all([
        fetchJson('/api/stats'),
        fetchJson('/api/querylog?limit=100')
      ]);
      $('s_queries').textContent = stats.queries_total;
      $('s_blocked').textContent = stats.blocked_total;
      $('s_rewritten').textContent = stats.rewritten_total;
      $('s_cache').textContent = stats.cache_hits_total;
      $('s_stale').textContent = stats.stale_hits_total;
      $('s_err').textContent = stats.upstream_errors_total;
      const avg = stats.queries_total > 0 ? (stats.latency_us_sum / stats.queries_total / 1000).toFixed(2) + ' ms' : '0 ms';
      $('s_lat').textContent = avg;
      $('s_rules').textContent = stats.rule_count;
      $('policy').value = stats.policy || 'fastest';
      $('meta').textContent = 'Generation #' + stats.generation + ' | Policy: ' + stats.policy;

      const rows = (logs || []).map((e) => {
        const ts = e.timestamp_ms ? new Date(e.timestamp_ms).toLocaleTimeString() : '-';
        const cls = e.action === 'block' ? 'b-block' : (e.action === 'rewrite' ? 'b-rewrite' : 'b-allow');
        const rule = e.rule_text ? '<code>' + esc(e.rule_text) + '</code>' : '';
        return '<tr><td>' + esc(ts) + '</td><td>' + esc(e.client_ip) + '</td><td><code>' + esc(e.qname) +
          '</code></td><td>' + esc(e.qtype) + '</td><td><span class="badge ' + cls + '">' + esc(e.action) +
          '</span></td><td>' + esc(e.cache_status) + '</td><td>' + esc(e.latency_us) + ' us</td><td>' + rule + '</td></tr>';
      }).join('');
      $('logBody').innerHTML = rows || '<tr><td colspan="8" class="sub">No queries recorded yet.</td></tr>';
    } catch (err) {
      $('meta').textContent = 'Error loading status: ' + err.message;
    }
  }

  $('saveToken').addEventListener('click', () => {
    localStorage.setItem('nxdrop_token', tokenInput.value.trim());
    refresh();
  });
  $('refreshBtn').addEventListener('click', refresh);

  $('applyPolicy').addEventListener('click', async () => {
    try {
      const mode = $('policy').value;
      await fetchJson('/api/upstream-mode', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode })
      });
      setStatus('Upstream mode set to ' + mode);
      refresh();
    } catch (err) {
      setStatus('Failed: ' + err.message);
    }
  });

  $('reloadBtn').addEventListener('click', async () => {
    try {
      const r = await fetchJson('/api/reload', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}'
      });
      setStatus('Reloaded (gen #' + r.generation + ', ' + r.rule_count + ' rules)');
      refresh();
    } catch (err) {
      setStatus('Reload failed: ' + err.message);
    }
  });

  $('ruleForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const rule = $('ruleInput').value.trim();
    if (!rule) return;
    try {
      const r = await fetchJson('/api/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rule })
      });
      $('ruleInput').value = '';
      setStatus('Rule added (gen #' + r.generation + ')');
      refresh();
    } catch (err) {
      setStatus('Add rule failed: ' + err.message);
    }
  });

  refresh();
  setInterval(refresh, 5000);
})();
</script>
</body>
</html>
)HTML";

} // namespace nxdrop
