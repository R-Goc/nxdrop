// SPDX-License-Identifier: BSD-3-Clause

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..');
const indexHtml = fs.readFileSync(path.join(repoRoot, 'web', 'index.html'), 'utf8');
const appJs = fs.readFileSync(path.join(repoRoot, 'web', 'app.js'), 'utf8');

const VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
  'link', 'meta', 'param', 'source', 'track', 'wbr'
]);

const BOOL_ATTRS = new Set(['disabled', 'checked', 'required', 'readonly', 'selected', 'hidden']);

function decodeEntities(str) {
  return String(str).replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (match, ent) => {
    if (ent === 'amp') return '&';
    if (ent === 'lt') return '<';
    if (ent === 'gt') return '>';
    if (ent === 'quot') return '"';
    if (ent === 'apos') return "'";
    if (ent.startsWith('#x')) return String.fromCodePoint(parseInt(ent.slice(2), 16));
    if (ent.startsWith('#')) return String.fromCodePoint(parseInt(ent.slice(1), 10));
    return match;
  });
}

function camelToKebab(str) {
  return str.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase());
}

function kebabToCamel(str) {
  return str.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
}

function parseAttributes(raw) {
  const attrs = new Map();
  const re = /([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(raw)) !== null) {
    const name = m[1].toLowerCase();
    const val = m[2] !== undefined ? decodeEntities(m[2])
      : m[3] !== undefined ? decodeEntities(m[3])
      : m[4] !== undefined ? decodeEntities(m[4])
      : '';
    attrs.set(name, val);
  }
  return attrs;
}

function splitSelectorList(selector) {
  const parts = [];
  let cur = '';
  let bracket = 0;
  let quote = '';
  for (let i = 0; i < selector.length; i++) {
    const ch = selector[i];
    if (quote) {
      cur += ch;
      if (ch === quote) quote = '';
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
    } else if (ch === '[') {
      bracket++;
      cur += ch;
    } else if (ch === ']') {
      bracket = Math.max(0, bracket - 1);
      cur += ch;
    } else if (ch === ',' && bracket === 0) {
      if (cur.trim()) parts.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

function splitCombinators(selector) {
  const tokens = [];
  let cur = '';
  let bracket = 0;
  let quote = '';
  for (let i = 0; i < selector.length; i++) {
    const ch = selector[i];
    if (quote) {
      cur += ch;
      if (ch === quote) quote = '';
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
    } else if (ch === '[') {
      bracket++;
      cur += ch;
    } else if (ch === ']') {
      bracket = Math.max(0, bracket - 1);
      cur += ch;
    } else if (/\s/.test(ch) && bracket === 0) {
      if (cur.trim()) tokens.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) tokens.push(cur.trim());
  return tokens;
}

function matchesSimple(el, simple) {
  if (!el || el.nodeType !== 1) return false;
  let i = 0;
  const n = simple.length;
  while (i < n) {
    const ch = simple[i];
    if (ch === '*') {
      i++;
    } else if (ch === '#') {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_-]/.test(simple[j])) j++;
      if (el.id !== simple.slice(i + 1, j)) return false;
      i = j;
    } else if (ch === '.') {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_-]/.test(simple[j])) j++;
      if (!el.classList.contains(simple.slice(i + 1, j))) return false;
      i = j;
    } else if (ch === '[') {
      const end = simple.indexOf(']', i + 1);
      if (end < 0) return false;
      const inner = simple.slice(i + 1, end).trim();
      const eq = inner.indexOf('=');
      if (eq < 0) {
        if (!el.hasAttribute(inner)) return false;
      } else {
        const attrName = inner.slice(0, eq).trim();
        let expected = inner.slice(eq + 1).trim();
        if ((expected.startsWith('"') && expected.endsWith('"')) ||
            (expected.startsWith("'") && expected.endsWith("'"))) {
          expected = expected.slice(1, -1);
        }
        if (el.getAttribute(attrName) !== expected) return false;
      }
      i = end + 1;
    } else if (ch === ':') {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_-]/.test(simple[j])) j++;
      const pseudo = simple.slice(i + 1, j);
      if (pseudo === 'checked') {
        if (!el.checked) return false;
      } else if (pseudo === 'disabled') {
        if (!el.disabled) return false;
      } else {
        return false;
      }
      i = j;
    } else {
      let j = i;
      while (j < n && /[A-Za-z0-9_-]/.test(simple[j])) j++;
      if (j === i) return false;
      const tag = simple.slice(i, j).toUpperCase();
      if (el.tagName !== tag) return false;
      i = j;
    }
  }
  return true;
}

function matchesSelector(el, selector) {
  const branches = splitSelectorList(selector);
  for (const branch of branches) {
    const parts = splitCombinators(branch);
    if (!parts.length) continue;
    if (!matchesSimple(el, parts[parts.length - 1])) continue;
    let cur = el.parentNode;
    let idx = parts.length - 2;
    while (idx >= 0 && cur && cur.nodeType === 1) {
      if (matchesSimple(cur, parts[idx])) idx--;
      cur = cur.parentNode;
    }
    if (idx < 0) return true;
  }
  return false;
}

class TextNode {
  constructor(text, ownerDocument) {
    this.nodeType = 3;
    this.text = String(text);
    this.parentNode = null;
    this.ownerDocument = ownerDocument;
  }
  get textContent() {
    return this.text;
  }
  set textContent(v) {
    this.text = String(v);
  }
}

class Element {
  constructor(tagName, ownerDocument, attrs = new Map()) {
    this.nodeType = 1;
    this.tagName = tagName.toUpperCase();
    this.ownerDocument = ownerDocument;
    this._attrs = attrs;
    this.childNodes = [];
    this.parentNode = null;
    this._listeners = new Map();
    this._value = undefined;
    this._checked = attrs.has('checked');
    this._disabled = attrs.has('disabled');
    this._required = attrs.has('required');
    this._readOnly = attrs.has('readonly');

    const el = this;
    this.classList = {
      _set() {
        const raw = el._attrs.get('class') || '';
        return new Set(raw.split(/\s+/).filter(Boolean));
      },
      _write(set) {
        const next = Array.from(set).join(' ');
        if (next) el._attrs.set('class', next);
        else el._attrs.delete('class');
      },
      add(...names) {
        const s = this._set();
        for (const n of names) if (n) s.add(n);
        this._write(s);
      },
      remove(...names) {
        const s = this._set();
        for (const n of names) s.delete(n);
        this._write(s);
      },
      contains(name) {
        return this._set().has(name);
      },
      toggle(name, force) {
        const s = this._set();
        const shouldAdd = force !== undefined ? Boolean(force) : !s.has(name);
        if (shouldAdd) s.add(name);
        else s.delete(name);
        this._write(s);
        return shouldAdd;
      }
    };

    this.dataset = new Proxy({}, {
      get(_, prop) {
        if (typeof prop !== 'string') return undefined;
        return el._attrs.get('data-' + camelToKebab(prop));
      },
      set(_, prop, val) {
        if (typeof prop !== 'string') return false;
        el._attrs.set('data-' + camelToKebab(prop), String(val));
        return true;
      },
      deleteProperty(_, prop) {
        if (typeof prop !== 'string') return false;
        el._attrs.delete('data-' + camelToKebab(prop));
        return true;
      },
      has(_, prop) {
        if (typeof prop !== 'string') return false;
        return el._attrs.has('data-' + camelToKebab(prop));
      },
      ownKeys() {
        const keys = [];
        for (const k of el._attrs.keys()) {
          if (k.startsWith('data-')) keys.push(kebabToCamel(k.slice(5)));
        }
        return keys;
      },
      getOwnPropertyDescriptor(_, prop) {
        const key = 'data-' + camelToKebab(String(prop));
        if (!el._attrs.has(key)) return undefined;
        return { configurable: true, enumerable: true, writable: true, value: el._attrs.get(key) };
      }
    });
  }

  get isConnected() {
    let cur = this;
    while (cur) {
      if (cur === this.ownerDocument.documentElement || cur === this.ownerDocument) {
        return true;
      }
      cur = cur.parentNode;
    }
    return false;
  }

  get children() {
    return this.childNodes.filter((n) => n.nodeType === 1);
  }

  get id() {
    return this._attrs.get('id') || '';
  }
  set id(v) {
    this._attrs.set('id', String(v));
  }

  get className() {
    return this._attrs.get('class') || '';
  }
  set className(v) {
    const s = String(v || '');
    if (s) this._attrs.set('class', s);
    else this._attrs.delete('class');
  }

  get type() {
    return this._attrs.get('type') || '';
  }
  set type(v) {
    this._attrs.set('type', String(v));
  }

  get title() {
    return this._attrs.get('title') || '';
  }
  set title(v) {
    this._attrs.set('title', String(v));
  }

  get placeholder() {
    return this._attrs.get('placeholder') || '';
  }
  set placeholder(v) {
    this._attrs.set('placeholder', String(v));
  }

  get disabled() {
    return this._disabled;
  }
  set disabled(v) {
    this._disabled = Boolean(v);
    if (this._disabled) this._attrs.set('disabled', '');
    else this._attrs.delete('disabled');
  }

  get checked() {
    return this._checked;
  }
  set checked(v) {
    this._checked = Boolean(v);
    if (this._checked) this._attrs.set('checked', '');
    else this._attrs.delete('checked');
  }

  get required() {
    return this._required;
  }
  set required(v) {
    this._required = Boolean(v);
    if (this._required) this._attrs.set('required', '');
    else this._attrs.delete('required');
  }

  get readOnly() {
    return this._readOnly;
  }
  set readOnly(v) {
    this._readOnly = Boolean(v);
    if (this._readOnly) this._attrs.set('readonly', '');
    else this._attrs.delete('readonly');
  }

  get value() {
    if (this._value !== undefined) return this._value;
    if (this.tagName === 'SELECT') {
      const opts = this.querySelectorAll('option');
      const sel = opts.find((o) => o.hasAttribute('selected')) || opts[0];
      return sel ? (sel._attrs.has('value') ? sel._attrs.get('value') : sel.textContent) : '';
    }
    if (this.tagName === 'TEXTAREA') {
      return this.textContent;
    }
    return this._attrs.get('value') || '';
  }
  set value(v) {
    this._value = String(v ?? '');
  }

  getAttribute(name) {
    const key = String(name).toLowerCase();
    return this._attrs.has(key) ? this._attrs.get(key) : null;
  }
  setAttribute(name, val) {
    const key = String(name).toLowerCase();
    this._attrs.set(key, String(val));
    if (BOOL_ATTRS.has(key)) {
      if (key === 'disabled') this._disabled = true;
      else if (key === 'checked') this._checked = true;
      else if (key === 'required') this._required = true;
      else if (key === 'readonly') this._readOnly = true;
    }
  }
  removeAttribute(name) {
    const key = String(name).toLowerCase();
    this._attrs.delete(key);
    if (key === 'disabled') this._disabled = false;
    else if (key === 'checked') this._checked = false;
    else if (key === 'required') this._required = false;
    else if (key === 'readonly') this._readOnly = false;
  }
  hasAttribute(name) {
    return this._attrs.has(String(name).toLowerCase());
  }

  appendChild(node) {
    if (node.parentNode) {
      const idx = node.parentNode.childNodes.indexOf(node);
      if (idx >= 0) node.parentNode.childNodes.splice(idx, 1);
    }
    node.parentNode = this;
    this.childNodes.push(node);
    return node;
  }

  remove() {
    if (!this.parentNode) return;
    const idx = this.parentNode.childNodes.indexOf(this);
    if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
    this.parentNode = null;
  }

  get textContent() {
    return this.childNodes.map((n) => n.textContent).join('');
  }
  set textContent(v) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    const s = String(v ?? '');
    if (s) this.appendChild(new TextNode(s, this.ownerDocument));
  }

  get innerHTML() {
    return this.childNodes.map((n) => {
      if (n.nodeType === 3) return n.text;
      const attrs = Array.from(n._attrs.entries())
        .map(([k, val]) => (val === '' && BOOL_ATTRS.has(k)) ? ` ${k}` : ` ${k}="${val}"`)
        .join('');
      const tag = n.tagName.toLowerCase();
      if (VOID_TAGS.has(tag)) return `<${tag}${attrs}>`;
      return `<${tag}${attrs}>${n.innerHTML}</${tag}>`;
    }).join('');
  }
  set innerHTML(html) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    parseHtmlInto(this, String(html || ''), this.ownerDocument);
  }

  matches(sel) {
    return matchesSelector(this, sel);
  }

  closest(sel) {
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (matchesSelector(cur, sel)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }

  querySelectorAll(sel) {
    const out = [];
    const visit = (node) => {
      for (const child of node.childNodes) {
        if (child.nodeType === 1) {
          if (matchesSelector(child, sel)) out.push(child);
          visit(child);
        }
      }
    };
    visit(this);
    return out;
  }

  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }

  focus() {
    this.ownerDocument.activeElement = this;
  }

  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  }

  dispatchEvent(ev) {
    if (!ev.target) ev.target = this;
    if (!ev.preventDefault) ev.preventDefault = () => { ev.defaultPrevented = true; };
    let cur = this;
    while (cur) {
      const fns = cur._listeners && cur._listeners.get(ev.type);
      if (fns) {
        for (const fn of fns.slice()) {
          fn.call(cur, ev);
        }
      }
      cur = cur.parentNode;
    }
    const docFns = this.ownerDocument._listeners.get(ev.type);
    if (docFns) {
      for (const fn of docFns.slice()) {
        fn.call(this.ownerDocument, ev);
      }
    }
  }

  click() {
    if (this.disabled) return;
    this.dispatchEvent({ type: 'click', target: this });
  }
}

function parseHtmlInto(parent, html, doc) {
  const stack = [parent];
  let i = 0;
  const n = html.length;
  while (i < n) {
    const lt = html.indexOf('<', i);
    if (lt < 0) {
      const txt = decodeEntities(html.slice(i));
      if (txt) stack[stack.length - 1].appendChild(new TextNode(txt, doc));
      break;
    }
    if (lt > i) {
      const txt = decodeEntities(html.slice(i, lt));
      if (txt) stack[stack.length - 1].appendChild(new TextNode(txt, doc));
    }
    if (html.startsWith('<!--', lt)) {
      const end = html.indexOf('-->', lt + 4);
      i = end < 0 ? n : end + 3;
      continue;
    }
    if (html.startsWith('<!', lt) || html.startsWith('<?', lt)) {
      const end = html.indexOf('>', lt + 2);
      i = end < 0 ? n : end + 1;
      continue;
    }
    let gt = -1;
    let quote = '';
    for (let j = lt + 1; j < n; j++) {
      const ch = html[j];
      if (quote) {
        if (ch === quote) quote = '';
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '>') {
        gt = j;
        break;
      }
    }
    if (gt < 0) break;
    const raw = html.slice(lt + 1, gt).trim();
    i = gt + 1;
    if (!raw) continue;
    if (raw.startsWith('/')) {
      const closeTag = raw.slice(1).trim().toUpperCase();
      for (let k = stack.length - 1; k > 0; k--) {
        if (stack[k].tagName === closeTag) {
          stack.length = k;
          break;
        }
      }
      continue;
    }
    const selfClosing = raw.endsWith('/');
    const body = selfClosing ? raw.slice(0, -1).trim() : raw;
    const sp = body.search(/\s/);
    const tag = (sp < 0 ? body : body.slice(0, sp)).toLowerCase();
    const attrStr = sp < 0 ? '' : body.slice(sp + 1);
    if (tag === 'html' && parent === doc.documentElement) {
      continue;
    }
    const el = new Element(tag, doc, parseAttributes(attrStr));
    stack[stack.length - 1].appendChild(el);
    if (!selfClosing && !VOID_TAGS.has(tag)) {
      if (tag === 'script') {
        const closeRe = /<\/script\s*>/i;
        const m = closeRe.exec(html.slice(i));
        if (m) {
          el.appendChild(new TextNode(html.slice(i, i + m.index), doc));
          i += m.index + m[0].length;
        }
        continue;
      }
      stack.push(el);
    }
  }
}

function createDocument(html) {
  const doc = {
    nodeType: 9,
    hidden: false,
    activeElement: null,
    _listeners: new Map(),
    documentElement: null,
    createElement(tag) {
      return new Element(tag, doc);
    },
    addEventListener(type, fn) {
      if (!doc._listeners.has(type)) doc._listeners.set(type, []);
      doc._listeners.get(type).push(fn);
    },
    getElementById(id) {
      const visit = (node) => {
        for (const child of node.childNodes) {
          if (child.nodeType === 1) {
            if (child.id === id) return child;
            const found = visit(child);
            if (found) return found;
          }
        }
        return null;
      };
      return visit(doc.documentElement);
    },
    querySelectorAll(sel) {
      return doc.documentElement.querySelectorAll(sel);
    },
    querySelector(sel) {
      return doc.documentElement.querySelector(sel);
    }
  };
  doc.documentElement = new Element('html', doc);
  parseHtmlInto(doc.documentElement, html, doc);
  return doc;
}

function jsonResponse(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (k) => k.toLowerCase() === 'content-type' ? 'application/json' : null },
    async json() {
      return body;
    }
  };
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flushPromises(ticks = 8) {
  for (let i = 0; i < ticks; i++) {
    await new Promise((r) => setImmediate(r));
  }
}

function createHarness(fetchHandler) {
  const document = createDocument(indexHtml);
  const store = new Map();
  const requests = [];
  const windowObj = {
    location: { hash: '' },
    history: { replaceState(_, __, hash) { windowObj.location.hash = hash; } },
    matchMedia: () => ({ matches: false }),
    scrollY: 0,
    scrollTo: () => {},
    addEventListener: () => {}
  };

  const sandbox = {
    document,
    window: windowObj,
    location: windowObj.location,
    history: windowObj.history,
    getComputedStyle: () => ({ getPropertyValue: () => '' }),
    requestAnimationFrame: (fn) => { fn(); return 0; },
    cancelAnimationFrame: () => {},
    localStorage: {
      getItem: (k) => store.has(k) ? store.get(k) : null,
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k)
    },
    fetch: async (url, opts = {}) => {
      requests.push({ url, method: (opts.method || 'GET').toUpperCase(), body: opts.body });
      return fetchHandler(url, opts, requests);
    },
    URLSearchParams,
    setTimeout: () => 0,
    clearTimeout: () => {},
    setInterval: () => 0,
    clearInterval: () => {},
    Date,
    Number,
    String,
    Boolean,
    Array,
    Object,
    Set,
    Map,
    Math,
    JSON,
    Promise,
    Error,
    RegExp,
    console
  };

  vm.runInNewContext(appJs, sandbox, { filename: 'web/app.js' });
  return { document, requests, window: windowObj };
}

function defaultFetchRoutes(overrides = {}) {
  const routes = {
    '/api/auth/status': () => jsonResponse({
      auth_required: false,
      setup_required: false,
      password_auth: false,
      token_auth: false,
      authenticated: true
    }),
    '/api/protection': () => jsonResponse({ enabled: true, paused_indefinitely: false, remaining_secs: 0 }),
    '/api/stats': () => jsonResponse({ queries_total: 0, blocked_total: 0, upstreams: [] }),
    '/api/stats/summary': () => jsonResponse({ window_queries: 0, timeline: [], top_blocked: [], top_queried: [], top_clients: [], qtypes: [] }),
    '/api/stats/timeseries?hours=24&top=10': () => jsonResponse({ buckets: [] }),
    '/api/services': () => jsonResponse({
      services: [],
      blocked_services: [],
      service_schedules: [],
      safe_search_enabled: false,
      safe_search_engines: [],
      safe_search_catalog: []
    }),
    '/api/update/status': () => jsonResponse({
      current_version: '0.1.2',
      target: 'linux-x86_64',
      channel: 'stable',
      auto_check: false,
      allow_self_update: true,
      check_interval_secs: 86400,
      install_mode: 'managed_dir',
      apply_supported: true,
      apply_disabled_reason: '',
      state: 'idle',
      stage_message: '',
      error: '',
      update_available: false,
      latest_version: '',
      latest_tag: '',
      latest_prerelease: false,
      latest_html_url: '',
      latest_published_at: '',
      rollback_available: false,
      rollback_version: '',
      last_rollback_reason: '',
      last_check_ms: 0
    }),
    ...overrides
  };
  return async (url, opts) => {
    const key = `${(opts.method || 'GET').toUpperCase()} ${url}`;
    if (routes[key]) return routes[key](url, opts);
    if (routes[url]) return routes[url](url, opts);
    throw new Error(`Unexpected fetch: ${key}`);
  };
}

async function testConfigPreservesRichLists() {
  const initialConfig = {
    config_path: '/etc/nxdrop/config.toml',
    writable: true,
    server: { listen_udp: '127.0.0.1:5353', workers: 1, block_mode: 'null_ip' },
    upstreams: { policy: 'fastest', timeout_ms: 2000, servers: ['udp://1.1.1.1:53'], conditional: [] },
    cache: { shard_count: 16, max_entries_per_shard: 1024, stale_grace_secs: 30, stale_reply_ttl_secs: 5, min_ttl_secs: 0, max_ttl_secs: 86400 },
    rules: {
      update_interval_secs: 3600,
      lists_dir: '/var/lib/nxdrop/lists',
      custom_rules: [],
      lists: [
        {
          name: 'kids-allow',
          path: '/var/lib/nxdrop/lists/kids-allow.txt',
          url: 'https://lists.example.com/kids-allow.txt',
          enabled: false,
          whitelist: true,
          clients: ['192.168.1.50', 'Kids-iPad'],
          tags: ['kids', 'StrictMode']
        }
      ]
    },
    clients: [],
    admin: { enabled: true, listen: '127.0.0.1:8080', auth_token_set: false, auth_password_configured: false }
  };

  const { document, requests } = createHarness(defaultFetchRoutes({
    'GET /api/config': () => jsonResponse(initialConfig),
    'PUT /api/config': () => jsonResponse({ reloaded_rules: true, generation: 2, rule_count: 10, restart_required: false })
  }));
  await flushPromises();

  assert.equal(document.getElementById('cfgListsWrap'), null, '#cfgListsWrap must not exist');
  assert.equal(document.getElementById('addListBtn'), null, '#addListBtn must not exist');

  document.querySelector('.tab[data-tab="config"]').click();
  await flushPromises();

  const intervalInput = document.getElementById('cfg_rules_update_interval');
  assert.equal(intervalInput.value, '3600');
  intervalInput.value = '7200';

  document.getElementById('cfgSaveBtn').click();
  await flushPromises();

  const putReq = requests.find((r) => r.method === 'PUT' && r.url === '/api/config');
  assert.ok(putReq, 'expected PUT /api/config request');
  const payload = JSON.parse(putReq.body);
  assert.match(payload.toml, /update_interval_secs = 7200/);
  assert.match(payload.toml, /\[\[rules\.lists\]\]/);
  assert.match(payload.toml, /name = "kids-allow"/);
  assert.match(payload.toml, /path = "\/var\/lib\/nxdrop\/lists\/kids-allow\.txt"/);
  assert.match(payload.toml, /url = "https:\/\/lists\.example\.com\/kids-allow\.txt"/);
  assert.match(payload.toml, /enabled = false/);
  assert.match(payload.toml, /whitelist = true/);
  assert.match(payload.toml, /clients = \["192\.168\.1\.50", "Kids-iPad"\]/);
  assert.match(payload.toml, /tags = \["kids", "StrictMode"\]/);
}

async function testRulesListMetadataBadges() {
  const { document } = createHarness(defaultFetchRoutes({
    '/api/rules': () => jsonResponse({
      generation: 1,
      rule_count: 42,
      update_interval_secs: 3600,
      lists: [
        {
          name: 'kids-allow',
          path: 'lists/kids-allow.txt',
          url: 'https://lists.example.com/kids-allow.txt',
          enabled: false,
          whitelist: true,
          clients: ['Kids-iPad'],
          tags: ['StrictMode']
        },
        {
          name: 'default-list',
          path: 'lists/default.txt',
          url: 'https://lists.example.com/default.txt',
          enabled: true,
          whitelist: false,
          clients: [],
          tags: []
        }
      ],
      custom_rules: []
    }),
    '/api/lists/catalog': () => jsonResponse([])
  }));
  await flushPromises();

  document.querySelector('.tab[data-tab="rules"]').click();
  await flushPromises();

  const rows = document.querySelectorAll('#filterListsBody tr');
  assert.equal(rows.length, 2);

  const richBadges = rows[0].querySelectorAll('.list-meta-badges .badge');
  assert.equal(richBadges.length, 4);

  assert.equal(richBadges[0].textContent, 'Disabled');
  assert.ok(richBadges[0].classList.contains('b-idle'), 'Disabled badge must use b-idle');
  assert.ok(!richBadges[0].classList.contains('b-degraded'), 'Disabled badge must not use b-degraded');

  assert.equal(richBadges[1].textContent, 'Allowlist');
  assert.ok(richBadges[1].classList.contains('b-allow'), 'Allowlist badge must use b-allow');

  assert.equal(richBadges[2].textContent, 'client: Kids-iPad');
  assert.ok(richBadges[2].classList.contains('badge-scope'), 'client badge must have badge-scope');

  assert.equal(richBadges[3].textContent, 'tag: StrictMode');
  assert.ok(richBadges[3].classList.contains('badge-scope'), 'tag badge must have badge-scope');

  const richCodeCells = rows[0].querySelectorAll('.list-code-cell code');
  assert.equal(richCodeCells.length, 2);
  assert.equal(richCodeCells[0].getAttribute('title'), 'lists/kids-allow.txt');
  assert.equal(richCodeCells[1].getAttribute('title'), 'https://lists.example.com/kids-allow.txt');

  assert.equal(rows[1].querySelector('.list-meta-badges'), null, 'default list must render no .list-meta-badges');
}

async function testCategorizedCatalogUi() {
  let catalogPayload = [
    {
      id: 'privacy-a',
      name: 'Privacy A',
      category: 'Privacy',
      description: 'First privacy list',
      url: 'https://lists.example.com/privacy-a.txt',
      homepage: 'https://github.com/example/privacy-a',
      recommended: true,
      installed: false
    },
    {
      id: 'ads-a',
      name: 'Ads A',
      category: 'Ads',
      description: 'Ad blocker',
      url: 'https://lists.example.com/ads-a.txt',
      homepage: 'javascript:alert(1)',
      recommended: false,
      installed: true
    },
    {
      id: 'privacy-b',
      name: 'Privacy B',
      category: 'Privacy',
      description: 'Second privacy list',
      url: 'https://lists.example.com/privacy-b.txt',
      recommended: false,
      installed: false
    }
  ];
  let listsPayload = [
    {
      name: 'ads-a',
      path: 'lists/unrelated.txt',
      url: 'https://internal.example/unrelated.txt'
    },
    {
      name: '',
      path: 'lists/unnamed.txt',
      url: 'https://lists.example.com/ads-a.txt'
    }
  ];

  const { document } = createHarness(defaultFetchRoutes({
    '/api/rules': () => jsonResponse({
      generation: 1,
      rule_count: 100,
      update_interval_secs: 3600,
      lists: listsPayload,
      custom_rules: []
    }),
    '/api/lists/catalog': () => jsonResponse(catalogPayload)
  }));
  await flushPromises();

  document.querySelector('.tab[data-tab="rules"]').click();
  await flushPromises();

  const categoryHeadings = document.querySelectorAll('#catalogList .catalog-category-head h3').map((h) => h.textContent);
  assert.deepEqual(categoryHeadings, ['Privacy', 'Ads']);

  const pills = document.querySelectorAll('#catalogFilterBar .catalog-pill');
  assert.equal(pills.length, 3);
  assert.equal(pills[0].dataset.catalogCategory, 'all');
  assert.equal(pills[0].getAttribute('aria-pressed'), 'true');
  assert.equal(pills[0].querySelector('.catalog-pill-count').textContent, '3');
  assert.equal(pills[1].dataset.catalogCategory, 'Privacy');
  assert.equal(pills[1].getAttribute('aria-pressed'), 'false');
  assert.equal(pills[1].querySelector('.catalog-pill-count').textContent, '2');
  assert.equal(pills[2].dataset.catalogCategory, 'Ads');
  assert.equal(pills[2].getAttribute('aria-pressed'), 'false');
  assert.equal(pills[2].querySelector('.catalog-pill-count').textContent, '1');

  const adsCard = document.querySelectorAll('#catalogList .catalog-card')[2];
  assert.equal(adsCard.querySelector('.b-installed').textContent, 'Installed');
  assert.equal(adsCard.querySelector('[data-del-list]'), null, 'must omit Remove when matched list has empty name');
  assert.equal(adsCard.querySelector('.catalog-source-link'), null, 'must omit non-https homepage links');

  const privacyCard = document.querySelectorAll('#catalogList .catalog-card')[0];
  const srcLink = privacyCard.querySelector('.catalog-source-link');
  assert.ok(srcLink, 'expected Source link for https homepage');
  assert.equal(srcLink.getAttribute('href'), 'https://github.com/example/privacy-a');
  assert.equal(srcLink.getAttribute('target'), '_blank');
  assert.equal(srcLink.getAttribute('rel'), 'noopener noreferrer');

  listsPayload = [
    {
      name: 'ads-a',
      path: 'lists/unrelated.txt',
      url: 'https://internal.example/unrelated.txt'
    },
    {
      name: 'ads-custom-alias',
      path: 'lists/ads-custom-alias.txt',
      url: 'https://lists.example.com/ads-a.txt'
    }
  ];
  document.getElementById('refreshBtn').click();
  await flushPromises();
  const adsAliasBtn = document.querySelectorAll('#catalogList .catalog-card')[2].querySelector('[data-del-list]');
  assert.ok(adsAliasBtn, 'expected Remove button bound to exact URL match');
  assert.equal(adsAliasBtn.dataset.delList, 'ads-custom-alias');

  const refreshedPills = document.querySelectorAll('#catalogFilterBar .catalog-pill');
  refreshedPills[1].click();
  const afterPrivacy = document.querySelectorAll('#catalogFilterBar .catalog-pill');
  assert.equal(afterPrivacy[0].getAttribute('aria-pressed'), 'false');
  assert.equal(afterPrivacy[1].getAttribute('aria-pressed'), 'true');
  assert.deepEqual(
    document.querySelectorAll('#catalogList .catalog-category-head h3').map((h) => h.textContent),
    ['Privacy']
  );
  assert.equal(document.querySelectorAll('#catalogList .catalog-card').length, 2);

  afterPrivacy[0].click();
  assert.deepEqual(
    document.querySelectorAll('#catalogList .catalog-category-head h3').map((h) => h.textContent),
    ['Privacy', 'Ads']
  );
  assert.equal(document.querySelectorAll('#catalogList .catalog-card').length, 3);

  catalogPayload = [];
  listsPayload = [];
  document.getElementById('refreshBtn').click();
  await flushPromises();
  assert.ok(document.getElementById('catalogFilterBar').classList.contains('hidden'));
  assert.ok(document.getElementById('installStarterBtn').classList.contains('hidden'));
}

async function testInFlightConcurrencyAndRecovery() {
  const catalog = [
    {
      id: 'rec-1',
      name: 'Rec One',
      category: 'Privacy',
      description: 'First recommended',
      url: 'https://lists.example.com/rec-1.txt',
      recommended: true,
      installed: false
    },
    {
      id: 'rec-2',
      name: 'Rec Two',
      category: 'Security',
      description: 'Second recommended',
      url: 'https://lists.example.com/rec-2.txt',
      recommended: true,
      installed: false
    },
    {
      id: 'installed-1',
      name: 'Installed One',
      category: 'Privacy',
      description: 'Already installed',
      url: 'https://lists.example.com/installed-1.txt',
      recommended: false,
      installed: true
    }
  ];
  const installedLists = [
    { name: 'installed-1', path: 'lists/installed-1.txt', url: 'https://lists.example.com/installed-1.txt' }
  ];

  let failRulesRefresh = false;
  let refreshGate = null;
  const installGates = new Map();
  let deleteGate = null;

  const { document, requests } = createHarness(defaultFetchRoutes({
    'GET /api/rules': async () => {
      if (refreshGate) await refreshGate.promise;
      if (failRulesRefresh) return jsonResponse({ error: 'boom' }, 500);
      return jsonResponse({
        generation: 1,
        rule_count: 10,
        update_interval_secs: 3600,
        lists: installedLists,
        custom_rules: []
      });
    },
    'GET /api/lists/catalog': () => jsonResponse(catalog),
    'POST /api/lists': async (_, opts) => {
      const { id } = JSON.parse(opts.body);
      const gate = installGates.get(id);
      if (gate) await gate.promise;
      return jsonResponse({ generation: 2, rule_count: 20 });
    },
    'DELETE /api/lists': async () => {
      if (deleteGate) await deleteGate.promise;
      return jsonResponse({ generation: 3, rule_count: 5 });
    }
  }));
  await flushPromises();

  document.querySelector('.tab[data-tab="rules"]').click();
  await flushPromises();

  const rec1Gate = deferred();
  installGates.set('rec-1', rec1Gate);

  const installBtn = document.querySelector('[data-install-catalog="rec-1"]');
  installBtn.click();
  assert.equal(document.querySelector('[data-install-catalog="rec-1"]').disabled, true);
  assert.equal(document.querySelector('[data-install-catalog="rec-1"]').textContent, 'Downloading...');

  document.querySelector('[data-install-catalog="rec-1"]').dispatchEvent({
    type: 'click',
    target: document.querySelector('[data-install-catalog="rec-1"]')
  });
  await flushPromises();
  const rec1Posts = requests.filter((r) => r.method === 'POST' && r.url === '/api/lists');
  assert.equal(rec1Posts.length, 1, 'duplicate install click must not send second POST');

  document.querySelector('[data-catalog-category="Privacy"]').click();
  const midFlightBtn = document.querySelector('[data-install-catalog="rec-1"]');
  assert.ok(midFlightBtn, 'rec-1 card should be visible in Privacy');
  assert.equal(midFlightBtn.disabled, true);
  assert.equal(midFlightBtn.textContent, 'Downloading...');

  document.querySelector('[data-catalog-category="all"]').click();
  assert.equal(document.querySelector('[data-install-catalog="rec-1"]').disabled, true);
  assert.equal(document.querySelector('[data-install-catalog="rec-1"]').textContent, 'Downloading...');

  rec1Gate.resolve();
  await flushPromises();
  assert.equal(document.querySelector('[data-install-catalog="rec-1"]').disabled, false);
  assert.equal(document.querySelector('[data-install-catalog="rec-1"]').textContent, 'Install');

  deleteGate = deferred();
  const delBtn = document.querySelector('#catalogList [data-del-list="installed-1"]');
  delBtn.click();
  assert.equal(document.querySelector('#catalogList [data-del-list="installed-1"]').disabled, true);
  assert.equal(document.querySelector('#catalogList [data-del-list="installed-1"]').textContent, 'Removing...');

  document.querySelector('[data-catalog-category="Privacy"]').click();
  assert.equal(document.querySelector('#catalogList [data-del-list="installed-1"]').disabled, true);
  assert.equal(document.querySelector('#catalogList [data-del-list="installed-1"]').textContent, 'Removing...');

  deleteGate.resolve();
  deleteGate = null;
  await flushPromises();
  assert.equal(document.querySelector('#catalogList [data-del-list="installed-1"]').disabled, false);
  assert.equal(document.querySelector('#catalogList [data-del-list="installed-1"]').textContent, 'Remove');

  const starterGate1 = deferred();
  installGates.set('rec-1', starterGate1);
  installGates.set('rec-2', deferred());
  failRulesRefresh = true;

  const starterBtn = document.getElementById('installStarterBtn');
  starterBtn.click();
  assert.equal(starterBtn.disabled, true);
  assert.equal(starterBtn.textContent, 'Installing 1/2...');

  document.querySelector('[data-catalog-category="Privacy"]').click();
  assert.equal(starterBtn.disabled, true);
  assert.equal(starterBtn.textContent, 'Installing 1/2...');
  assert.equal(document.querySelector('[data-install-catalog="rec-1"]').disabled, true);
  assert.equal(document.querySelector('[data-install-catalog="rec-1"]').textContent, 'Downloading...');

  starterGate1.resolve();
  await flushPromises();
  assert.equal(starterBtn.disabled, true);
  assert.equal(starterBtn.textContent, 'Installing 2/2...');

  document.querySelector('[data-catalog-category="Security"]').click();
  assert.equal(document.querySelector('[data-install-catalog="rec-2"]').disabled, true);
  assert.equal(document.querySelector('[data-install-catalog="rec-2"]').textContent, 'Downloading...');

  refreshGate = deferred();
  installGates.get('rec-2').resolve();
  await flushPromises();
  document.querySelector('[data-catalog-category="all"]').click();
  assert.equal(starterBtn.disabled, true, 'starterBtn must stay disabled during final refreshRules()');

  const settledRefresh = refreshGate;
  refreshGate = null;
  settledRefresh.resolve();
  await flushPromises();
  assert.equal(starterBtn.disabled, false, 'starterBtn must recover when refreshRules() fails');
  assert.equal(starterBtn.textContent, 'Install Recommended Starter (2)');
  assert.ok(!starterBtn.classList.contains('hidden'));
  assert.equal(document.querySelector('[data-install-catalog="rec-2"]').disabled, false);
  assert.equal(document.querySelector('[data-install-catalog="rec-2"]').textContent, 'Install');
}

async function testUpdatesCardAndHeaderBadge() {
  let updateStatus = {
    current_version: '0.1.2',
    target: 'linux-x86_64',
    channel: 'stable',
    auto_check: false,
    allow_self_update: true,
    check_interval_secs: 86400,
    install_mode: 'check_only',
    apply_supported: false,
    apply_disabled_reason: 'disabled by NXDROP_DISABLE_SELF_UPDATE=1',
    state: 'idle',
    stage_message: '',
    error: '',
    update_available: true,
    latest_version: '0.2.0',
    latest_tag: 'v0.2.0',
    latest_prerelease: false,
    latest_html_url: 'https://github.com/R-Goc/nxdrop/releases/tag/v0.2.0',
    latest_published_at: '2026-02-01T00:00:00Z',
    rollback_available: true,
    rollback_version: '0.1.1',
    last_rollback_reason: 'Automatic rollback: previous update crashed before becoming healthy.',
    last_check_ms: 1700000000000
  };
  let reloaded = false;
  const { document, window } = createHarness(defaultFetchRoutes({
    'GET /api/update/status': () => jsonResponse(updateStatus),
    'GET /api/config': () => jsonResponse({
      config_path: '/etc/nxdrop/config.toml',
      writable: true,
      server: { listen_udp: '127.0.0.1:5353', workers: 1, block_mode: 'null_ip' },
      upstreams: { policy: 'fastest', timeout_ms: 2000, servers: ['udp://1.1.1.1:53'], conditional: [] },
      cache: { shard_count: 16, max_entries_per_shard: 1024, stale_grace_secs: 30, stale_reply_ttl_secs: 5, min_ttl_secs: 0, max_ttl_secs: 86400 },
      rules: { update_interval_secs: 3600, lists: [], custom_rules: [] },
      clients: [],
      admin: { enabled: true, listen: '127.0.0.1:8080' },
      updates: { allow_self_update: true, auto_check: true, check_interval_secs: 86400, channel: 'prerelease' }
    }),
    'POST /api/update/apply': () => {
      updateStatus = { ...updateStatus, apply_supported: true, state: 'restarting', stage_message: 'Restarting...' };
      return jsonResponse(updateStatus, 202);
    }
  }));
  window.location.reload = () => { reloaded = true; };
  await flushPromises();

  const badge = document.getElementById('updateAvailableBadge');
  assert.ok(!badge.classList.contains('hidden'), 'update badge should be visible when update_available is true');
  badge.click();
  await flushPromises();

  assert.ok(document.getElementById('view-config').classList.contains('active'), 'clicking badge should navigate to config tab');
  assert.equal(document.getElementById('updCurrentVersion').textContent, '0.1.2');
  assert.equal(document.getElementById('updTarget').textContent, 'linux-x86_64');
  assert.equal(document.getElementById('updLatestVersion').textContent, '0.2.0');
  assert.equal(document.getElementById('updLatestLink').getAttribute('href'), 'https://github.com/R-Goc/nxdrop/releases/tag/v0.2.0');
  assert.equal(document.getElementById('updApplyBtn').disabled, true, 'apply must be disabled when check_only');
  assert.ok(document.getElementById('updDisabledReason').textContent.includes('NXDROP_DISABLE_SELF_UPDATE=1'));
  assert.ok(!document.getElementById('updRollbackBtn').classList.contains('hidden'), 'rollback button should be visible');
  assert.equal(document.getElementById('updRollbackBtn').textContent, 'Rollback to 0.1.1');
  assert.ok(document.getElementById('updRollbackBanner').textContent.includes('Automatic rollback'));
  assert.equal(document.getElementById('cfg_upd_channel').value, 'prerelease');
  assert.equal(document.getElementById('cfg_upd_auto_check').checked, true);

  // Enable apply and verify restarting state triggers reconnect reload.
  updateStatus = { ...updateStatus, apply_supported: true, apply_disabled_reason: '', install_mode: 'managed_dir' };
  document.getElementById('refreshBtn').click();
  await flushPromises();
  assert.equal(document.getElementById('updApplyBtn').disabled, false);

  document.getElementById('updApplyBtn').click();
  await flushPromises();
  assert.equal(reloaded, false, 'should not reload immediately before reconnect grace/disconnect');

  // Structured update settings must hide in Raw TOML mode.
  document.getElementById('modeTomlBtn').click();
  assert.ok(document.getElementById('updSettingsWrap').classList.contains('hidden'), 'update settings should hide in Raw TOML mode');
  document.getElementById('modeFormBtn').click();
  assert.ok(!document.getElementById('updSettingsWrap').classList.contains('hidden'), 'update settings should show in Structured Form mode');
}

await testConfigPreservesRichLists();
await testRulesListMetadataBadges();
await testCategorizedCatalogUi();
await testInFlightConcurrencyAndRecovery();
await testUpdatesCardAndHeaderBadge();
console.log('test_web_ui.mjs: all 5 tests passed');
