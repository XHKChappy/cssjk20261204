(()=>{
'use strict';
const $ = s => document.querySelector(s);
const $$ = s => document.querySelectorAll(s);
const app = $('#app');

let username = '';
let vaultPass = localStorage.getItem('pdb_vault_pass') || '';
let vaultKey = null;
let settingsToken = sessionStorage.getItem('pdb_settings_token') || '';
let drives = [];
let folders = [];
let files = [];
let articles = [];
let currentTab = 'home';
let selectedArticle = null;
let settingsUnlocked = !!settingsToken;
let settingsUsername = '';
let siteName = 'Personal Database';

// Utility functions
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const copyText = async t => {
  try {
    await navigator.clipboard.writeText(t);
    toast('提示词已复制');
  } catch {
    const x = document.createElement('textarea');
    x.value = t;
    document.body.append(x);
    x.select();
    document.execCommand('copy');
    x.remove();
    toast('提示词已复制');
  }
};

const toast = (m, duration = 3500) => {
  const e = document.createElement('div');
  e.className = 'toast';
  e.textContent = m;
  document.body.append(e);
  setTimeout(() => e.remove(), duration);
};

async function promptSettingsUnlock(reason = '此操作需要验证管理员设置密码以进行安全授权') {
  return new Promise((resolve) => {
    let closed = false;
    const defaultUn = settingsUsername || 'settings-admin';
    const formHtml = `
      <div style="margin-top:8px">
        <p class="muted" style="margin-bottom:12px">${esc(reason)}</p>
        <div class="field">
          <label>设置管理员用户名</label>
          <input id="prompt-sun" autocomplete="username" value="${esc(defaultUn)}">
        </div>
        <div class="field">
          <label>设置管理员密码</label>
          <input id="prompt-spw" type="password" autocomplete="current-password" placeholder="请输入管理员设置二次密码">
        </div>
        <div id="prompt-unlock-err" class="notice bad hidden" style="margin-top:8px"></div>
      </div>
    `;

    const m = modal('管理员设置二次解锁', formHtml, [
      {
        label: '验证并继续',
        cls: '',
        fn: async () => {
          const un = m.querySelector('#prompt-sun')?.value?.trim();
          const pw = m.querySelector('#prompt-spw')?.value;
          const errEl = m.querySelector('#prompt-unlock-err');
          if (!un || !pw) {
            if (errEl) { errEl.textContent = '请输入用户名和密码'; errEl.classList.remove('hidden'); }
            return;
          }
          try {
            const r = await post('/api/settings/unlock', { username: un, password: pw }, { silentToast: true });
            settingsToken = r.token;
            settingsUnlocked = true;
            try { sessionStorage.setItem('pdb_settings_token', r.token); } catch {}
            toast('管理员设置已解锁 (有效期 10 分钟)');
            closed = true;
            m.remove();
            resolve(true);
          } catch (e) {
            if (errEl) { errEl.textContent = e.message || '解锁失败'; errEl.classList.remove('hidden'); }
          }
        }
      }
    ]);

    const closeBtn = m.querySelector('[data-close]');
    if (closeBtn) {
      const orig = closeBtn.onclick;
      closeBtn.onclick = (e) => {
        if (!closed) { closed = true; resolve(false); }
        if (orig) orig.call(closeBtn, e);
      };
    }
  });
}

async function api(path, opt = {}) {
  const h = new Headers(opt.headers || {});
  if (opt.body && !(opt.body instanceof FormData) && !h.has('content-type')) {
    h.set('content-type', 'application/json');
  }
  if (settingsToken) {
    h.set('x-settings-token', settingsToken);
  }
  const r = await fetch(path, { ...opt, headers: h, credentials: 'same-origin' });
  let d;
  try {
    d = await r.json();
  } catch {
    throw Error(`服务器返回非 JSON（${r.status}）`);
  }
  if (!r.ok) {
    if (d.error === 'SETTINGS_UNLOCK_REQUIRED' && !opt._isRetry) {
      const unlocked = await promptSettingsUnlock(d.message || '该操作需要先解锁管理员设置密码');
      if (unlocked) {
        return api(path, { ...opt, _isRetry: true });
      }
    }
    const e = Error(d.message || d.error || `HTTP ${r.status}`);
    e.data = d;
    e.status = r.status;
    throw e;
  }
  if (opt.method && opt.method.toUpperCase() !== 'GET' && !opt.silentToast) {
    toast('操作成功');
  }
  return d;
}

const post = (p, b, opt = {}) => api(p, { method: 'POST', body: JSON.stringify(b), ...opt });

function modal(title, body, buttons = []) {
  const m = document.createElement('div');
  m.className = 'modal';
  m.innerHTML = `<div class="modalbox">
    <div class="row" style="justify-content:space-between">
      <h2>${esc(title)}</h2>
      <button class="secondary" data-close>关闭</button>
    </div>
    ${body}
    <div class="actions" style="margin-top:16px">
      ${buttons.map((b, i) => `<button data-btn="${i}" class="${b.cls || ''}">${esc(b.label)}</button>`).join('')}
    </div>
  </div>`;
  document.body.append(m);
  m.querySelector('[data-close]').onclick = () => m.remove();
  buttons.forEach((b, i) => {
    const btn = m.querySelector(`[data-btn="${i}"]`);
    if (btn) btn.onclick = () => b.fn(m);
  });
  return m;
}

// Cryptography & Transparent Vault Persistence (NO POPUP LOOPS)
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b)));
const un64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function deriveKey(pass) {
  const mat = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: new TextEncoder().encode('PDB-CLIENT-VAULT-V1'), iterations:310000, hash: 'SHA-256' },
    mat,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptObj(o) {
  if (!vaultKey) throw Error('浏览器端私密密钥尚未初始化');
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const c = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, vaultKey, new TextEncoder().encode(JSON.stringify(o)));
  return 'v1.' + b64(iv) + '.' + b64(c);
}

async function decryptObj(s) {
  if (!vaultKey || !s || s === 'PENDING') return {};
  try {
    const [v, iv, c] = s.split('.');
    if (v !== 'v1') return {};
    const p = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: un64(iv) }, vaultKey, un64(c));
    return JSON.parse(new TextDecoder().decode(p));
  } catch {
    return { __locked: true };
  }
}

async function encryptFileBlob(file) {
  if (!vaultKey) throw Error('浏览器端私密密钥尚未初始化');
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = await file.arrayBuffer();
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, vaultKey, plain);
  const head = new Uint8Array([80, 68, 66, 49, ...iv]);
  const out = new Uint8Array(head.length + cipher.byteLength);
  out.set(head, 0);
  out.set(new Uint8Array(cipher), head.length);
  return new Blob([out], { type: 'application/octet-stream' });
}

async function decryptFileBlob(blob) {
  if (!vaultKey) throw Error('浏览器端私密密钥尚未初始化');
  const buf = new Uint8Array(await blob.arrayBuffer());
  if (buf.length < 32 || String.fromCharCode(...buf.slice(0, 4)) !== 'PDB1') {
    throw Error('文件密文头无效，可能不是本系统加密文件');
  }
  const iv = buf.slice(4, 16);
  const cipher = buf.slice(16);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv }, vaultKey, cipher);
}

// Transparent Vault Management: Auto-load from localStorage, no recurring modal popups
async function initVault(explicitPassword = null) {
  const p = explicitPassword || vaultPass;
  if (!p) {
    return false;
  }
  try {
    const derived = await deriveKey(p);
    const r = await api('/api/vault/verifier');
    if (!r.verifier) {
      // First time vault initialization: save verifier
      vaultKey = derived;
      vaultPass = p;
      const verifier = await encryptObj({ marker: 'PDB-VAULT-VERIFIED-V1' });
      await post('/api/vault/verifier', { verifier });
      localStorage.setItem('pdb_vault_pass', p);
      return true;
    } else {
      // Test decryption against stored verifier
      const [v, iv, c] = r.verifier.split('.');
      if (v === 'v1') {
        const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: un64(iv) }, derived, un64(c));
        const marker = JSON.parse(new TextDecoder().decode(decrypted));
        if (marker.marker === 'PDB-VAULT-VERIFIED-V1') {
          vaultKey = derived;
          vaultPass = p;
          localStorage.setItem('pdb_vault_pass', p);
          return true;
        }
      }
      return false;
    }
  } catch (err) {
    console.warn('Vault auto-initialization check:', err);
    return false;
  }
}

// User-initiated Vault Password Modal (only when user explicitly clicks or on first-time setup)
function openVaultSettingsModal() {
  const m = modal(
    '私密索引口令设置与维护',
    `<p class="muted small">元数据与文件在浏览器通过 AES-GCM 本地加密，口令存储于当前浏览器本地缓存 (localStorage) 自动维护，无需每次弹窗。</p>
    <div class="field">
      <label>私密索引口令（至少 8 位）</label>
      <input id="modal-vault-pw" type="password" value="${esc(vaultPass)}" placeholder="设置或修改私密索引口令">
    </div>
    <div class="notice">口令不保存在服务器。如果修改为新口令，系统会自动验证并更新本地持久化缓存。</div>`,
    [
      {
        label: '保存并解锁',
        fn: async dlg => {
          const p = dlg.querySelector('#modal-vault-pw').value;
          if (p.length < 8) return toast('口令至少 8 位');
          const ok = await initVault(p);
          if (ok) {
            dlg.remove();
            toast('私密索引口令验证成功并已本地持久化');
            await loadAll();
            render();
          } else {
            toast('口令验证失败，无法解密服务器已有数据验证器');
          }
        }
      },
      {
        label: '清除本地缓存',
        cls: 'secondary',
        fn: dlg => {
          localStorage.removeItem('pdb_vault_pass');
          vaultPass = '';
          vaultKey = null;
          dlg.remove();
          toast('已清除本地口令缓存');
          render();
        }
      }
    ]
  );
}

// ----------------------------------------------------
// AI Query Scheduling Architecture
// 「本地知识库智能检索调度专家」
// ----------------------------------------------------
class AIQueryScheduler {
  constructor(options = {}) {
    this.options = options;
    this.round = 0;
    this.maxRounds = 5;
    this.history = [];
    this.currentCandidates = [];
  }

  // Build full structured metadata snapshot with strict credibility tiering
  async buildSnapshot() {
    const panelsList = folders.map(f => {
      const fFiles = files.filter(x => x.folder_code === f.folder_code).length;
      const fArticles = articles.filter(x => x.folder_code === f.folder_code).length;
      return {
        folder_code: f.folder_code,
        name: f.name,
        description: f.description || '',
        file_count: fFiles,
        article_count: fArticles
      };
    });

    const fullResourceList = [];

    // Decrypt all files
    for (const f of files) {
      if (!f.meta) {
        f.meta = await decryptObj(f.metadata_cipher);
      }
      const localTime = new Date(f.created_at).toLocaleString('sv-SE', { timeZone: 'Asia/Shanghai', hour12: false }).replace(' ', 'T');
      fullResourceList.push({
        rid: f.file_id,
        resource_type: 'file',
        panel: f.folder_code,
        category: f.meta?.category || f.category || '',
        filename: f.meta?.filename || f.source_name || f.file_id,
        extension: f.extension || '',
        upload_time: localTime,
        tag_ai: f.meta?.tag_ai || (f.meta?.tags || []).slice(0, 5),
        tag_human: f.meta?.tag_human || (f.meta?.tags || []).slice(5),
        summary_ai: f.meta?.summary_ai || f.meta?.summary || '',
        summary_human: f.meta?.summary_human || '',
        custom_meta: f.meta?.custom_fields || {},
        related_ids: f.related_ids || []
      });
    }

    // Decrypt all articles
    for (const a of articles) {
      if (!a.draft) {
        a.draft = await decryptObj(a.content_cipher);
      }
      const localTime = new Date(a.updated_at || a.created_at || Date.now()).toLocaleString('sv-SE', { timeZone: 'Asia/Shanghai', hour12: false }).replace(' ', 'T');
      fullResourceList.push({
        rid: a.article_id,
        resource_type: 'article',
        panel: a.folder_code,
        category: '文章',
        filename: a.draft?.title || a.article_id,
        extension: a.syntax || 'markdown',
        upload_time: localTime,
        tag_ai: a.draft?.tag_ai || [],
        tag_human: a.draft?.tag_human || [],
        summary_ai: a.draft?.summary_ai || '',
        summary_human: a.draft?.summary_human || (a.draft?.body || '').slice(0, 150),
        custom_meta: a.draft?.custom_meta || {},
        related_ids: a.attachment_ids || []
      });
    }

    return {
      resource_total: fullResourceList.length,
      file_count: files.length,
      article_count: articles.length,
      panel_list: panelsList,
      full_resource_meta_list: fullResourceList
    };
  }

  // Construct system prompt with strict credibility tiering & JSON protocol
  getSystemPrompt() {
    return `你作为「本地知识库智能检索调度专家」，面对的是一个包含文件和文章的本地知识库。
你的核心任务是根据用户的自然语言查询线索，在全局元数据快照中进行多轮规划与智能调度。

【信用等级分级体系（严格遵守）】：
1. 高可信（绝对事实）：
   - 板块名称与板块归属（panel_list 及 resource.panel）
   - 文件/文章总清单与统计数据、资源的客观物理存在性
2. 次可信（AI概括/标签）：
   - 外部 AI 录入时生成的标签 (tag_ai) 与 AI 内容概括 (summary_ai)
3. 低可信（人工记录）：
   - 人工手动填写的标签 (tag_human)、人工摘要 (summary_human)
   - 人工上传时间 (upload_time，用户记忆极易产生数月或数年的偏差，切勿强行作为单一绝对排他条件)
   - 自定义字段 (custom_meta)

【调度输出协议规范】：
你必须且仅允许输出合法的 JSON 对象，格式如下：
{
  "think_process": "详细思考过程：分析用户查询意图，权衡高可信(板块)、次可信(AI分析)与低可信(时间/人工)信息...",
  "action": "search_rule" | "stop",
  "search_rule": {
    "weight_config": {
      "panel_match": 1.0,
      "tag_ai": 0.8,
      "summary_ai": 0.8,
      "tag_human": 0.4,
      "summary_human": 0.4,
      "time_range": 0.3,
      "custom_meta": 0.4
    },
    "query_hints": {
      "panels": ["板块代码"],
      "keywords": ["关键词1", "关键词2"],
      "time_start": "YYYY-MM-DD",
      "time_end": "YYYY-MM-DD"
    },
    "expand_relation": true
  },
  "stop": {
    "reason": "已精准定位目标或候选项已收敛",
    "result_rids": ["资源ID1", "资源ID2"]
  }
}
注意：严禁输出任何 markdown 标记外的闲聊废话。不得提出任何写、删、修改操作，所有操作均为本地安全查询。`;
  }

  // Local Rule Engine: executes search_rule against snapshot
  evaluateRule(rule, snapshot) {
    const weights = rule?.weight_config || {
      panel_match: 1.0,
      tag_ai: 0.8,
      summary_ai: 0.8,
      tag_human: 0.4,
      summary_human: 0.4,
      time_range: 0.3,
      custom_meta: 0.4
    };
    const hints = rule?.query_hints || {};
    const panels = (hints.panels || []).map(p => p.trim().toUpperCase());
    const keywords = (hints.keywords || []).map(k => String(k).trim().toLowerCase()).filter(Boolean);
    const timeStart = hints.time_start || '';
    const timeEnd = hints.time_end || '';

    const scored = [];

    for (const item of snapshot.full_resource_meta_list) {
      let score = 0;
      let matched = false;

      // 1. Panel match (High credibility)
      if (panels.length > 0) {
        if (panels.includes(item.panel.toUpperCase())) {
          score += (weights.panel_match || 1.0) * 10;
          matched = true;
        }
      }

      // 2. Keyword matching across tiers
      if (keywords.length > 0) {
        let kwHit = false;
        const tagAiText = (item.tag_ai || []).join(' ').toLowerCase();
        const summaryAiText = (item.summary_ai || '').toLowerCase();
        const tagHumanText = (item.tag_human || []).join(' ').toLowerCase();
        const summaryHumanText = (item.summary_human || '').toLowerCase();
        const customText = JSON.stringify(item.custom_meta || {}).toLowerCase();
        const nameText = (item.filename || '').toLowerCase();

        for (const kw of keywords) {
          if (nameText.includes(kw)) {
            score += 8;
            kwHit = true;
          }
          if (tagAiText.includes(kw)) {
            score += (weights.tag_ai || 0.8) * 6;
            kwHit = true;
          }
          if (summaryAiText.includes(kw)) {
            score += (weights.summary_ai || 0.8) * 5;
            kwHit = true;
          }
          if (tagHumanText.includes(kw)) {
            score += (weights.tag_human || 0.4) * 3;
            kwHit = true;
          }
          if (summaryHumanText.includes(kw)) {
            score += (weights.summary_human || 0.4) * 3;
            kwHit = true;
          }
          if (customText.includes(kw)) {
            score += (weights.custom_meta || 0.4) * 2;
            kwHit = true;
          }
        }
        if (kwHit) matched = true;
      }

      // 3. Time matching (Low credibility weight)
      if (timeStart || timeEnd) {
        const itemTime = item.upload_time;
        let timeHit = true;
        if (timeStart && itemTime < timeStart) timeHit = false;
        if (timeEnd && itemTime > timeEnd) timeHit = false;
        if (timeHit) {
          score += (weights.time_range || 0.3) * 4;
        }
      }

      // If no panels or keywords specified, give baseline
      if (panels.length === 0 && keywords.length === 0) {
        score += 1;
        matched = true;
      }

      if (matched || score > 0) {
        scored.push({ item, score });
      }
    }

    // Sort descending by score
    scored.sort((a, b) => b.score - a.score);

    // Expand 1-layer relations if requested
    let results = scored.map(s => s.item);
    if (rule?.expand_relation && results.length > 0) {
      const topRids = new Set(results.slice(0, 10).map(r => r.rid));
      const relatedRids = new Set();
      for (const item of results.slice(0, 10)) {
        for (const rel of item.related_ids || []) {
          if (!topRids.has(rel)) relatedRids.add(rel);
        }
      }
      if (relatedRids.size > 0) {
        const extra = snapshot.full_resource_meta_list.filter(x => relatedRids.has(x.rid));
        results = [...results, ...extra];
      }
    }

    return results;
  }

  // Local fallback planner when external LLM is not configured
  generateFallbackPlan(userQuery, feedback, snapshot, previousCount) {
    const query = (userQuery + ' ' + (feedback || '')).toLowerCase();
    const tokens = query.split(/[\s,，;；:：。！？\-_]+/).filter(x => x.length > 1);

    // Find potential panel matches
    const matchedPanels = snapshot.panel_list
      .filter(p => query.includes(p.name.toLowerCase()) || query.includes(p.folder_code.toLowerCase()))
      .map(p => p.folder_code);

    const isTooBroad = previousCount > 20;

    return {
      think_process: `本地备用智能调度器：分析查询关键词 [${tokens.join(', ')}]，高可信板块匹配：[${matchedPanels.join(', ') || '全局'}]。` +
        (isTooBroad ? `上一轮候选数 (${previousCount} > 20) 过多，收紧匹配规则，提高次可信AI特征权重。` : '执行加权相关度检索。'),
      action: 'search_rule',
      search_rule: {
        weight_config: {
          panel_match: 1.0,
          tag_ai: isTooBroad ? 0.9 : 0.8,
          summary_ai: isTooBroad ? 0.9 : 0.8,
          tag_human: isTooBroad ? 0.2 : 0.4,
          summary_human: isTooBroad ? 0.2 : 0.4,
          time_range: 0.3,
          custom_meta: 0.3
        },
        query_hints: {
          panels: matchedPanels,
          keywords: tokens.slice(0, isTooBroad ? 3 : 5),
          time_start: '',
          time_end: ''
        },
        expand_relation: true
      }
    };
  }

  // Execute one scheduling step with external LLM or local fallback
  async scheduleStep(userQuery, userFeedback = '', cfg = null) {
    this.round++;
    const snapshot = await this.buildSnapshot();

    let decision = null;
    const previousCount = this.currentCandidates.length;

    if (cfg && cfg.url && cfg.key && cfg.model) {
      try {
        const payloadPrompt = `【用户自然语言检索线索】：${userQuery}
【当前调度轮次】：第 ${this.round} / ${this.maxRounds} 轮
【用户最近反馈/新线索】：${userFeedback || '无'}
【上一轮候选数量】：${previousCount}
${previousCount > 20 ? '【注意】：上一轮筛选结果超过 20 个（' + previousCount + '），请严格利用高可信（板块）与次可信（AI概括/标签）收紧条件并剔除低可信模糊干扰！' : ''}

【知识库元数据全局快照】：
${JSON.stringify({
  resource_total: snapshot.resource_total,
  file_count: snapshot.file_count,
  article_count: snapshot.article_count,
  panel_list: snapshot.panel_list,
  full_resource_meta_list: snapshot.full_resource_meta_list.slice(0, cfg.limit || 80)
}, null, 2)}

请严格按 JSON 格式输出决策：`;

        const r = await fetch(cfg.url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'authorization': 'Bearer ' + cfg.key },
          body: JSON.stringify({
            model: cfg.model,
            temperature: 0.2,
            messages: [
              { role: 'system', content: this.getSystemPrompt() },
              { role: 'user', content: payloadPrompt }
            ]
          })
        });

        const resData = await r.json();
        if (!r.ok) throw Error(resData.error?.message || `AI HTTP ${r.status}`);

        let content = resData.choices?.[0]?.message?.content || '';
        content = content.replace(/^```(?:json)?/i, '').replace(/```$/i, '').trim();
        decision = JSON.parse(content);
      } catch (err) {
        console.warn('External AI call failed, falling back to local scheduler:', err);
      }
    }

    if (!decision) {
      decision = this.generateFallbackPlan(userQuery, userFeedback, snapshot, previousCount);
    }

    this.history.push({ round: this.round, decision });

    if (decision.action === 'stop' && decision.stop?.result_rids) {
      const ridSet = new Set(decision.stop.result_rids);
      this.currentCandidates = snapshot.full_resource_meta_list.filter(x => ridSet.has(x.rid));
      return {
        action: 'stop',
        reason: decision.stop.reason || '检索完成',
        candidates: this.currentCandidates,
        think_process: decision.think_process
      };
    }

    // Execute rule locally
    let candidates = this.evaluateRule(decision.search_rule, snapshot);
    this.currentCandidates = candidates;

    // Check Candidate count logic:
    // If candidates > 20, scheduler needs to refine
    // If candidates <= 20, present to user and await feedback
    return {
      action: 'candidates',
      round: this.round,
      think_process: decision.think_process,
      candidates,
      count: candidates.length,
      needsRefinement: candidates.length > 20
    };
  }
}

// ----------------------------------------------------
// UI Views and Templates
// ----------------------------------------------------

async function session() {
  const install = await api('/api/installation/status');
  if (!install.db_bound || !install.migrations_applied) {
    installerView(install);
    return;
  }
  const s = await api('/api/session');
  if (!s.initialized) {
    authView(true);
    return;
  }
  if (!s.authenticated) {
    authView(false);
    return;
  }
  username = s.username;
  if (s.settings_username) {
    settingsUsername = s.settings_username;
  }
  if (s.settings_unlocked) {
    settingsUnlocked = true;
  }
  await afterLogin();
}

async function afterLogin() {
  await loadAll();
  // Attempt silent vault unlock from localStorage
  if (vaultPass && !vaultKey) {
    await initVault(vaultPass);
  }
  render();
}

async function loadAll() {
  const [d, fo, a, st] = await Promise.all([
    api('/api/drives').catch(() => ({ items: [] })),
    api('/api/folders').catch(() => ({ items: [] })),
    api('/api/articles').catch(() => ({ items: [] })),
    api('/api/settings').catch(() => ({ settings: {} }))
  ]);
  drives = d.items || [];
  folders = fo.items || [];
  articles = a.items || [];
  siteName = st.settings?.site_name || 'Personal Database';

  files = [];
  for (let offset = 0; offset < 5000; offset += 500) {
    try {
      const f = await api(`/api/files?limit=500&offset=${offset}`);
      files.push(...(f.items || []));
      if (!f.items || f.items.length < 500) break;
    } catch {
      break;
    }
  }
}

function header() {
  const base = [
    ['home', '总览'],
    ['drives', '网盘概况'],
    ['files', '文件管理'],
    ['articles', '文章'],
    ['search', '智能检索调度'],
    ['settings', '系统设置'],
    ['logs', '操作日志']
  ];
  const boards = folders.map(f => ['board:' + f.folder_code, f.name]);

  return `<header class="top">
    <div class="brand">
      <div class="logo">PD</div>
      <div>
        <h1 id="siteheading">${esc(siteName || 'Personal Database')}</h1>
        <small>个人分布式数据库 · ${esc(username)}</small>
      </div>
    </div>
    <div class="userbar">
      <span>上海时间 · ${new Date().toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false })}</span>
      <button class="secondary" id="vaultconfigbtn">${vaultKey ? '🔒 索引口令已激活' : '🔓 设置索引口令'}</button>
      <button class="secondary" id="logout">退出</button>
    </div>
  </header>
  <nav class="tabs wp-tabs">
    ${base.map(([id, n]) => `<button class="tab ${currentTab === id ? 'active' : ''}" data-tab="${id}">${n}</button>`).join('')}
    ${boards.map(([id, n]) => `<button class="tab ${currentTab === id ? 'active' : ''}" data-tab="${id}">${esc(n)}</button>`).join('')}
  </nav>`;
}

function driveLabel(id) {
  return drives.find(x => x.id === id)?.name || id;
}

function render() {
  let body = '';
  if (currentTab === 'home') body = homeView();
  else if (currentTab === 'files') body = filesView();
  else if (currentTab === 'articles') body = articlesView();
  else if (currentTab === 'search') body = searchView();
  else if (currentTab === 'drives') body = drivesView();
  else if (currentTab === 'settings') body = settingsView();
  else if (currentTab === 'logs') body = logsView();
  else if (currentTab === 'article-editor') body = articleEditorView();
  else if (currentTab.startsWith('board:')) body = boardView(currentTab.slice(6));

  app.innerHTML = `<main class="shell">
    ${header()}
    ${body}
    <div class="footer">Private database · Worker does not store file blobs · Browser-side encrypted metadata</div>
  </main>`;

  // Tab navigation bindings
  $$('[data-tab]').forEach(b => {
    b.onclick = () => {
      const target = b.dataset.tab;
      currentTab = target;
      render();
    };
  });

  const logoutBtn = $('#logout');
  if (logoutBtn) {
    logoutBtn.onclick = async () => {
      settingsToken = '';
      settingsUnlocked = false;
      try { sessionStorage.removeItem('pdb_settings_token'); } catch {}
      await post('/api/logout', {});
      authView(false);
    };
  }

  const vaultBtn = $('#vaultconfigbtn');
  if (vaultBtn) {
    vaultBtn.onclick = () => openVaultSettingsModal();
  }

  bindView();
}

function homeView() {
  const data = drives.filter(d => d.drive_type === 'data');
  const rep = drives.filter(d => d.drive_type === 'replica');
  const bak = drives.filter(d => d.drive_type === 'backup');

  return `<section class="grid">
    <div class="card span-12">
      <div class="row" style="justify-content:space-between">
        <div>
          <h2>数据库概览</h2>
          <div class="muted small">中央 D1 保存强一致索引与浏览器加密元数据；二进制数据由分布式 PHP 网盘存储。</div>
        </div>
        <button id="refresh">刷新数据</button>
      </div>
      <div class="stats">
        <div class="stat"><b>${files.length}</b><span>文件记录</span></div>
        <div class="stat"><b>${articles.length}</b><span>文章记录</span></div>
        <div class="stat"><b>${folders.length}</b><span>知识板块</span></div>
        <div class="stat"><b>${data.length + rep.length + bak.length}</b><span>分布式网盘 (主/备/系统)</span></div>
      </div>
    </div>
    <div class="card span-7">
      <h2>网盘概况</h2>
      <div class="list">
        ${drives.length ? drives.map(d => `<div class="item">
          <div class="item-main">
            <div class="item-title">${esc(d.name)}</div>
            <div class="item-meta">${esc(d.id)} · 类型：<b>${esc(d.drive_type)}</b> · ${d.domains.length} 个备用域名</div>
          </div>
          <span class="pill ${d.enabled ? 'ok' : 'bad'}">${d.enabled ? '已启用' : '已停用'}</span>
        </div>`).join('') : '<div class="muted">尚未配置网盘，请前往系统设置添加。</div>'}
      </div>
    </div>
    <div class="card span-5">
      <h2>自动化与维护</h2>
      <div class="actions">
        <button id="quickupload">上传文件</button>
        <button class="secondary" id="quickhealth">网盘健康检测</button>
        <button class="secondary" id="quicksync">主备数据同步</button>
        <button class="secondary" id="quickbackup">生成全量备份 ZIP</button>
      </div>
      <div class="notice">
        <b>自动同步机制已生效</b><br>
        1. 实时同步：文件上传、修改元数据或移入回收站时，Worker 自动在后台同步至备用盘。<br>
        2. 被动定时调度：针对无 Cron 的虚拟主机，系统流量会自动检查并按计划执行备用盘同步与系统完整备份。
      </div>
    </div>
  </section>`;
}

function filesView() {
  return `<section class="grid">
    <div class="card span-12">
      <div class="row" style="justify-content:space-between">
        <div>
          <h2>文件管理</h2>
          <div class="muted small">元数据在浏览器透明解密；文件传输由浏览器直传加密 Blob。</div>
        </div>
        <div class="actions">
          <button id="newupload">＋ 上传文件</button>
          <button class="secondary" id="trashfiles">回收站</button>
        </div>
      </div>
      <div class="row" style="margin-top:14px">
        <div class="field" style="flex:1;min-width:220px">
          <label>本地实时搜索</label>
          <input id="fileq" placeholder="搜索文件名、标签、摘要、自定义字段…">
        </div>
        <div class="field" style="width:160px">
          <label>匹配模式</label>
          <select id="filemode">
            <option value="contains">模糊包含</option>
            <option value="exact">精确匹配</option>
          </select>
        </div>
        <div class="field" style="width:180px">
          <label>知识板块</label>
          <select id="filefolder">
            <option value="">全部板块</option>
            ${folders.map(f => `<option value="${esc(f.folder_code)}">${esc(f.name)} (${f.folder_code})</option>`).join('')}
          </select>
        </div>
        <button class="secondary" id="filterfiles">筛选</button>
      </div>
      <div id="filelist" class="list" style="margin-top:12px">${fileRows(files)}</div>
    </div>
  </section>`;
}

function fileRows(rows) {
  return rows.map(f => `<div class="item">
    <div class="item-main">
      <div class="item-title">${esc(f.meta?.filename || f.source_name || f.file_id)} <span class="pill">${esc(f.extension || 'bin')}</span></div>
      <div class="item-meta">
        <span class="code">${esc(f.file_id)}</span> · 所属板块：${esc(f.folder_code)} · 分类：${esc(f.meta?.category || f.category || '未分类')} · ${esc(f.created_at)} · ${(f.bytes / 1024).toFixed(1)} KB
      </div>
    </div>
    <div class="actions">
      <button class="secondary" data-file-detail="${f.file_id}">详情</button>
      <button class="secondary" data-file-download="${f.file_id}">下载解密</button>
      <button class="danger" data-file-delete="${f.file_id}">回收站</button>
    </div>
  </div>`).join('') || '<div class="muted">暂无文件记录。</div>';
}

function articlesView() {
  return `<section class="grid">
    <div class="card span-12">
      <div class="row" style="justify-content:space-between">
        <div>
          <h2>文章管理</h2>
          <div class="muted small">Markdown 与 HTML 多格式编辑；正文经本地 AES 加密保存，附件通过 32 位 ID 引用。</div>
        </div>
        <button id="newarticle">＋ 新建文章</button>
      </div>
      <div class="list" style="margin-top:14px">
        ${articles.map(a => `<div class="item">
          <div class="item-main">
            <div class="item-title">${esc(a.draft?.title || a.article_id)} <span class="pill">${esc(a.syntax || 'markdown')}</span></div>
            <div class="item-meta">板块：${esc(a.folder_code)} · 更新时间：${esc(a.updated_at)} · 附件关联：${a.attachment_ids?.length || 0} 个</div>
          </div>
          <button class="secondary" data-article-edit="${a.article_id}">编辑</button>
        </div>`).join('') || '<div class="muted">暂无文章。</div>'}
      </div>
    </div>
  </section>`;
}

function boardView(code) {
  const board = folders.find(f => f.folder_code === code);
  if (!board) return '<div class="card">板块不存在。</div>';
  const boardFiles = files.filter(f => f.folder_code === code);
  const boardArticles = articles.filter(a => a.folder_code === code);

  return `<section class="grid">
    <div class="card span-12">
      <div class="row" style="justify-content:space-between">
        <div>
          <h2>${esc(board.name)}</h2>
          <div class="muted small">${esc(board.description || '知识库板块')} · 编码 <b>${esc(code)}</b></div>
        </div>
        <button id="boardnewarticle">＋ 在此板块新建文章</button>
      </div>
      <div class="stats" style="margin-top:14px">
        <div class="stat"><b>${boardFiles.length}</b><span>文件数</span></div>
        <div class="stat"><b>${boardArticles.length}</b><span>文章数</span></div>
        <div class="stat"><b>${boardFiles.length + boardArticles.length}</b><span>总资源数</span></div>
      </div>
      <h3 style="margin-top:20px">文章清单</h3>
      <div class="list">
        ${boardArticles.map(a => `<div class="item">
          <div class="item-main">
            <b>${esc(a.draft?.title || a.article_id)}</b>
            <div class="item-meta">${esc(a.updated_at)} · 附件：${(a.attachment_ids || []).length} 个</div>
          </div>
          <button class="secondary" data-article-edit="${a.article_id}">编辑</button>
        </div>`).join('') || '<div class="muted">暂无文章</div>'}
      </div>
      <h3 style="margin-top:20px">文件清单</h3>
      <div class="list">${fileRows(boardFiles)}</div>
    </div>
  </section>`;
}

function articleEditorView() {
  const a = selectedArticle;
  return `<section class="grid">
    <div class="card span-12">
      <div class="row" style="justify-content:space-between">
        <div>
          <h2>${a ? '编辑文章' : '新建文章'}</h2>
          <div class="muted small">正文在浏览器端 AES 加密后保存，不会明文泄露。</div>
        </div>
        <div class="actions">
          <button class="secondary" id="articlecancel">返回文章列表</button>
          <button id="articlesave">保存文章</button>
        </div>
      </div>
      <div class="split" style="margin-top:14px">
        <div class="field">
          <label>所属板块 *</label>
          <select id="afolder">
            ${folders.map(f => `<option value="${f.folder_code}" ${a?.folder_code === f.folder_code ? 'selected' : ''}>${esc(f.name)} (${f.folder_code})</option>`).join('')}
          </select>
        </div>
        <div class="field">
          <label>正文格式</label>
          <select id="asyntax">
            <option value="markdown" ${a?.syntax !== 'html' ? 'selected' : ''}>Markdown</option>
            <option value="html" ${a?.syntax === 'html' ? 'selected' : ''}>HTML</option>
          </select>
        </div>
      </div>
      <div class="field">
        <label>文章标题 *</label>
        <input id="atitle" value="${esc(a?.draft?.title || '')}" placeholder="输入文章标题">
      </div>
      <div class="field">
        <label>文章正文</label>
        <textarea id="abody" style="min-height:360px" placeholder="Markdown 或 HTML 正文">${esc(a?.draft?.body || '')}</textarea>
      </div>
      <div class="field">
        <label>关联附件文件 ID（逗号分隔）</label>
        <input id="aids" value="${esc((a?.attachment_ids || []).join(','))}" placeholder="32 位文件 ID，用逗号分隔">
      </div>
      <div class="muted small">${a ? `文章 ID: ${esc(a.article_id)}` : '保存后由系统自动注册全局唯一 32 位 ID'}</div>
    </div>
  </section>`;
}

// ----------------------------------------------------
// Smart AI Query Scheduler View (Expert Persona UI)
// ----------------------------------------------------
let activeScheduler = null;

function searchView() {
  return `<section class="grid">
    <div class="card span-12">
      <div class="row" style="justify-content:space-between">
        <div>
          <h2>本地知识库智能检索调度专家</h2>
          <div class="muted small">
            遵循严格信用分级：高可信（板块/清单） > 次可信（AI概括/标签） > 低可信（人工记录/时间）。支持外部大模型接口与内置智能调度规则引擎。
          </div>
        </div>
        <button class="secondary" id="aicfg">配置 AI 模型接口</button>
      </div>

      <div class="two-col" style="margin-top:16px">
        <div>
          <div class="field">
            <label>自然语言检索线索</label>
            <textarea id="aiquery" style="min-height:90px" placeholder="例如：我想找 2026 年底关于电容器与电路设计的学习资料，好像是在学习板块，标签带有电子或物理..."></textarea>
          </div>
          <div class="actions">
            <button id="startaisearch">启动专家智能检索调度</button>
            <button class="secondary" id="resetaisearch">重置调度状态</button>
          </div>

          <div id="aischedulerstatus" style="margin-top:16px"></div>
          <div id="aifeedbackpanel" class="notice warn hidden" style="margin-top:14px">
            <b>候选确认与反馈交互：</b>
            <p id="aifeedbackmsg" style="margin:6px 0"></p>
            <div class="row" style="gap:8px;margin-top:8px">
              <button id="btnfoundtarget" class="ok">已找到目标资源</button>
              <input id="newclueinput" style="flex:1" placeholder="未完全命中？在此提供新线索或补充说明...">
              <button id="btnsubmitclue" class="secondary">提交新线索继续调度</button>
            </div>
          </div>

          <div id="aires" class="list" style="margin-top:16px"></div>
        </div>

        <div>
          <h3>本地静态组合检索</h3>
          <div class="field">
            <label>关键词</label>
            <input id="localq" placeholder="标签、文件名、摘要、自定义字段...">
          </div>
          <div class="field">
            <label>匹配模式</label>
            <select id="localmode">
              <option value="contains">模糊包含</option>
              <option value="exact">精确匹配</option>
            </select>
          </div>
          <div class="field">
            <label>指定板块</label>
            <select id="localfolder">
              <option value="">全部板块</option>
              ${folders.map(f => `<option value="${f.folder_code}">${esc(f.name)} (${f.folder_code})</option>`).join('')}
            </select>
          </div>
          <div class="split">
            <div class="field">
              <label>时间精度</label>
              <select id="dateprecision">
                <option value="year">年</option>
                <option value="month">月</option>
                <option value="day" selected>日</option>
                <option value="hour">时</option>
                <option value="minute">分</option>
              </select>
            </div>
            <div class="field">
              <label>上传参考时间</label>
              <input id="localdate" placeholder="2026-11-29">
            </div>
          </div>
          <button class="secondary" id="localsearch">执行本地组合查询</button>
          <div id="localres" class="list" style="margin-top:14px"></div>
        </div>
      </div>
    </div>
  </section>`;
}

function drivesView() {
  const syncMinutes = 60;
  return `<section class="grid">
    <div class="card span-12">
      <div class="row" style="justify-content:space-between">
        <div>
          <h2>网盘状态与自动化面板</h2>
          <div class="muted small">服务端 API 探针由 Worker 执行；客户端连接由当前浏览器直接测试。</div>
        </div>
        <div class="actions">
          <button id="adddrivebtn">＋ 添加/配置网盘</button>
          <button id="checkdrives">立即检测健康状态</button>
          <button class="secondary" id="triggersyncbtn">触发主备同步</button>
        </div>
      </div>
      <div id="drivehealth" class="list" style="margin-top:14px">
        ${drives.map(d => `<div class="item">
          <div class="item-main">
            <div class="item-title">${esc(d.name)} <span class="pill">${esc(d.drive_type)}</span></div>
            <div class="item-meta">${d.domains.map(esc).join(' · ')}</div>
          </div>
          <span class="pill">${d.last_health?.status || '尚未检测'}</span>
        </div>`).join('') || '<div class="muted">尚未配置网盘。</div>'}
      </div>
    </div>
  </section>`;
}

// ----------------------------------------------------
// Dedicated Panel (板块) Management UI in Settings
// ----------------------------------------------------
function panelManagementCard() {
  return `<div class="card span-12">
    <div class="row" style="justify-content:space-between">
      <div>
        <h2>板块管理 (Panels)</h2>
        <div class="muted small">知识库分类板块与目录管理。板块代码为 5 位字母/数字，一经创建即可用于文件和文章归档。</div>
      </div>
      <button class="secondary" id="panelresetbtn">清空表单</button>
    </div>

    <!-- Panel Form -->
    <div style="background:#fafbfc;border:1px solid var(--line);border-radius:14px;padding:16px;margin:14px 0">
      <h3 id="panelformtitle" style="margin-bottom:12px">创建新板块</h3>
      <div class="split">
        <div class="field">
          <label>板块代码（5 位大写字母/数字）*</label>
          <div class="row" style="gap:6px">
            <input id="pcode" maxlength="5" style="text-transform:uppercase" placeholder="例如 HIST1">
            <button type="button" class="secondary" id="pgenrandbtn" style="white-space:nowrap">🎲 生成随机代码</button>
          </div>
        </div>
        <div class="field">
          <label>板块名称 *</label>
          <input id="pname" placeholder="例如：历史资料、学习笔记">
        </div>
      </div>
      <div class="field">
        <label>板块描述</label>
        <textarea id="pdesc" style="min-height:50px" placeholder="详细说明该板块的收纳范围、分类准则等"></textarea>
      </div>
      <div class="actions">
        <button id="panelsavebtn">保存板块</button>
      </div>
    </div>

    <!-- Panel Table -->
    <h3>已有板块列表</h3>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>代码</th>
            <th>名称</th>
            <th>描述</th>
            <th>文件数</th>
            <th>文章数</th>
            <th>总资源数</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody id="paneltablebody">
          ${folders.map(f => {
            const fFiles = f.file_count ?? files.filter(x => x.folder_code === f.folder_code).length;
            const fArticles = f.article_count ?? articles.filter(x => x.folder_code === f.folder_code).length;
            const total = fFiles + fArticles;
            return `<tr>
              <td><span class="code"><b>${esc(f.folder_code)}</b></span></td>
              <td><b>${esc(f.name)}</b></td>
              <td>${esc(f.description || '无')}</td>
              <td>${fFiles}</td>
              <td>${fArticles}</td>
              <td><b>${total}</b></td>
              <td>
                <div class="actions">
                  <button class="secondary" data-panel-edit="${esc(f.folder_code)}">编辑</button>
                  <button class="danger" data-panel-del="${esc(f.folder_code)}" data-panel-total="${total}">删除</button>
                </div>
              </td>
            </tr>`;
          }).join('') || '<tr><td colspan="7" class="muted" style="text-align:center;padding:16px">暂无板块，请在上方表单创建</td></tr>'}
        </tbody>
      </table>
    </div>
  </div>`;
}

function settingsView() {
  if (!settingsUnlocked) {
    const defaultUn = settingsUsername || 'settings-admin';
    return `<section class="grid">
      <div class="card span-12">
        <h2>管理员身份验证 (二次解锁)</h2>
        <p class="muted">进入高级设置与网盘配置前，需要输入独立的管理员设置账户与密码。</p>
        <div class="split">
          <div class="field">
            <label>管理员设置账户</label>
            <input id="settings-un" autocomplete="username" value="${esc(defaultUn)}" placeholder="settings-admin">
          </div>
          <div class="field">
            <label>管理员设置密码</label>
            <input id="settings-pw" type="password" autocomplete="current-password">
          </div>
        </div>
        <button id="unlocksettings">验证并进入设置</button>
      </div>
    </section>`;
  }

  return `<section class="grid">
    <!-- Panel Management -->
    ${panelManagementCard()}

    <!-- Drive Config -->
    <div class="card span-6">
      <h2>网盘配置 (PHP WebDrive API v1)</h2>
      <div class="notice warn">修改网盘与密钥需二次密码授权。域名填完整 HTTPS <code>api.php</code> 地址。</div>
      <div class="field">
        <label>网盘 ID（例如 drive-a）</label>
        <input id="did">
      </div>
      <div class="field">
        <label>显示名称</label>
        <input id="dname">
      </div>
      <div class="field">
        <label>网盘类型</label>
        <select id="dtype">
          <option value="data">数据盘（主数据盘）</option>
          <option value="replica">备用数据盘（只接收主盘同步）</option>
          <option value="backup">系统备份盘（保存系统全量 ZIP）</option>
        </select>
      </div>
      <div class="field">
        <label>域名列表（每行一个完整 URL，例如 https://drive.example.com/public/api.php 或 https://drive.example.com/api.php）</label>
        <textarea id="ddomains" placeholder="https://your-domain.com/public/api.php&#10;https://backup-domain.com/public/api.php"></textarea>
      </div>
      <div id="drivetypehint" class="notice">数据盘：需要普通 API 密钥和同步密钥；用于文件上传、下载及向备用盘导出。</div>
      <div class="field">
        <label id="dsecretlabel">普通 API 密钥</label>
        <input id="dsecret" type="password">
      </div>
      <div class="field" id="syncsecretfield">
        <label id="dsynclabel">同步专用密钥（主数据盘同步）</label>
        <input id="dsync" type="password">
      </div>
      <div class="field">
        <label>优先级（数字越小越优先）</label>
        <input id="dpriority" type="number" value="100">
      </div>
      <button id="savedrive">保存网盘配置</button>
      <hr style="border:0;border-top:1px solid var(--line);margin:18px 0">
      <h3>已配置网盘列表</h3>
      <div id="drivesettings" class="list">
        ${drives.map(d => `<div class="item">
          <div class="item-main">
            <b>${esc(d.name)}</b>
            <div class="item-meta">${esc(d.id)} · 类型：${esc(d.drive_type)}</div>
          </div>
          <button class="danger" data-del-drive="${esc(d.id)}">删除</button>
        </div>`).join('') || '<span class="muted">暂无网盘</span>'}
      </div>
    </div>

    <!-- System Settings & Auto Sync -->
    <div class="card span-6">
      <h2>系统全局配置与自动化策略</h2>
      <div class="field">
        <label>网站名称</label>
        <input id="sitename" placeholder="Personal Database">
      </div>
      <div class="notice">
        <b>自动同步策略（无需服务器 Crontab）：</b><br>
        • 主数据盘 -> 备用盘实时同步：每次文件发生增删改时立即执行。<br>
        • 备用盘巡检与系统备份：在请求流量中被动周期检测并自动执行。
      </div>
      <div class="field">
        <label>备用盘自动同步间隔（分钟）</label>
        <input id="syncminutes" type="number" value="60">
      </div>
      <div class="field">
        <label>全量系统备份间隔（天）</label>
        <input id="backupdays" type="number" value="5">
      </div>
      <div class="field">
        <label>内容片段最大字数</label>
        <input id="excerptmax" type="number" value="1000">
      </div>
      <div class="field">
        <label>ID 前缀映射</label>
        <div class="prefix-grid">
          ${[["默认", "default"], ["音频", "audio"], ["视频", "video"], ["图片", "image"], ["文档", "document"], ["压缩包", "archive"], ["其他", "other"]].map(([label, key]) => `<label class="prefix-row"><span>${label}</span><input data-prefix-key="${key}" maxlength="4" placeholder="如 B"></label>`).join('')}
        </div>
      </div>
      <button id="savesettings">保存系统设置</button>

      <hr style="border:0;border-top:1px solid var(--line);margin:18px 0">
      <h3>板块编码迁移工具</h3>
      <div class="field">
        <label>编码迁移与更新</label>
        <div class="split">
          <input id="oldfoldercode" placeholder="旧编码 5 位">
          <input id="newfoldercode" placeholder="新编码 5 位">
        </div>
        <div class="split" style="margin-top:6px">
          <input id="oldfolderpath" placeholder="旧映射/路径">
          <input id="newfolderpath" placeholder="新映射/路径">
        </div>
        <input id="foldermnote" placeholder="迁移备注说明" style="margin-top:6px">
        <button id="migratefolder" class="secondary" style="margin-top:8px">记录迁移并批量更新现有索引</button>
      </div>

      <hr style="border:0;border-top:1px solid var(--line);margin:18px 0">
      <h3>系统备份 (ZIP) 与灾难恢复</h3>
      <div class="actions">
        <button id="makebackup">立即生成完整备份 ZIP</button>
        <button class="secondary" id="listbackup">查看备份文件列表</button>
      </div>
      <div class="field" style="margin-top:12px">
        <label>恢复备份 ZIP 文件</label>
        <input id="restorezip" type="file" accept=".zip">
      </div>
      <div class="small muted">导入恢复范围（默认全部）：</div>
      <div class="split">
        ${[['app_users', '管理员账号'], ['app_settings', '系统设置'], ['drives', '网盘配置'], ['folders', '板块列表'], ['files', '文件及索引'], ['articles', '文章及正文'], ['folder_migrations', '迁移记录'], ['tags', '标签数据'], ['backup_runs', '备份历史'], ['logs', '操作日志'], ['id_registry', '全局 ID 注册表']].map(([v, n]) => `<label class="checkrow"><input type="checkbox" class="restore-table" value="${v}" checked> ${n}</label>`).join('')}
      </div>
      <label class="checkrow">
        <input type="checkbox" id="restoreconfirm"> 我确认导入并覆盖现有同名数据
      </label>
      <button class="danger" id="restorebtn">开始执行恢复</button>
      <div id="backupresult" class="small muted" style="margin-top:10px"></div>
    </div>
  </section>`;
}

function logsView() {
  return `<section class="grid">
    <div class="card span-12">
      <div class="row" style="justify-content:space-between">
        <h2>操作日志</h2>
        <button class="secondary" id="refreshlogs">刷新日志</button>
      </div>
      <div id="loglist" class="table-wrap"><div class="muted" style="padding:15px">加载中…</div></div>
    </div>
  </section>`;
}

async function loadLogs() {
  const el = $('#loglist');
  if (!el) return;
  try {
    const r = await api('/api/logs');
    el.innerHTML = `<table>
      <thead>
        <tr>
          <th>时间</th>
          <th>动作</th>
          <th>目标类型</th>
          <th>目标 ID</th>
          <th>操作者</th>
          <th>IP 地址</th>
          <th>详细信息</th>
        </tr>
      </thead>
      <tbody>
        ${(r.items || []).map(l => `<tr>
          <td>${esc(l.created_at)}</td>
          <td><b>${esc(l.action)}</b></td>
          <td>${esc(l.target_type)}</td>
          <td><span class="code">${esc(l.target_id || '-')}</span></td>
          <td>${esc(l.username || '-')}</td>
          <td>${esc(l.ip || '-')}</td>
          <td><pre style="margin:0;max-height:80px;overflow:auto;font-size:11px">${esc(JSON.stringify(l.details || {}, null, 2))}</pre></td>
        </tr>`).join('') || '<tr><td colspan="7" class="muted">暂无日志</td></tr>'}
      </tbody>
    </table>`;
  } catch (err) {
    el.innerHTML = `<div class="notice bad">${esc(err.message)}</div>`;
  }
}

// ----------------------------------------------------
// Event Listeners & Binding
// ----------------------------------------------------
async function bindView() {
  if (currentTab === 'home') {
    const ref = $('#refresh');
    if (ref) ref.onclick = async () => {
      try {
        await loadAll();
        render();
        toast('数据已刷新');
      } catch (e) {
        toast('刷新失败：' + e.message);
      }
    };
    const qu = $('#quickupload');
    if (qu) qu.onclick = () => uploadModal();
    const qh = $('#quickhealth');
    if (qh) qh.onclick = () => {
      currentTab = 'drives';
      render();
      const chk = $('#checkdrives');
      if (chk) chk.click();
    };
    const qs = $('#quicksync');
    if (qs) qs.onclick = () => syncRun();
    const qb = $('#quickbackup');
    if (qb) qb.onclick = () => backupRun();
  }

  if (currentTab === 'files') {
    await refreshFileRows();
    const nu = $('#newupload');
    if (nu) nu.onclick = () => uploadModal();
    const tr = $('#trashfiles');
    if (tr) tr.onclick = () => showTrash();
    const ff = $('#filterfiles');
    if (ff) ff.onclick = () => filterFiles();
    const fq = $('#fileq');
    if (fq) fq.onkeydown = e => { if (e.key === 'Enter') filterFiles(); };
  }

  if (currentTab === 'articles') {
    const na = $('#newarticle');
    if (na) na.onclick = () => openArticleEditor(null);
    $$('[data-article-edit]').forEach(b => {
      b.onclick = () => openArticleEditor(articles.find(a => a.article_id === b.dataset.articleEdit));
    });
  }

  if (currentTab.startsWith('board:')) {
    const n = $('#boardnewarticle');
    if (n) n.onclick = () => openArticleEditor({ folder_code: currentTab.slice(6) });
    $$('[data-article-edit]').forEach(b => {
      b.onclick = () => openArticleEditor(articles.find(a => a.article_id === b.dataset.articleEdit));
    });
    $$('[data-file-detail]').forEach(b => b.onclick = () => fileDetail(b.dataset.fileDetail));
    $$('[data-file-download]').forEach(b => b.onclick = () => downloadFile(b.dataset.fileDownload));
    $$('[data-file-delete]').forEach(b => b.onclick = () => deleteFile(b.dataset.fileDelete));
  }

  if (currentTab === 'article-editor') {
    const cancel = $('#articlecancel');
    if (cancel) cancel.onclick = () => { selectedArticle = null; currentTab = 'articles'; render(); };
    const save = $('#articlesave');
    if (save) save.onclick = async () => {
      const title = $('#atitle').value.trim();
      if (!title) return toast('请填写文章标题');
      if (!vaultKey) return toast('请先设置/解锁私密索引口令');
      const content_cipher = await encryptObj({ title, body: $('#abody').value });
      const payload = {
        folder_code: $('#afolder').value,
        syntax: $('#asyntax').value,
        content_cipher,
        attachment_ids: $('#aids').value.split(/[,，]/).map(x => x.trim()).filter(x => /^[A-Z0-9]{32}$/.test(x))
      };
      try {
        if (selectedArticle?.article_id) {
          await api('/api/articles/' + selectedArticle.article_id, { method: 'PUT', body: JSON.stringify(payload) });
        } else {
          await post('/api/articles', payload);
        }
        toast('文章保存成功');
        selectedArticle = null;
        await loadAll();
        currentTab = 'articles';
        render();
      } catch (e) {
        toast('保存失败：' + e.message);
      }
    };
  }

  if (currentTab === 'search') {
    const ls = $('#localsearch');
    if (ls) ls.onclick = () => localSearch();
    const as = $('#startaisearch');
    if (as) as.onclick = () => runAIScheduler();
    const ac = $('#aicfg');
    if (ac) ac.onclick = () => aiConfig();
    const rst = $('#resetaisearch');
    if (rst) rst.onclick = () => {
      activeScheduler = null;
      const st = $('#aischedulerstatus');
      if (st) st.innerHTML = '';
      const fb = $('#aifeedbackpanel');
      if (fb) fb.classList.add('hidden');
      const ar = $('#aires');
      if (ar) ar.innerHTML = '';
      toast('智能检索调度已重置');
    };
  }

  if (currentTab === 'drives') {
    const addDrive = $('#adddrivebtn');
    if (addDrive) addDrive.onclick = () => {
      currentTab = 'settings';
      render();
      setTimeout(() => {
        const did = $('#did');
        if (did) did.focus();
      }, 50);
    };
    const cd = $('#checkdrives');
    if (cd) cd.onclick = () => healthCheck();
    const ts = $('#triggersyncbtn');
    if (ts) ts.onclick = () => syncRun();
  }

  if (currentTab === 'settings') {
    bindSettings();
  }

  if (currentTab === 'logs') {
    const rl = $('#refreshlogs');
    if (rl) rl.onclick = loadLogs;
    await loadLogs();
  }
}

async function refreshFileRows() {
  const list = $('#filelist');
  if (!list) return;
  for (const f of files) {
    if (!f.meta) f.meta = await decryptObj(f.metadata_cipher);
  }
  list.innerHTML = fileRows(files);
  list.querySelectorAll('[data-file-detail]').forEach(b => b.onclick = () => fileDetail(b.dataset.fileDetail));
  list.querySelectorAll('[data-file-download]').forEach(b => b.onclick = () => downloadFile(b.dataset.fileDownload));
  list.querySelectorAll('[data-file-delete]').forEach(b => b.onclick = () => deleteFile(b.dataset.fileDelete));
}

async function filterFiles() {
  const q = $('#fileq').value.trim().toLowerCase();
  const mode = $('#filemode').value;
  const folder = $('#filefolder').value;

  for (const f of files) {
    if (!f.meta) f.meta = await decryptObj(f.metadata_cipher);
  }

  const out = files.filter(f => {
    if (folder && f.folder_code !== folder) return false;
    if (!q) return true;
    const hay = [f.file_id, f.meta?.filename, f.meta?.category, f.category, JSON.stringify(f.meta)].join(' ').toLowerCase();
    return mode === 'exact' ? hay.split(/[\s,，;；:：]/).includes(q) : hay.includes(q);
  });

  const list = $('#filelist');
  if (list) {
    list.innerHTML = fileRows(out);
    list.querySelectorAll('[data-file-detail]').forEach(b => b.onclick = () => fileDetail(b.dataset.fileDetail));
    list.querySelectorAll('[data-file-download]').forEach(b => b.onclick = () => downloadFile(b.dataset.fileDownload));
    list.querySelectorAll('[data-file-delete]').forEach(b => b.onclick = () => deleteFile(b.dataset.fileDelete));
  }
}

async function fileDetail(id) {
  const f = files.find(x => x.file_id === id);
  if (!f) return;
  const m = f.meta || await decryptObj(f.metadata_cipher);
  modal(
    '文件详情',
    `<p><b>${esc(m.filename || f.source_name || id)}</b></p>
    <p class="code">${esc(id)}</p>
    <p>所属板块：<b>${esc(f.folder_code)}</b> · 分类：${esc(m.category || f.category || '未分类')}<br>
    后缀：${esc(f.extension)}<br>
    SHA-256：<span class="code">${esc(f.sha256 || '')}</span></p>
    <h3>标签 (AI 及人工)</h3>
    <p>${[...(m.tag_ai || []), ...(m.tag_human || []), ...(m.tags || [])].map(t => `<span class="tag">${esc(t)}</span>`).join('') || '无'}</p>
    <h3>内容概括</h3>
    <p>${esc(m.summary_ai || m.summary || '无')}</p>
    <h3>自定义字段</h3>
    <pre>${esc(JSON.stringify(m.custom_fields || {}, null, 2))}</pre>
    <h3>网盘存储位置</h3>
    <p>${(f.placements || []).map(p => `${esc(driveLabel(p.drive_id))}：${esc(p.status)}`).join('<br>')}</p>`,
    [
      { label: '查看一层关联', cls: 'secondary', fn: async x => { x.remove(); showRelations(id); } },
      { label: '编辑元数据', fn: async x => { x.remove(); editFileMeta(f, m); } },
      { label: '关闭', cls: 'secondary', fn: x => x.remove() }
    ]
  );
}

async function showRelations(id) {
  try {
    const r = await api('/api/relations?file_id=' + encodeURIComponent(id));
    const arts = [];
    for (const a of r.articles) {
      const local = articles.find(x => x.article_id === a.article_id);
      const content = local ? await decryptObj(local.content_cipher) : {};
      arts.push({ id: a.article_id, title: content.title || a.article_id, attachments: a.attachment_ids || [] });
    }
    const related = [];
    for (const f of r.related_files) {
      const meta = await decryptObj(f.metadata_cipher);
      related.push({ ...f, meta });
    }
    const m = modal(
      '一层关联查询',
      `<h3>引用该文件的文章</h3>
      <div class="list">
        ${arts.map(a => `<div class="item">
          <div class="item-main">
            <b>${esc(a.title)}</b>
            <div class="item-meta">${esc(a.id)} · 关联附件 ${a.attachments.length} 个</div>
          </div>
        </div>`).join('') || '<div class="muted">没有关联文章</div>'}
      </div>
      <h3 style="margin-top:16px">直接关联文件及文章其他附件</h3>
      <div class="list">
        ${related.map(f => `<div class="item">
          <div class="item-main">
            <b>${esc(f.meta.filename || f.file_id)}</b>
            <div class="item-meta">${esc(f.file_id)} · ${esc(f.meta.category || f.category || '')}</div>
          </div>
          <button class="secondary" data-related-open="${esc(f.file_id)}">详情</button>
        </div>`).join('') || '<div class="muted">没有其他关联文件</div>'}
      </div>
      <div class="inline-help">安全保证：仅查询当前资源的直接一层关联，不递归扩散。</div>`,
      [{ label: '关闭', cls: 'secondary', fn: x => x.remove() }]
    );
    m.querySelectorAll('[data-related-open]').forEach(b => {
      b.onclick = () => { m.remove(); fileDetail(b.dataset.relatedOpen); };
    });
  } catch (e) {
    toast(e.message);
  }
}

function editFileMeta(f, meta) {
  modal(
    '编辑文件元数据',
    `<div class="field">
      <label>元数据 JSON（浏览器端解密后编辑，保存时重新 AES-GCM 加密）</label>
      <textarea id="metajson" style="min-height:300px;font-family:ui-monospace,monospace">${esc(JSON.stringify(meta, null, 2))}</textarea>
    </div>`,
    [{
      label: '保存加密元数据',
      fn: async x => {
        try {
          const obj = JSON.parse(x.querySelector('#metajson').value);
          const cipher = await encryptObj(obj);
          await api(`/api/files/${f.file_id}/metadata`, {
            method: 'PUT',
            body: JSON.stringify({
              metadata_cipher: cipher,
              related_ids: obj.related_ids || f.related_ids || [],
              category: obj.category || f.category
            })
          });
          await loadAll();
          render();
          toast('元数据已重新加密保存');
          x.remove();
        } catch (e) {
          toast('保存失败：' + e.message);
        }
      }
    }]
  );
}

async function downloadFile(id) {
  const f = files.find(x => x.file_id === id);
  const p = f?.placements?.find(x => x.status === 'active');
  if (!p) return toast('没有可用的网盘存储位置');
  try {
    toast('正在通过网络流下载并解密…');
    const r = await fetch(`/api/files/${id}/download?drive=${encodeURIComponent(p.drive_id)}`);
    if (!r.ok) throw Error(`下载失败 HTTP ${r.status}`);
    const plain = await decryptFileBlob(await r.blob());
    const meta = f.meta || await decryptObj(f.metadata_cipher);
    const blob = new Blob([plain], { type: f.mime || 'application/octet-stream' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = meta.filename || f.source_name || id;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 30000);
  } catch (e) {
    toast('下载/解密失败：' + e.message);
  }
}

async function deleteFile(id) {
  if (!confirm(`确定将文件 ${id} 移入回收站？`)) return;
  try {
    await post(`/api/files/${id}/delete`, {});
    await loadAll();
    await refreshFileRows();
    toast('已安全移入回收站');
  } catch (e) {
    toast(e.message);
  }
}

async function openArticleEditor(existing) {
  let a = null;
  if (existing) {
    const draft = existing.content_cipher ? await decryptObj(existing.content_cipher) : existing.draft;
    a = { ...existing, draft };
  }
  selectedArticle = a;
  currentTab = 'article-editor';
  render();
}

async function showTrash() {
  try {
    const r = await api('/api/trash');
    const m = modal(
      '回收站',
      `<div class="list">
        ${(r.items || []).map(f => `<div class="item">
          <div class="item-main">
            <b>${esc(f.meta?.filename || f.source_name || f.file_id)}</b>
            <div class="item-meta">${esc(f.file_id)} · 移入时间：${esc(f.trashed_at)}</div>
          </div>
          <button class="secondary" data-restore="${esc(f.file_id)}">恢复文件</button>
        </div>`).join('') || '<div class="muted">回收站为空</div>'}
      </div>`,
      [{ label: '关闭', cls: 'secondary', fn: x => x.remove() }]
    );
    m.querySelectorAll('[data-restore]').forEach(b => {
      b.onclick = async () => {
        try {
          await post(`/api/files/${b.dataset.restore}/restore`, {});
          await loadAll();
          m.remove();
          render();
          toast('文件已恢复');
        } catch (e) {
          toast(e.message);
        }
      };
    });
  } catch (e) {
    toast(e.message);
  }
}

async function healthCheck() {
  const el = $('#drivehealth');
  if (!el) return;
  el.innerHTML = '<div class="muted">正在发起服务端探针与客户端浏览器探针…</div>';

  const client = {};
  for (const d of drives) {
    client[d.id] = [];
    for (const domain of d.domains) {
      try {
        const r = await fetch(domain + '?action=ping', { mode: 'cors', cache: 'no-store', signal: AbortSignal.timeout(6000) });
        const b = await r.json();
        client[d.id].push({ url: domain, ok: r.ok && b.ok === true });
      } catch (e) {
        client[d.id].push({ url: domain, ok: false, error: String(e) });
      }
    }
  }

  try {
    const r = await post('/api/drives/health', client);
    el.innerHTML = (r.items || []).map(x => `<div class="item">
      <div class="item-main">
        <div class="item-title">${esc(x.name)} <span class="pill ${x.server_ok && x.client_available.length ? 'ok' : 'bad'}">${esc(x.status)}</span></div>
        <div class="item-meta">
          服务端探针 API: <b>${x.server_ok ? '正常' : '异常 ' + esc(x.server_error)}</b><br>
          客户端浏览器可达域名: ${x.client_available.map(esc).join('、') || '无'}<br>
          网盘物理文件数: ${x.health?.file_count ?? '未知'} · 剩余存储空间: ${x.health?.free_bytes == null ? '未知' : (x.health.free_bytes / 1024 / 1024).toFixed(1) + ' MB'}
        </div>
      </div>
    </div>`).join('') || '<div class="muted">没有配置网盘</div>';
  } catch (e) {
    el.innerHTML = `<div class="notice bad">${esc(e.message)}</div>`;
  }
}

// ----------------------------------------------------
// Settings Management & Null-Safe Event Handlers
// (Fix for: TypeError: Cannot set properties of null (setting 'onclick') at bindSettings)
// ----------------------------------------------------
async function unlockSettings() {
  const un = $('#settings-un')?.value.trim();
  const pw = $('#settings-pw')?.value;
  if (!pw || !un) return toast('请输入管理员设置用户名和密码');
  try {
    const r = await post('/api/settings/unlock', { username: un, password: pw });
    settingsToken = r.token;
    settingsUnlocked = true;
    try { sessionStorage.setItem('pdb_settings_token', r.token); } catch {}
    toast('管理员身份验证成功，设置已解锁 10 分钟');
    render();
  } catch (e) {
    toast(e.message);
  }
}

function bindSettings() {
  // If locked, only bind unlock button
  const unlockBtn = $('#unlocksettings');
  if (unlockBtn) {
    unlockBtn.onclick = unlockSettings;
    return;
  }

  // If unlocked, bind all settings actions defensively
  const dtype = $('#dtype');
  if (dtype) {
    dtype.onchange = () => {
      const t = dtype.value;
      const secretLabel = $('#dsecretlabel');
      if (secretLabel) secretLabel.textContent = t === 'backup' ? '备份盘 API 密钥' : '普通 API 密钥';
      const syncLabel = $('#dsynclabel');
      if (syncLabel) {
        syncLabel.textContent = t === 'data' ? '同步专用密钥（主数据盘同步）' :
          t === 'replica' ? '同步专用密钥（接收主盘同步）' : '同步专用密钥（备份接口校验）';
      }
      const typeHint = $('#drivetypehint');
      if (typeHint) {
        typeHint.textContent = t === 'data' ? '数据盘：需要普通 API 密钥和同步密钥；用于文件上传、下载及向备用盘导出。' :
          t === 'replica' ? '备用数据盘：需要普通 API 密钥和同步密钥；只接收主数据盘同步，不作为用户上传目标。' :
          '备份盘：只需要普通 API 密钥；仅保存系统生成的 ZIP 备份，不参与普通文件读写。';
      }
      const syncField = $('#syncsecretfield');
      if (syncField) syncField.classList.toggle('hidden', t === 'backup');
      const dsync = $('#dsync');
      const dsecret = $('#dsecret');
      if (t === 'backup' && dsync && dsecret) dsync.value = dsecret.value;
    };
    dtype.dispatchEvent(new Event('change'));
  }

  const dsecret = $('#dsecret');
  if (dsecret) {
    dsecret.oninput = () => {
      const dt = $('#dtype');
      const ds = $('#dsync');
      if (dt && dt.value === 'backup' && ds) ds.value = dsecret.value;
    };
  }

  // Panel Management: Random Code Generator
  const pgenrandbtn = $('#pgenrandbtn');
  if (pgenrandbtn) {
    pgenrandbtn.onclick = () => {
      const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
      let code = '';
      for (let i = 0; i < 5; i++) {
        code += chars.charAt(Math.floor(Math.random() * chars.length));
      }
      const pcode = $('#pcode');
      if (pcode) pcode.value = code;
      toast(`已生成随机板块代码：${code}`);
    };
  }

  // Panel Management: Reset Form
  const panelresetbtn = $('#panelresetbtn');
  if (panelresetbtn) {
    panelresetbtn.onclick = () => {
      const pcode = $('#pcode'); if (pcode) { pcode.value = ''; pcode.readOnly = false; }
      const pname = $('#pname'); if (pname) pname.value = '';
      const pdesc = $('#pdesc'); if (pdesc) pdesc.value = '';
      const title = $('#panelformtitle'); if (title) title.textContent = '创建新板块';
    };
  }

  // Panel Management: Save / Update Panel
  const panelsavebtn = $('#panelsavebtn');
  if (panelsavebtn) {
    panelsavebtn.onclick = async () => {
      if (!settingsToken) return toast('请先解锁设置');
      const pcode = $('#pcode')?.value.trim().toUpperCase();
      const pname = $('#pname')?.value.trim();
      const pdesc = $('#pdesc')?.value.trim();

      if (!pcode || !/^[A-Z0-9]{5}$/.test(pcode)) {
        return toast('板块代码必须为 5 位大写字母/数字');
      }
      if (!pname) {
        return toast('板块名称不能为空');
      }

      try {
        await post('/api/folders', {
          folder_code: pcode,
          name: pname,
          description: pdesc || ''
        });
        toast(`板块 ${pname} (${pcode}) 保存成功`);
        await loadAll();
        render();
      } catch (err) {
        toast('保存板块失败：' + err.message);
      }
    };
  }

  // Panel Management: Edit / Delete bindings
  $$('[data-panel-edit]').forEach(btn => {
    btn.onclick = () => {
      const code = btn.dataset.panelEdit;
      const f = folders.find(x => x.folder_code === code);
      if (!f) return;
      const pcode = $('#pcode'); if (pcode) { pcode.value = f.folder_code; pcode.readOnly = true; }
      const pname = $('#pname'); if (pname) pname.value = f.name;
      const pdesc = $('#pdesc'); if (pdesc) pdesc.value = f.description || '';
      const title = $('#panelformtitle'); if (title) title.textContent = `编辑板块 (${f.folder_code})`;
      pname?.focus();
    };
  });

  $$('[data-panel-del]').forEach(btn => {
    btn.onclick = async () => {
      if (!settingsToken) return toast('请先解锁设置');
      const code = btn.dataset.panelDel;
      const total = Number(btn.dataset.panelTotal || 0);
      if (total > 0) {
        return toast(`该板块下尚有 ${total} 项资源（文件或文章），系统已保护禁止删除！请先迁移或删除归属资源。`);
      }
      if (!confirm(`确定要彻底删除板块 ${code} 吗？`)) return;
      try {
        await api('/api/folders/' + encodeURIComponent(code), { method: 'DELETE' });
        toast(`板块 ${code} 已删除`);
        await loadAll();
        render();
      } catch (err) {
        toast('删除板块失败：' + err.message);
      }
    };
  });

  // Save Drive
  const savedrive = $('#savedrive');
  if (savedrive) {
    savedrive.onclick = async () => {
      if (!settingsToken) return toast('请先解锁设置');
      try {
        const id = $('#did')?.value.trim();
        const name = $('#dname')?.value.trim();
        const drive_type = $('#dtype')?.value;
        const domains = ($('#ddomains')?.value || '').split('\n').map(x => x.trim()).filter(Boolean);
        const api_secret = $('#dsecret')?.value;
        const sync_secret = drive_type === 'backup' ? api_secret : ($('#dsync')?.value || '');
        const priority = Number($('#dpriority')?.value || 100);

        if (!id || !name || !domains.length || !api_secret) {
          return toast('网盘 ID、名称、域名及 API 密钥为必填项');
        }

        await post('/api/drives', { id, name, drive_type, domains, api_secret, sync_secret, priority });
        await loadAll();
        render();
        toast('网盘配置已保存');
      } catch (e) {
        toast(e.message);
      }
    };
  }

  // Delete Drive
  $$('[data-del-drive]').forEach(b => {
    b.onclick = async () => {
      if (!settingsToken) return toast('请先解锁设置');
      if (confirm(`确定删除此网盘配置 (${b.dataset.delDrive})？`)) {
        try {
          await api('/api/drives/' + b.dataset.delDrive, { method: 'DELETE' });
          await loadAll();
          render();
          toast('网盘已删除');
        } catch (e) {
          toast(e.message);
        }
      }
    };
  });

  // Folder Migration
  const migratefolder = $('#migratefolder');
  if (migratefolder) {
    migratefolder.onclick = async () => {
      if (!settingsToken) return toast('请先解锁设置');
      try {
        const r = await post('/api/folders/migrate', {
          folder_code: $('#oldfoldercode')?.value.trim(),
          new_folder_code: $('#newfoldercode')?.value.trim(),
          old_path: $('#oldfolderpath')?.value.trim(),
          new_path: $('#newfolderpath')?.value.trim(),
          note: $('#foldermnote')?.value.trim()
        });
        await loadAll();
        toast(`迁移记录已保存；更新当前索引 ${r.updated_folder_code ? '成功' : '未更改编码'}`);
      } catch (e) {
        toast(e.message);
      }
    };
  }

  // Save System Settings
  const savesettings = $('#savesettings');
  if (savesettings) {
    savesettings.onclick = async () => {
      if (!settingsToken) return toast('请先解锁设置');
      try {
        const prefix = {};
        $$('[data-prefix-key]').forEach(x => { prefix[x.dataset.prefixKey] = x.value.trim(); });
        if (!prefix.default) return toast('请填写默认 ID 前缀');

        await api('/api/settings', {
          method: 'POST',
          body: JSON.stringify({
            site_name: $('#sitename')?.value.trim() || 'Personal Database',
            id_prefix_map: JSON.stringify(prefix),
            max_excerpt_chars: $('#excerptmax')?.value || 1000,
            backup_interval_days: $('#backupdays')?.value || 5,
            replica_sync_interval_minutes: $('#syncminutes')?.value || 60
          })
        });
        siteName = $('#sitename')?.value.trim() || 'Personal Database';
        toast('系统设置保存成功');
      } catch (e) {
        toast(e.message);
      }
    };
  }

  // Prepopulate System Settings form
  api('/api/settings').then(r => {
    if (!$('#sitename')) return;
    const s = r.settings || {};
    const sitename = $('#sitename'); if (sitename) sitename.value = s.site_name || 'Personal Database';
    let prefix = {};
    try { prefix = JSON.parse(s.id_prefix_map || '{}'); } catch {}
    $$('[data-prefix-key]').forEach(x => { x.value = prefix[x.dataset.prefixKey] || ''; });
    const excerptmax = $('#excerptmax'); if (excerptmax) excerptmax.value = s.max_excerpt_chars || 1000;
    const backupdays = $('#backupdays'); if (backupdays) backupdays.value = s.backup_interval_days || 5;
    const syncminutes = $('#syncminutes'); if (syncminutes) syncminutes.value = s.replica_sync_interval_minutes || 60;
  }).catch(() => {});

  // Backups
  const makebackup = $('#makebackup');
  if (makebackup) makebackup.onclick = () => backupRun();

  const listbackup = $('#listbackup');
  if (listbackup) {
    listbackup.onclick = async () => {
      try {
        const r = await api('/api/backup/list');
        const resEl = $('#backupresult');
        if (!resEl) return;
        resEl.innerHTML = (r.drives || []).map(d => `<div class="item">
          <div class="item-main">
            <b>${esc(d.name)}</b>
            <div class="item-meta">${d.items.length} 个归档 · ${esc(d.drive_id)}</div>
            ${d.items.map(x => `<div class="item-meta">${esc(x.name)} · ${(x.bytes / 1024 / 1024).toFixed(2)} MB</div>`).join('')}
          </div>
          ${d.items.map(x => `<button class="secondary" data-backup-download="${esc(d.drive_id)}|${esc(x.name)}">下载 ${esc(x.name)}</button>`).join('')}
        </div>`).join('') || '<div class="muted">暂无备份归档</div>';

        resEl.querySelectorAll('[data-backup-download]').forEach(b => {
          b.onclick = () => {
            const [drive, name] = b.dataset.backupDownload.split('|');
            const a = document.createElement('a');
            a.href = `/api/backup/download?drive_id=${encodeURIComponent(drive)}&name=${encodeURIComponent(name)}`;
            a.download = name;
            document.body.append(a);
            a.click();
            a.remove();
          };
        });
      } catch (e) {
        toast(e.message);
      }
    };
  }

  const restorebtn = $('#restorebtn');
  if (restorebtn) {
    restorebtn.onclick = async () => {
      if (!settingsToken) return toast('请先解锁设置');
      const f = $('#restorezip')?.files?.[0];
      if (!f || !$('#restoreconfirm')?.checked) return toast('请选择备份 ZIP 文件并勾选确认');
      const form = new FormData();
      form.set('archive', f);
      form.set('confirm_replace', 'true');
      form.set('tables', JSON.stringify([...$$('.restore-table:checked')].map(x => x.value)));
      try {
        const r = await api('/api/backup/import', { method: 'POST', body: form });
        const resEl = $('#backupresult');
        if (resEl) resEl.textContent = JSON.stringify(r, null, 2);
        await loadAll();
        toast('恢复完成');
      } catch (e) {
        toast(e.message);
      }
    };
  }
}

// ----------------------------------------------------
// Sync & Backup Orchestration
// ----------------------------------------------------
async function backupRun() {
  if (!settingsToken) {
    currentTab = 'settings';
    render();
    return toast('请先在系统设置中输入二次密码解锁，再创建系统全量备份');
  }
  try {
    toast('正在生成系统 D1 表与加密元数据 ZIP 并推送至备份盘…');
    const backupDrives = drives.filter(d => d.drive_type === 'backup').map(d => d.id);
    const r = await post('/api/backup/export', { backup_drive_ids: backupDrives });
    toast(r.ok ? '全量备份完成' : `备份完成（部分目标报告：${r.filename}）`);
    modal(
      '系统全量备份报告',
      `<p>归档文件名：<b>${esc(r.filename)}</b></p>
      <p>归档大小：${(r.bytes / 1024 / 1024).toFixed(2)} MB</p>
      <pre>${esc(JSON.stringify(r.results, null, 2))}</pre>`,
      [{ label: '关闭', fn: m => m.remove() }]
    );
  } catch (e) {
    toast(e.message);
  }
}

async function syncRun() {
  if (!settingsToken) {
    currentTab = 'settings';
    render();
    return toast('请先在系统设置中二次解锁以授权同步');
  }
  const source = drives.find(d => d.drive_type === 'data');
  if (!source) return toast('未配置主数据盘 (data)');
  if (!confirm('确认将主数据盘当前文件清单全量同步到所有备用数据盘？')) return;

  try {
    toast('正在执行 PHP WebDrive API v1 主备同步流程…');
    const empty = files.length === 0;
    const payload = {
      source_drive_id: source.id,
      confirm_empty_snapshot: empty && confirm('源数据盘当前文件数为 0。确认用空快照覆盖备用盘吗？')
    };
    let r;
    try {
      r = await post('/api/sync/run', payload);
    } catch (e) {
      if (e.data?.error === 'SYNC_SHRINK_CONFIRMATION_REQUIRED' && confirm(e.message + '\n\n确认仍要用主盘清单覆盖备用盘吗？')) {
        payload.confirm_shrink = true;
        r = await post('/api/sync/run', payload);
      } else if (e.data?.error === 'EMPTY_SNAPSHOT_CONFIRMATION_REQUIRED' && confirm('PHP 主数据盘返回空清单。确认这不是误清空，并允许用空清单覆盖备用盘吗？')) {
        payload.confirm_empty_snapshot = true;
        r = await post('/api/sync/run', payload);
      } else {
        throw e;
      }
    }
    toast(r.ok ? '备用盘同步完成' : '同步完成（存在部分警告）');
    modal(
      '数据盘同步报告',
      `<pre>${esc(JSON.stringify(r, null, 2))}</pre>`,
      [{ label: '关闭', fn: m => m.remove() }]
    );
  } catch (e) {
    toast(e.message);
  }
}

// ----------------------------------------------------
// AI Query Scheduler Execution
// ----------------------------------------------------
function aiConfig() {
  const cfg = JSON.parse(sessionStorage.getItem('pdb_ai_cfg') || '{}');
  modal(
    'OpenAI 兼容模型接口配置',
    `<div class="notice warn">
      API 密钥仅存储在当前浏览器 sessionStorage。
      智能检索调度专家在执行时会将解密后的结构化快照发送至该接口。
    </div>
    <div class="field">
      <label>API 完整 URL（例如 https://api.openai.com/v1/chat/completions）</label>
      <input id="aiurl" value="${esc(cfg.url || '')}">
    </div>
    <div class="field">
      <label>模型名称（例如 gpt-4o, claude-3-5-sonnet-20241022, deepseek-chat）</label>
      <input id="aimodel" value="${esc(cfg.model || '')}">
    </div>
    <div class="field">
      <label>API Key</label>
      <input id="aikey" type="password" value="${esc(cfg.key || '')}">
    </div>
    <div class="field">
      <label>单轮候选上下文限制数</label>
      <input id="ailimit" type="number" value="${cfg.limit || 80}">
    </div>`,
    [{
      label: '保存配置',
      fn: x => {
        sessionStorage.setItem('pdb_ai_cfg', JSON.stringify({
          url: x.querySelector('#aiurl').value.trim(),
          model: x.querySelector('#aimodel').value.trim(),
          key: x.querySelector('#aikey').value.trim(),
          limit: Number(x.querySelector('#ailimit').value) || 80
        }));
        x.remove();
        toast('AI 配置已保存在当前浏览器会话');
      }
    }]
  );
}

async function runAIScheduler(feedback = '') {
  const q = $('#aiquery')?.value.trim();
  if (!q) return toast('请先输入要检索的自然语言描述');

  const statusEl = $('#aischedulerstatus');
  const outEl = $('#aires');
  const feedbackPanel = $('#aifeedbackpanel');

  if (!activeScheduler) {
    activeScheduler = new AIQueryScheduler();
  }

  if (statusEl) {
    statusEl.innerHTML = `<div class="notice">
      <b>智能检索专家调度中 (第 ${activeScheduler.round + 1} 轮)...</b><br>
      正在准备知识库结构化快照，分析高可信板块与次可信特征权重...
    </div>`;
  }

  const cfg = JSON.parse(sessionStorage.getItem('pdb_ai_cfg') || '{}');

  try {
    const res = await activeScheduler.scheduleStep(q, feedback, cfg);

    if (res.action === 'stop') {
      if (statusEl) {
        statusEl.innerHTML = `<div class="notice ok">
          <b>调度结束 (第 ${activeScheduler.round} 轮)：${esc(res.reason)}</b><br>
          <small>思考过程：${esc(res.think_process || '已收敛')}</small>
        </div>`;
      }
      if (feedbackPanel) feedbackPanel.classList.add('hidden');
      renderSchedulerResults(res.candidates);
      return;
    }

    // Results received
    if (statusEl) {
      statusEl.innerHTML = `<div class="notice">
        <b>第 ${res.round} 轮调度决策：</b>${esc(res.think_process)}<br>
        当前筛选出 <b>${res.count}</b> 个候选资源。
      </div>`;
    }

    renderSchedulerResults(res.candidates);

    if (res.needsRefinement) {
      // > 20 candidates: auto-refine / prompt AI to narrow down
      if (feedbackPanel) {
        feedbackPanel.classList.remove('hidden');
        $('#aifeedbackmsg').innerHTML = `当前候选数量较多（<b>${res.count} 项 > 20</b>）。调度专家已准备在下一轮进一步收紧规则，或者您可以在下方补充新线索。`;
      }
    } else {
      // <= 20 candidates: prompt user feedback
      if (feedbackPanel) {
        feedbackPanel.classList.remove('hidden');
        $('#aifeedbackmsg').innerHTML = `当前候选项已收敛至 <b>${res.count} 项 (<= 20)</b>。请检查下方候选清单。若已包含目标资源请点击“已找到目标资源”，若未命中可补充新线索继续。`;
      }
    }

    // Bind Feedback Buttons
    const btnFound = $('#btnfoundtarget');
    if (btnFound) {
      btnFound.onclick = () => {
        if (feedbackPanel) feedbackPanel.classList.add('hidden');
        if (statusEl) {
          statusEl.innerHTML = `<div class="notice ok">
            <b>检索完成！用户已确认找到目标资源。</b>
          </div>`;
        }
        toast('智能检索成功完成');
      };
    }

    const btnSubmit = $('#btnsubmitclue');
    if (btnSubmit) {
      btnSubmit.onclick = () => {
        const newClue = $('#newclueinput')?.value.trim();
        if (!newClue) return toast('请输入新线索后再提交');
        const input = $('#newclueinput');
        if (input) input.value = '';
        runAIScheduler(newClue);
      };
    }

  } catch (err) {
    if (statusEl) {
      statusEl.innerHTML = `<div class="notice bad">调度执行出错：${esc(err.message)}</div>`;
    }
  }
}

function renderSchedulerResults(candidates) {
  const outEl = $('#aires');
  if (!outEl) return;

  if (!candidates || candidates.length === 0) {
    outEl.innerHTML = '<div class="muted">没有匹配的候选资源。</div>';
    return;
  }

  outEl.innerHTML = candidates.map(c => {
    const isFile = c.resource_type === 'file';
    return `<div class="item">
      <div class="item-main">
        <div class="item-title">
          ${esc(c.filename)} <span class="pill ${isFile ? '' : 'ok'}">${isFile ? '文件' : '文章'} · ${esc(c.extension)}</span>
        </div>
        <div class="item-meta">
          <span class="code">${esc(c.rid)}</span> · 所属板块：<b>${esc(c.panel)}</b> · 时间：${esc(c.upload_time)}
          ${c.summary_ai ? `<br><b>AI概括：</b>${esc(c.summary_ai)}` : ''}
          ${c.tag_ai?.length ? `<br><b>AI标签：</b>${c.tag_ai.map(t => `<span class="tag">${esc(t)}</span>`).join('')}` : ''}
          ${c.tag_human?.length ? `<br><b>人工标签：</b>${c.tag_human.map(t => `<span class="tag">${esc(t)}</span>`).join('')}` : ''}
        </div>
      </div>
      <div class="actions">
        ${isFile ? `
          <button class="secondary" data-file-detail="${c.rid}">详情</button>
          <button class="secondary" data-file-download="${c.rid}">下载</button>
        ` : `
          <button class="secondary" data-article-edit="${c.rid}">编辑</button>
        `}
      </div>
    </div>`;
  }).join('');

  outEl.querySelectorAll('[data-file-detail]').forEach(b => b.onclick = () => fileDetail(b.dataset.fileDetail));
  outEl.querySelectorAll('[data-file-download]').forEach(b => b.onclick = () => downloadFile(b.dataset.fileDownload));
  outEl.querySelectorAll('[data-article-edit]').forEach(b => b.onclick = () => openArticleEditor(articles.find(a => a.article_id === b.dataset.articleEdit)));
}

// Local Search
async function localSearch() {
  const q = $('#localq')?.value.trim().toLowerCase();
  const mode = $('#localmode')?.value;
  const folder = $('#localfolder')?.value;
  const date = $('#localdate')?.value.trim();
  const precision = $('#dateprecision')?.value;

  const lens = { year: 4, month: 7, day: 10, hour: 13, minute: 16 };
  const datePrefix = date ? date.slice(0, lens[precision] || 10) : '';

  const out = [];
  for (const f of files) {
    if (folder && f.folder_code !== folder) continue;
    const localTime = new Date(f.created_at).toLocaleString('sv-SE', { timeZone: 'Asia/Shanghai', hour12: false }).replace(' ', 'T');
    if (datePrefix && !localTime.startsWith(datePrefix)) continue;
    const m = f.meta || await decryptObj(f.metadata_cipher);
    f.meta = m;
    const hay = [f.file_id, m.filename, m.category, JSON.stringify(m)].join(' ').toLowerCase();
    if (q && (mode === 'exact' ? !hay.split(/[\s,，;；:：]/).includes(q) : !hay.includes(q))) continue;
    out.push({ ...f, meta: m });
  }

  const resEl = $('#localres');
  if (resEl) {
    resEl.innerHTML = fileRows(out);
    resEl.querySelectorAll('[data-file-detail]').forEach(b => b.onclick = () => fileDetail(b.dataset.fileDetail));
    resEl.querySelectorAll('[data-file-download]').forEach(b => b.onclick = () => downloadFile(b.dataset.fileDownload));
  }
}

// ----------------------------------------------------
// File Upload Orchestration
// ----------------------------------------------------
async function uploadModal() {
  const data = drives.filter(d => d.drive_type === 'data');
  const m = modal(
    '上传文件到分布式网盘',
    `<div class="two-col">
      <div>
        <div class="field">
          <label>选择文件 *</label>
          <input id="upfile" type="file" multiple>
        </div>
        <div class="field">
          <label>所属板块 *</label>
          <select id="upfolder">
            <option value="">请选择板块</option>
            ${folders.map(f => `<option value="${f.folder_code}">${esc(f.name)} (${f.folder_code})</option>`).join('')}
          </select>
        </div>
        <div class="split">
          <div class="field">
            <label>文件类型</label>
            <select id="upkind">
              <option value="other">其他</option>
              <option value="audio">音频</option>
              <option value="video">视频</option>
              <option value="image">图片</option>
              <option value="document">文档</option>
              <option value="archive">压缩包</option>
            </select>
          </div>
          <div class="field">
            <label>文件后缀</label>
            <input id="upext" placeholder="如 pdf, mp4, docx">
          </div>
        </div>
        <div class="field">
          <label>分类 / 描述说明 *</label>
          <input id="upcategory" placeholder="例如：历史资料、设计电路、工作报告">
        </div>
        <div class="field">
          <label>标签（逗号分隔）</label>
          <input id="uptags" placeholder="人工标签，多个逗号分隔">
        </div>
        <div class="field">
          <label>内容概括</label>
          <textarea id="upsummary" placeholder="文件内容摘要，可粘贴外部 AI 概括"></textarea>
        </div>
        <div class="field">
          <label>内容片段（每行一段）</label>
          <textarea id="upexcerpts" placeholder="关键引文或片段"></textarea>
        </div>
        <div class="field">
          <label>自定义字段（每行：字段名=字段值）</label>
          <textarea id="upcustom" placeholder="地点=北京\n人物=张三"></textarea>
        </div>
        <div class="field">
          <label>关联文件 ID（逗号分隔）</label>
          <input id="uprelated" placeholder="可选 32 位文件 ID">
        </div>
      </div>
      <div>
        <h3>上传目标主数据盘</h3>
        <div class="notice warn">程序将检测目标盘服务端 API 与浏览器域名可达性，异常时将暂停确认。</div>
        ${data.map(d => `<label class="checkrow">
          <input type="checkbox" class="uptarget" value="${esc(d.id)}" checked>
          <b>${esc(d.name)}</b> <span class="muted small">(${esc(d.id)})</span>
        </label>`).join('') || '<div class="muted">请先在设置中添加主数据盘 (data)。</div>'}
        <hr style="border:0;border-top:1px solid var(--line);margin:16px 0">
        <div id="uploadstatus" class="small muted">准备就绪。</div>
      </div>
    </div>`,
    [{ label: '开始加密并上传', fn: async x => { await performUpload(x); } }]
  );
  return m;
}

async function performUpload(m) {
  const q = id => m.querySelector('#' + id);
  const selectedFiles = [...(q('upfile')?.files || [])];
  const folder = q('upfolder')?.value;
  const category = q('upcategory')?.value.trim();
  const targets = [...m.querySelectorAll('.uptarget:checked')].map(x => x.value);

  if (!selectedFiles.length || !folder || !category || !targets.length) {
    return toast('请选择文件、所属板块、分类说明以及至少一个数据盘');
  }

  const status = q('uploadstatus');
  if (status) status.textContent = '正在检测用户端域名可达性…';

  const client = {};
  for (const id of targets) {
    const d = drives.find(x => x.id === id);
    if (!d) continue;
    client[id] = [];
    for (const domain of d.domains) {
      try {
        const r = await fetch(domain + '?action=ping', { mode: 'cors', cache: 'no-store', signal: AbortSignal.timeout(6000) });
        const b = await r.json();
        client[id].push({ url: domain, ok: r.ok && b.ok === true });
      } catch (e) {
        client[id].push({ url: domain, ok: false, error: String(e) });
      }
    }
  }

  if (status) status.textContent = '正在由 Worker 验证服务端 API…';
  let check;
  try {
    check = await post('/api/drives/health', client);
  } catch (e) {
    if (status) status.textContent = e.message;
    return;
  }

  const summaries = (check.items || []).filter(x => targets.includes(x.id));
  const bad = summaries.filter(x => !x.server_ok || !x.client_available.length);
  let confirmPartial = false;
  if (bad.length) {
    const details = summaries.map(x => `${x.name}：${x.status}\n服务端：${x.server_ok ? '正常' : '不可用'}；浏览器可用：${x.client_available.length}`).join('\n\n');
    confirmPartial = confirm(`检测到不可用目标盘：\n\n${details}\n\n是否仍上传到可用盘？取消则本次放弃上传。`);
    if (!confirmPartial) {
      if (status) status.textContent = '上传已取消。';
      return;
    }
  }

  const settings = await api('/api/settings').catch(() => ({ settings: {} }));
  const maxExcerpt = Number(settings.settings?.max_excerpt_chars || 1000);
  const excerpts = q('upexcerpts')?.value.split('\n').filter(Boolean) || [];
  if (excerpts.join('').length > maxExcerpt) {
    if (status) status.textContent = `内容片段合计 ${excerpts.join('').length} 字，超出系统上限 ${maxExcerpt} 字。`;
    return;
  }

  const common = {
    category,
    tags: (q('uptags')?.value || '').split(/[,，]/).map(x => x.trim()).filter(Boolean),
    tag_human: (q('uptags')?.value || '').split(/[,，]/).map(x => x.trim()).filter(Boolean),
    tag_ai: [],
    summary: q('upsummary')?.value || '',
    summary_human: q('upsummary')?.value || '',
    summary_ai: '',
    excerpts,
    custom_fields: Object.fromEntries(
      (q('upcustom')?.value || '').split('\n').filter(Boolean).map(line => {
        const i = line.indexOf('=');
        return i > 0 ? [line.slice(0, i).trim(), line.slice(i + 1).trim()] : ['', ''];
      }).filter(x => x[0])
    ),
    folder_code: folder,
    related_ids: (q('uprelated')?.value || '').split(/[,，]/).map(x => x.trim()).filter(x => /^[A-Z0-9]{32}$/.test(x))
  };

  const allResults = [];
  for (let i = 0; i < selectedFiles.length; i++) {
    const file = selectedFiles[i];
    if (status) status.textContent = `正在加密并上传 (${i + 1}/${selectedFiles.length})：${file.name}`;
    try {
      const meta = { ...common, filename: file.name };
      const cipher = await encryptObj(meta);
      const encryptedBlob = await encryptFileBlob(file);
      const ext = (q('upext')?.value || file.name.split('.').pop() || 'bin').replace(/^\./, '').toLowerCase();

      const form = new FormData();
      form.set('file', encryptedBlob, file.name + '.pdb');
      form.set('folder_code', folder);
      form.set('extension', ext);
      form.set('kind', q('upkind')?.value || 'other');
      form.set('category', category);
      form.set('metadata_cipher', cipher);
      form.set('targets', JSON.stringify(targets));
      form.set('client_status', JSON.stringify(client));
      form.set('confirm_partial', confirmPartial ? 'true' : 'false');
      form.set('mime', file.type || 'application/octet-stream');
      form.set('filename', file.name);
      form.set('related_ids', JSON.stringify(common.related_ids));

      const result = await api('/api/files/upload', { method: 'POST', body: form });
      allResults.push({ file: file.name, ...result });
    } catch (e) {
      allResults.push({ file: file.name, error: e.message });
    }
  }

  if (status) {
    status.innerHTML = `<div class="notice ${allResults.every(x => x.ok) ? 'ok' : 'warn'}">
      批量上传完成：${allResults.filter(x => x.ok).length}/${allResults.length} 成功。<br>
      ${allResults.map(x => `${esc(x.file)}: ${esc(x.summary || x.error || '成功')} ${x.file_id ? `(${esc(x.file_id)})` : ''}`).join('<br>')}
    </div>`;
  }
  await loadAll();
  toast(`上传完成：${allResults.filter(x => x.ok).length}/${allResults.length} 成功`);
}

// ----------------------------------------------------
// Authentication & Setup Views
// ----------------------------------------------------
function authView(setup = false) {
  app.innerHTML = `<div class="auth">
    <div class="card">
      <div class="brand" style="margin-bottom:22px">
        <div class="logo">PD</div>
        <div>
          <h1>Personal Database</h1>
          <small>Private · Distributed · Encrypted</small>
        </div>
      </div>
      ${setup ? `
        <h2>初始化：创建管理员账户</h2>
        <p>创建两套彼此独立的凭据：第一套用于日常登录，第二套用于系统与网盘设置解锁。</p>
        <div class="field">
          <label>管理员登录用户名</label>
          <input id="un" autocomplete="username" value="admin">
        </div>
        <div class="field">
          <label>管理员登录密码（至少 6 位）</label>
          <input id="pw" type="password" autocomplete="new-password" minlength="6">
        </div>
        <div class="field">
          <label>设置专用账号（不能与登录账号相同）</label>
          <input id="sun" autocomplete="off" value="settings-admin">
        </div>
        <div class="field">
          <label>设置专用密码（至少 6 位，不同于登录密码）</label>
          <input id="spw" type="password" autocomplete="new-password" minlength="6">
        </div>
        <button id="setup" style="width:100%">创建账户并进入系统</button>
      ` : `
        <h2>管理员登录</h2>
        <p>个人分布式数据库安全访问通道。</p>
        <div class="field">
          <label>用户名</label>
          <input id="un" autocomplete="username">
        </div>
        <div class="field">
          <label>密码</label>
          <input id="pw" type="password" autocomplete="current-password">
        </div>
        <button id="login" style="width:100%">安全登录</button>
      `}
      <div id="autherr" class="notice bad hidden"></div>
    </div>
    <div class="footer">Cloudflare Workers + D1 · PHP Distributed WebDrive API v1</div>
  </div>`;

  if (setup) {
    const sBtn = $('#setup');
    if (sBtn) {
      sBtn.onclick = async () => {
        sBtn.disabled = true;
        sBtn.textContent = '正在初始化…';
        try {
          const r = await post('/api/setup', {
            username: $('#un').value.trim(),
            password: $('#pw').value,
            settings_username: $('#sun').value.trim(),
            settings_password: $('#spw').value
          });
          username = r.username;
          toast('初始化成功，正在进入系统');
          await afterLogin();
        } catch (e) {
          showAuthErr(e.message);
          sBtn.disabled = false;
          sBtn.textContent = '创建账户并完成初始化';
        }
      };
    }
  } else {
    const lBtn = $('#login');
    if (lBtn) {
      lBtn.onclick = async () => {
        try {
          const r = await post('/api/login', {
            username: $('#un').value.trim(),
            password: $('#pw').value
          });
          username = r.username;
          await afterLogin();
        } catch (e) {
          showAuthErr(e.message);
        }
      };
    }
  }
}

function showAuthErr(s) {
  const e = $('#autherr');
  if (e) {
    e.textContent = s;
    e.classList.remove('hidden');
  }
}

function installerView(status) {
  const stage = status.stage;
  let title = '部署后安装向导';
  let intro = '';
  let steps = '';
  const done = (label, ok) => `<div class="item"><div class="item-main">${esc(label)}</div><span class="pill ${ok ? 'ok' : 'bad'}">${ok ? '已完成' : '待完成'}</span></div>`;

  if (stage === 'bind_database') {
    title = '第 1 步：绑定 D1 数据库';
    intro = '请在 Cloudflare Workers 控制台将 D1 数据库绑定到变量名 DB。';
    steps = `${done('Worker 已部署并可访问', true)}${done('绑定 D1 数据库（变量名 DB）', false)}`;
  } else if (stage === 'apply_migrations') {
    title = '第 2 步：一键初始化数据库';
    intro = 'D1 绑定成功，点击下方按钮自动创建全部数据表与默认配置。';
    steps = `${done('Worker 运行正常', true)}${done('D1 数据库已绑定', true)}${done('自动执行 0001–0006 迁移', false)}
      <button id="autoinstall" style="width:100%;margin-top:12px">一键安装数据库</button>
      <button id="forceinstall" class="danger" style="width:100%;margin-top:8px">强制初始化（保留现有数据）</button>
      <div id="installprogress" class="small muted" style="margin-top:10px"></div>`;
  } else if (stage === 'install_blocked') {
    title = '数据库状态检测拦截';
    intro = '检测到非空 D1 数据库。为保护数据安全，请选择强制安装或检查表结构。';
    steps = `${done('D1 数据库已绑定', true)}${done('数据库完整性校验', false)}
      <button id="forceinstall" class="danger" style="width:100%;margin-top:12px">强制安装（保留现有数据）</button>
      <div id="installprogress" class="small muted" style="margin-top:10px"></div>`;
  } else {
    title = '安装环境正常';
    intro = '所有组件已就绪。';
    steps = `${done('Worker 运行正常', true)}${done('D1 数据库已绑定', true)}${done('迁移已完成', true)}`;
  }

  app.innerHTML = `<div class="auth">
    <div class="card">
      <div class="brand" style="margin-bottom:22px">
        <div class="logo">PD</div>
        <div>
          <h1>Personal Database</h1>
          <small>Cloudflare Workers + D1 · 安装向导</small>
        </div>
      </div>
      <h2>${esc(title)}</h2>
      <p>${esc(intro)}</p>
      <div class="list">${steps}</div>
      <div class="actions" style="margin-top:18px">
        <button id="installcheck">重新检测并刷新</button>
      </div>
    </div>
  </div>`;

  const checkBtn = $('#installcheck');
  if (checkBtn) checkBtn.onclick = () => session();

  const runInstall = async (btn, force) => {
    btn.disabled = true;
    btn.textContent = '正在执行迁移…';
    const progress = $('#installprogress');
    if (progress) progress.textContent = '正在由 Worker 执行 SQL 事务…';
    try {
      await post('/api/installation/install', { force, missing_columns:status.missing_columns });
      toast('数据库初始化完成');
      await session();
    } catch (e) {
      toast('安装失败：' + e.message);
      btn.disabled = false;
      btn.textContent = '重试';
    }
  };

  const autoInst = $('#autoinstall');
  if (autoInst) autoInst.onclick = () => runInstall(autoInst, false);
  const forceInst = $('#forceinstall');
  if (forceInst) forceInst.onclick = () => runInstall(forceInst, true);
}

// Start Application on Load
window.addEventListener('DOMContentLoaded', () => {
  session().catch(err => {
    console.error('Boot error:', err);
    app.innerHTML = `<div class="notice bad" style="margin:40px auto;max-width:500px">系统启动异常：${esc(err.message)}</div>`;
  });
});

})();
