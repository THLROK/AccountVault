/* AccountVault Modern Frontend Controller */

(() => {
  "use strict";

  const TOKEN = window.__VAULT_TOKEN__ || "";

  // Category color palette (matches the colorful folder icons in the reference UI)
  const CATEGORY_STYLES = {
    "常用": { folder: "#7C3AED", pastel: "pastel-purple" },
    "工作": { folder: "#EAB308", pastel: "pastel-amber" },
    "金融支付": { folder: "#3B82F6", pastel: "pastel-blue" },
    "社交邮箱": { folder: "#F97316", pastel: "pastel-orange" },
    "购物生活": { folder: "#10B981", pastel: "pastel-green" },
    "影音娱乐": { folder: "#EC4899", pastel: "pastel-rose" },
    "开发技术": { folder: "#6366F1", pastel: "pastel-purple" },
    "政务证件": { folder: "#0D9488", pastel: "pastel-teal" },
    "其他": { folder: "#64748B", pastel: "pastel-slate" },
  };

  const FALLBACK_COLORS = [
    { folder: "#7C3AED", pastel: "pastel-purple" },
    { folder: "#0D9488", pastel: "pastel-teal" },
    { folder: "#3B82F6", pastel: "pastel-blue" },
    { folder: "#F97316", pastel: "pastel-orange" },
    { folder: "#10B981", pastel: "pastel-green" },
    { folder: "#EC4899", pastel: "pastel-rose" },
  ];

  function getCategoryStyle(name) {
    if (CATEGORY_STYLES[name]) return CATEGORY_STYLES[name];
    let hash = 0;
    for (let i = 0; i < (name || "").length; i++) {
      hash = (hash * 31 + name.charCodeAt(i)) | 0;
    }
    return FALLBACK_COLORS[Math.abs(hash) % FALLBACK_COLORS.length];
  }

  function folderSvg(color) {
    return `<svg width="15" height="15" viewBox="0 0 24 24" fill="${color}" stroke="${color}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z"/></svg>`;
  }

  function keyBadgeSvg() {
    return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;
  }

  function getFirstChar(title) {
    const trimmed = String(title || "").trim();
    if (!trimmed) return "?";
    const first = Array.from(trimmed)[0];
    return /[a-z]/.test(first) ? first.toUpperCase() : first;
  }

  function renderAccountAvatar(entry, sizeClass = "pastel-sm") {
    const st = getCategoryStyle(entry.category);
    const letter = getFirstChar(entry.title);
    if (entry.icon_data) {
      return `
        <div class="site-avatar ${sizeClass}" data-fallback-letter="${esc(letter)}" data-fallback-pastel="${st.pastel}">
          <img src="${esc(entry.icon_data)}" alt="" onerror="const p=this.parentElement;p.className='pastel-icon ${sizeClass} '+p.dataset.fallbackPastel+' avatar-letter';p.textContent=p.dataset.fallbackLetter;" />
        </div>`;
    }
    return `<div class="pastel-icon ${sizeClass} ${st.pastel} avatar-letter">${esc(letter)}</div>`;
  }

  function eyeSvg(open) {
    if (open) {
      return `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>`;
    }
    return `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`;
  }

  // App state
  const state = {
    unlocked: false,
    exists: false,
    entries: [],
    dashboard: null,
    settings: { auto_lock_minutes: 10, clipboard_clear_seconds: 20, theme: "system" },
    vaultPath: "",
    activeNav: "dashboard", // dashboard | all | favorites | generator | settings | cat:<name>
    selectedId: null,
    detailPwdVisible: false,
    editingId: null,
    editingIconData: "",
    draggingEntryId: null,
    pendingBackupB64: null,
    userActiveSinceBeat: false,
    clipCountdownTimer: null,
    acItems: [],
    acIndex: -1,
  };

  // ===========================================================================
  // API Client
  // ===========================================================================

  async function api(path, options = {}) {
    const headers = Object.assign(
      { "X-Vault-Token": TOKEN },
      options.body ? { "Content-Type": "application/json" } : {},
      options.headers || {}
    );
    const resp = await fetch(path, Object.assign({}, options, { headers }));
    if (resp.status === 401 && path !== "/api/vault/unlock" && path !== "/api/vault/change-password" && path !== "/api/backup/import") {
      showLockedState("保险箱已锁定，请重新输入主密码");
      throw new Error("保险箱已锁定");
    }
    const contentType = resp.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "请求失败");
      return data;
    }
    if (!resp.ok) throw new Error("请求失败");
    return resp;
  }

  // ===========================================================================
  // Helpers: Escape, Relative Time, Toast, Theme
  // ===========================================================================

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatRelative(isoStr) {
    if (!isoStr) return "尚未查看";
    const dt = new Date(isoStr.replace(" ", "T"));
    if (isNaN(dt.getTime())) return isoStr.slice(0, 10);
    const diffSec = Math.max(0, Math.floor((Date.now() - dt.getTime()) / 1000));
    if (diffSec < 60) return "刚刚";
    const mins = Math.floor(diffSec / 60);
    if (mins < 60) return `${mins} 分钟前`;
    const hours = Math.floor(mins / 60);
    if (hours < 24) return `${hours} 小时前`;
    const days = Math.floor(hours / 24);
    if (days < 30) return `${days} 天前`;
    const months = Math.floor(days / 30);
    if (months < 12) return `${months} 个月前`;
    return `${Math.floor(months / 12)} 年前`;
  }

  let activeSecretToast = null;

  function showToast(message, isError = false, duration = 2600) {
    const container = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = "toast" + (isError ? " toast-error" : "");
    el.textContent = message;
    container.appendChild(el);
    if (duration > 0) {
      setTimeout(() => el.remove(), duration);
    }
    return el;
  }

  function applyTheme(mode) {
    const pref = mode || localStorage.getItem("av_theme") || "system";
    localStorage.setItem("av_theme", pref);
    let resolved = pref;
    if (pref === "system") {
      resolved = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    }
    document.documentElement.setAttribute("data-theme", resolved);
    document.querySelectorAll(".theme-opt").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.theme === pref);
    });
  }

  // ===========================================================================
  // Password Strength Client Mirror (instant zero-latency feedback)
  // ===========================================================================

  function evalStrength(pwd) {
    if (!pwd) return { score: 0, label: "未输入", color: "#94a3b8" };
    let score = 0;
    const len = pwd.length;
    if (len >= 6) score += 15;
    if (len >= 10) score += 20;
    if (len >= 14) score += 15;
    if (len >= 18) score += 10;
    const variety = [/[a-z]/.test(pwd), /[A-Z]/.test(pwd), /\d/.test(pwd), /[^a-zA-Z0-9]/.test(pwd)].filter(Boolean).length;
    score += variety * 10;
    const uniqueRatio = new Set(pwd).size / Math.max(1, len);
    if (uniqueRatio < 0.5) score = Math.max(10, score - 20);
    score = Math.min(100, score);
    if (score < 35) return { score, label: "较弱", color: "#dc2626" };
    if (score < 60) return { score, label: "一般", color: "#d97706" };
    if (score < 85) return { score, label: "较强", color: "#2563eb" };
    return { score, label: "极强", color: "#16a34a" };
  }

  function renderStrengthMeter(barId, labelId, pwd) {
    const { score, label, color } = evalStrength(pwd);
    const bar = document.getElementById(barId);
    const lbl = document.getElementById(labelId);
    if (bar) {
      bar.style.width = `${score}%`;
      bar.style.backgroundColor = color;
    }
    if (lbl) {
      lbl.textContent = label;
      lbl.style.color = color;
    }
  }

  // ===========================================================================
  // Clipboard with Countdown Toast
  // ===========================================================================

  async function copyText(text, label, isSecret = false, entryId = "") {
    if (!text) return;
    try {
      const res = await api("/api/clipboard/copy", {
        method: "POST",
        body: JSON.stringify({ text, is_secret: isSecret, entry_id: entryId }),
      });

      if (state.clipCountdownTimer) {
        clearInterval(state.clipCountdownTimer);
        state.clipCountdownTimer = null;
      }
      if (activeSecretToast) {
        activeSecretToast.remove();
        activeSecretToast = null;
      }

      if (isSecret && res.clear_seconds > 0) {
        let remaining = res.clear_seconds;
        const toast = showToast(`已复制密码 · ${remaining} 秒后自动清空剪贴板`, false, 0);
        activeSecretToast = toast;
        state.clipCountdownTimer = setInterval(() => {
          remaining -= 1;
          if (remaining <= 0) {
            clearInterval(state.clipCountdownTimer);
            state.clipCountdownTimer = null;
            toast.textContent = "剪贴板中的密码已自动清空";
            setTimeout(() => {
              toast.remove();
              if (activeSecretToast === toast) activeSecretToast = null;
            }, 2200);
          } else {
            toast.textContent = `已复制密码 · ${remaining} 秒后自动清空剪贴板`;
          }
        }, 1000);
      } else {
        showToast(`已复制${label}`);
      }

      if (entryId) {
        await refreshState(false);
      }
    } catch (err) {
      showToast(err.message || "复制失败", true);
    }
  }

  // ===========================================================================
  // Auth Flow
  // ===========================================================================

  function showLockedState(notice = "") {
    state.unlocked = false;
    state.entries = [];
    state.dashboard = null;
    state.selectedId = null;

    document.getElementById("app-shell").classList.add("hidden");
    document.getElementById("auth-screen").classList.remove("hidden");

    const noticeEl = document.getElementById("auth-notice");
    if (notice) {
      noticeEl.textContent = notice;
      noticeEl.classList.remove("hidden");
    } else {
      noticeEl.classList.add("hidden");
    }

    const createForm = document.getElementById("create-vault-form");
    const unlockForm = document.getElementById("unlock-vault-form");
    document.getElementById("create-error").classList.add("hidden");
    document.getElementById("unlock-error").classList.add("hidden");
    ["create-pwd", "create-pwd-confirm", "unlock-pwd"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.classList.add("pwd-masked");
    });
    document.querySelectorAll(".eye-icon").forEach((el) => {
      el.innerHTML = eyeSvg(false);
    });

    if (state.exists) {
      createForm.classList.add("hidden");
      unlockForm.classList.remove("hidden");
      const inp = document.getElementById("unlock-pwd");
      inp.value = "";
      setTimeout(() => inp.focus(), 40);
    } else {
      unlockForm.classList.add("hidden");
      createForm.classList.remove("hidden");
      const inp = document.getElementById("create-pwd");
      inp.value = "";
      document.getElementById("create-pwd-confirm").value = "";
      renderStrengthMeter("create-strength-bar", "create-strength-label", "");
      setTimeout(() => inp.focus(), 40);
    }
  }

  async function boot() {
    applyTheme(localStorage.getItem("av_theme") || "system");

    // Initialize eye icons on auth forms
    document.querySelectorAll(".eye-icon").forEach((el) => {
      el.innerHTML = eyeSvg(false);
    });

    try {
      const status = await api("/api/status");
      state.exists = status.exists;
      state.unlocked = status.unlocked;
      state.vaultPath = status.vault_path || "";
      if (status.unlocked) {
        await enterWorkspace();
      } else {
        showLockedState(status.lock_reason || "");
      }
    } catch (err) {
      showToast("无法连接本地加密服务：" + err.message, true, 0);
    }
  }

  async function enterWorkspace() {
    document.getElementById("auth-screen").classList.add("hidden");
    document.getElementById("app-shell").classList.remove("hidden");
    await refreshState(true);
  }

  async function refreshState(renderView = true) {
    const data = await api("/api/state");
    state.unlocked = true;
    state.exists = true;
    state.entries = data.entries || [];
    state.dashboard = data.dashboard || null;
    state.settings = Object.assign(state.settings, data.settings || {});
    state.vaultPath = data.vault_path || "";
    if (state.settings.theme) {
      applyTheme(state.settings.theme);
    }
    renderSidebar();
    if (renderView) {
      renderCurrentView();
    } else if (state.activeNav === "dashboard") {
      renderDashboard();
    } else if (isAccountsView()) {
      renderAccountsView();
    }
  }

  function isAccountsView() {
    return state.activeNav === "all" || state.activeNav === "favorites" || state.activeNav.startsWith("cat:");
  }

  // ===========================================================================
  // Navigation & Sidebar Rendering
  // ===========================================================================

  function setNav(navKey, options = {}) {
    state.activeNav = navKey;
    if (options.sort) {
      document.getElementById("accounts-sort").value = options.sort;
    }
    if (options.selectId) {
      state.selectedId = options.selectId;
      state.detailPwdVisible = false;
    }
    renderSidebar();
    renderCurrentView();
  }

  function renderSidebar() {
    const dash = state.dashboard;
    document.getElementById("nav-count-all").textContent = dash ? dash.stats.total : state.entries.length;
    document.getElementById("nav-count-fav").textContent = dash ? dash.stats.favorites : 0;

    document.querySelectorAll(".sidebar-nav .nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.nav === state.activeNav);
    });

    const catContainer = document.getElementById("sidebar-categories");
    const categories = (dash && dash.categories) || [];
    const catCounts = (dash && dash.category_counts) || {};

    catContainer.innerHTML = categories
      .map((cat) => {
        const st = getCategoryStyle(cat);
        const count = catCounts[cat] || 0;
        const active = state.activeNav === `cat:${cat}` ? "active" : "";
        return `
          <button class="cat-item ${active}" data-cat="${esc(cat)}">
            <span class="cat-chevron">›</span>
            <span class="cat-folder-icon">${folderSvg(st.folder)}</span>
            <span class="nav-label">${esc(cat)}</span>
            ${count > 0 ? `<span class="nav-count">${count}</span>` : ""}
          </button>`;
      })
      .join("");

    catContainer.querySelectorAll(".cat-item").forEach((btn) => {
      btn.addEventListener("click", () => setNav(`cat:${btn.dataset.cat}`));

      // Drag-and-drop categorization drop target
      btn.addEventListener("dragover", (ev) => {
        if (!state.draggingEntryId) return;
        ev.preventDefault();
        ev.dataTransfer.dropEffect = "move";
        btn.classList.add("drop-target");
      });
      btn.addEventListener("dragleave", () => {
        btn.classList.remove("drop-target");
      });
      btn.addEventListener("drop", async (ev) => {
        ev.preventDefault();
        btn.classList.remove("drop-target");
        document.querySelector(".sidebar").classList.remove("is-dragging");
        const entryId = ev.dataTransfer.getData("text/plain") || state.draggingEntryId;
        state.draggingEntryId = null;
        if (!entryId) return;
        const targetCat = btn.dataset.cat;
        const entry = state.entries.find((x) => x.id === entryId);
        if (!entry) return;
        if (entry.category === targetCat) {
          showToast(`「${entry.title}」已在「${targetCat}」分类中`);
          return;
        }
        try {
          await api(`/api/entries/${entryId}/category`, {
            method: "PUT",
            body: JSON.stringify({ category: targetCat }),
          });
          await refreshState(true);
          showToast(`已将「${entry.title}」移至「${targetCat}」`);
        } catch (err) {
          showToast(err.message || "移动分类失败", true);
        }
      });
    });
  }

  function renderCurrentView() {
    const views = ["view-dashboard", "view-accounts", "view-generator", "view-settings"];
    views.forEach((id) => document.getElementById(id).classList.add("hidden"));

    const crumb = document.getElementById("topbar-breadcrumb");
    if (state.activeNav === "dashboard") {
      crumb.textContent = "概览";
      document.getElementById("view-dashboard").classList.remove("hidden");
      renderDashboard();
    } else if (isAccountsView()) {
      if (state.activeNav === "all") crumb.textContent = "全部账号";
      else if (state.activeNav === "favorites") crumb.textContent = "置顶收藏";
      else crumb.textContent = `分类目录 / ${state.activeNav.slice(4)}`;
      document.getElementById("view-accounts").classList.remove("hidden");
      renderAccountsView();
    } else if (state.activeNav === "generator") {
      crumb.textContent = "密码生成器";
      document.getElementById("view-generator").classList.remove("hidden");
      if (!document.getElementById("gen-output").value) {
        generateInView();
      }
    } else if (state.activeNav === "settings") {
      crumb.textContent = "安全与备份";
      document.getElementById("view-settings").classList.remove("hidden");
      renderSettingsView();
    }
  }

  // ===========================================================================
  // Dashboard Rendering
  // ===========================================================================

  function renderDashboard() {
    const dash = state.dashboard;
    if (!dash) return;
    const s = dash.stats;

    document.getElementById("kpi-total").textContent = s.total;
    document.getElementById("kpi-total-sub").textContent = `${s.favorites} 个置顶收藏 · ${s.categories_used} 个分类已使用`;

    document.getElementById("kpi-strong").textContent = s.strong_passwords;
    document.getElementById("kpi-strong-sub").textContent =
      s.weak_passwords > 0 ? `${s.weak_passwords} 个较弱密码建议更新` : "当前所有密码强度良好";

    document.getElementById("kpi-dormant").textContent = s.dormant_count;
    document.getElementById("kpi-dormant-sub").textContent =
      s.dormant_count > 0 ? "长时间未登录 · 随时可一键找回" : "近期账号均保持活跃";

    document.getElementById("kpi-backups").textContent = s.backup_count;
    document.getElementById("kpi-backups-sub").textContent = "每次变更自动留存本地加密快照";

    // Recent activity list
    const recentEl = document.getElementById("dashboard-recent-list");
    if (!dash.recent.length) {
      recentEl.innerHTML = `
        <div class="empty-inline">
          还没有保存任何账号，点击右上角 <strong>+ 新建账号</strong> 开始吧。
        </div>`;
    } else {
      recentEl.innerHTML = dash.recent
        .map((e) => {
          const timeText = e.last_used_at ? `上次使用：${formatRelative(e.last_used_at)}` : `更新于 ${formatRelative(e.updated_at)}`;
          return `
            <div class="activity-item" data-open-id="${esc(e.id)}">
              ${renderAccountAvatar(e, "pastel-sm")}
              <div class="activity-body">
                <div class="activity-title">${esc(e.title)}${e.username ? ` · ${esc(e.username)}` : ""}</div>
                <div class="activity-meta">${esc(e.category)} · ${esc(timeText)}</div>
              </div>
              ${e.password ? `<button class="btn btn-secondary btn-xs row-quick-copy" data-quick-copy="${esc(e.id)}">复制密码</button>` : ""}
            </div>`;
        })
        .join("");
    }

    // Dormant list
    const dormantEl = document.getElementById("dashboard-dormant-list");
    if (!dash.dormant.length) {
      dormantEl.innerHTML = `<div class="empty-inline">暂无已存账号记录。</div>`;
    } else {
      dormantEl.innerHTML = dash.dormant
        .map((e) => {
          const idleLabel = e.last_used_at ? formatRelative(e.last_used_at) : "从未查看";
          return `
            <div class="dormant-item" data-open-id="${esc(e.id)}">
              ${renderAccountAvatar(e, "pastel-sm")}
              <div class="dormant-left">
                <div class="dormant-title">${esc(e.title)}</div>
                <div class="dormant-sub">${esc(e.username || e.bind_info || e.category)}</div>
              </div>
              <div class="dormant-right">
                ${e.password ? `<button class="btn btn-secondary btn-xs row-quick-copy" data-quick-copy="${esc(e.id)}">复制密码</button>` : ""}
                <span class="dormant-time">${esc(idleLabel)}</span>
              </div>
            </div>`;
        })
        .join("");
    }

    // Bind clicks on dashboard items
    document.querySelectorAll("#view-dashboard [data-open-id]").forEach((row) => {
      row.addEventListener("click", (ev) => {
        const copyBtn = ev.target.closest("[data-quick-copy]");
        if (copyBtn) {
          ev.stopPropagation();
          const entry = state.entries.find((x) => x.id === copyBtn.dataset.quickCopy);
          if (entry) copyText(entry.password, "密码", true, entry.id);
          return;
        }
        setNav("all", { selectId: row.dataset.openId });
      });
    });
  }

  // ===========================================================================
  // Accounts Split View Rendering
  // ===========================================================================

  function getFilteredAccounts() {
    const query = (document.getElementById("accounts-search").value || "").trim().toLowerCase();
    const sortBy = document.getElementById("accounts-sort").value || "default";

    let list = state.entries.filter((e) => {
      if (state.activeNav === "favorites" && !e.favorite) return false;
      if (state.activeNav.startsWith("cat:") && e.category !== state.activeNav.slice(4)) return false;
      if (query) {
        const hay = `${e.title} ${e.username} ${e.category} ${e.url} ${e.bind_info} ${e.notes}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    if (sortBy === "title") {
      list.sort((a, b) => Number(b.favorite) - Number(a.favorite) || a.title.localeCompare(b.title, "zh-CN"));
    } else if (sortBy === "recent_used") {
      list.sort((a, b) => (b.last_used_at || "").localeCompare(a.last_used_at || ""));
    } else if (sortBy === "least_used") {
      list.sort((a, b) => {
        const aNever = !a.last_used_at;
        const bNever = !b.last_used_at;
        if (aNever !== bNever) return aNever ? -1 : 1;
        return (a.last_used_at || a.updated_at || "").localeCompare(b.last_used_at || b.updated_at || "");
      });
    } else {
      list.sort((a, b) => Number(b.favorite) - Number(a.favorite) || (b.updated_at || "").localeCompare(a.updated_at || ""));
    }
    return list;
  }

  function renderAccountsView() {
    const items = getFilteredAccounts();
    const query = (document.getElementById("accounts-search").value || "").trim();
    document.getElementById("btn-clear-search").classList.toggle("hidden", !query);

    let titlePrefix = "全部账号";
    if (state.activeNav === "favorites") titlePrefix = "置顶收藏";
    else if (state.activeNav.startsWith("cat:")) titlePrefix = `分类：${state.activeNav.slice(4)}`;
    document.getElementById("vault-list-header").textContent = `${titlePrefix} (${items.length}) · 可拖动到左侧分类`;

    if (items.length && !items.some((x) => x.id === state.selectedId)) {
      state.selectedId = items[0].id;
      state.detailPwdVisible = false;
    } else if (!items.length) {
      state.selectedId = null;
    }

    const listEl = document.getElementById("vault-list-items");
    if (!items.length) {
      listEl.innerHTML = `<div class="empty-inline">${query ? "没有找到匹配的账号" : "当前分类下还没有账号"}</div>`;
    } else {
      listEl.innerHTML = items
        .map((e) => {
          const active = e.id === state.selectedId ? "active" : "";
          return `
            <div class="vault-item ${active}" data-id="${esc(e.id)}" draggable="true" title="可拖动至左侧分类目录进行归类">
              <span class="drag-grip" aria-hidden="true">⋮⋮</span>
              ${renderAccountAvatar(e, "pastel-sm")}
              <div class="vault-item-main">
                <div class="vault-item-title-row">
                  <span class="vault-item-title">${esc(e.title)}</span>
                  ${e.favorite ? `<span class="star-mark">★</span>` : ""}
                </div>
                <div class="vault-item-sub">${esc(e.username || e.bind_info || "未填写账号")}</div>
              </div>
              ${e.password ? `<button class="btn btn-secondary btn-xs row-quick-copy" data-quick-copy="${esc(e.id)}">复制</button>` : ""}
            </div>`;
        })
        .join("");

      listEl.querySelectorAll(".vault-item").forEach((el) => {
        el.addEventListener("dragstart", (ev) => {
          state.draggingEntryId = el.dataset.id;
          ev.dataTransfer.effectAllowed = "move";
          ev.dataTransfer.setData("text/plain", el.dataset.id);
          el.classList.add("dragging");
          document.querySelector(".sidebar").classList.add("is-dragging");
        });
        el.addEventListener("dragend", () => {
          el.classList.remove("dragging");
          state.draggingEntryId = null;
          document.querySelector(".sidebar").classList.remove("is-dragging");
          document.querySelectorAll(".drop-target").forEach((t) => t.classList.remove("drop-target"));
        });
        el.addEventListener("click", (ev) => {
          const copyBtn = ev.target.closest("[data-quick-copy]");
          if (copyBtn) {
            ev.stopPropagation();
            const entry = state.entries.find((x) => x.id === copyBtn.dataset.quickCopy);
            if (entry) copyText(entry.password, "密码", true, entry.id);
            return;
          }
          if (state.selectedId !== el.dataset.id) {
            state.selectedId = el.dataset.id;
            state.detailPwdVisible = false;
            renderAccountsView();
          }
        });
        el.addEventListener("dblclick", () => {
          const entry = state.entries.find((x) => x.id === el.dataset.id);
          if (entry) openAccountModal(entry);
        });
      });
    }

    renderDetailPanel();
  }

  function renderDetailPanel() {
    const panel = document.getElementById("vault-detail-panel");
    const entry = state.entries.find((x) => x.id === state.selectedId);

    if (!entry) {
      panel.innerHTML = `
        <div class="detail-empty">
          <div class="pastel-icon pastel-purple" style="width:46px;height:46px;border-radius:14px;">${keyBadgeSvg()}</div>
          <h3 style="color:var(--text-primary);font-size:16px;">${state.entries.length ? "请选择一条账号查看详情" : "还没有保存任何账号"}</h3>
          <p style="font-size:13px;">把那些很久不用但又怕忘的网站账号与密码记录在这里，随时一秒找回。</p>
          <button class="btn btn-primary" id="btn-empty-add" style="margin-top:6px;">+ 添加新账号</button>
        </div>`;
      const addBtn = document.getElementById("btn-empty-add");
      if (addBtn) addBtn.addEventListener("click", () => openAccountModal(null));
      return;
    }

    const pwdText = entry.password
      ? state.detailPwdVisible
        ? entry.password
        : "•".repeat(Math.max(8, Math.min(18, entry.password.length)))
      : "（未填写）";
    const strength = entry.strength || evalStrength(entry.password);

    panel.innerHTML = `
      <div class="detail-header">
        <div class="detail-title-group">
          ${renderAccountAvatar(entry, "pastel-lg")}
          <div>
            <h2>${esc(entry.title)}</h2>
            <div class="detail-badges">
              <span class="category-chip">${esc(entry.category)}</span>
              ${entry.password ? `<span class="strength-pill" style="background:${strength.color}18;color:${strength.color};">密码强度：${esc(strength.label)}</span>` : ""}
            </div>
          </div>
        </div>
        <div class="detail-header-actions">
          ${entry.url ? `<button class="btn btn-ghost btn-sm" id="btn-detail-fetch-icon" title="从网站刷新图标">刷新图标</button>` : ""}
          <button class="btn btn-ghost btn-sm" id="btn-detail-fav" title="置顶收藏">
            <span style="color:${entry.favorite ? "var(--gold)" : "var(--text-faint)"};font-size:15px;">${entry.favorite ? "★" : "☆"}</span>
            ${entry.favorite ? "已收藏" : "收藏"}
          </button>
          <button class="btn btn-secondary btn-sm" id="btn-detail-edit">编辑</button>
          <button class="btn btn-danger-soft btn-sm" id="btn-detail-delete">删除</button>
        </div>
      </div>

      <div class="detail-fields">
        <div>
          <div class="detail-field-label"><span>账号 / 用户名</span></div>
          <div class="detail-field-box">
            <span class="detail-value selectable">${esc(entry.username || "（未填写）")}</span>
            ${entry.username ? `<button class="btn btn-secondary btn-xs" id="btn-copy-user">复制账号</button>` : ""}
          </div>
        </div>

        <div>
          <div class="detail-field-label"><span>密码</span></div>
          <div class="detail-field-box">
            <span class="detail-value mono selectable">${esc(pwdText)}</span>
            ${entry.password ? `<button class="btn btn-ghost btn-xs" id="btn-toggle-detail-pwd">${state.detailPwdVisible ? "隐藏" : "显示"}</button>` : ""}
            ${entry.password ? `<button class="btn btn-primary btn-xs" id="btn-copy-pwd">复制密码</button>` : ""}
          </div>
        </div>

        ${entry.url ? `
          <div>
            <div class="detail-field-label"><span>网址</span></div>
            <div class="detail-field-box">
              <span class="detail-value link selectable">${esc(entry.url)}</span>
              <button class="btn btn-ghost btn-xs" id="btn-open-url">打开</button>
              <button class="btn btn-secondary btn-xs" id="btn-copy-url">复制</button>
            </div>
          </div>` : ""}

        ${entry.bind_info ? `
          <div>
            <div class="detail-field-label"><span>绑定手机 / 邮箱 / 第三方登录</span></div>
            <div class="detail-field-box">
              <span class="detail-value selectable">${esc(entry.bind_info)}</span>
              <button class="btn btn-secondary btn-xs" id="btn-copy-bind">复制</button>
            </div>
          </div>` : ""}

        ${entry.notes ? `
          <div>
            <div class="detail-field-label">
              <span>备注 / 密保 / 恢复码</span>
              <button class="btn btn-ghost btn-xs" id="btn-copy-notes">复制备注</button>
            </div>
            <div class="detail-notes-box selectable">${esc(entry.notes)}</div>
          </div>` : ""}
      </div>

      <div class="detail-meta-footer">
        <span>创建于 ${esc(entry.created_at)}</span>
        <span>修改于 ${esc(entry.updated_at)}</span>
        <span>上次使用：${esc(entry.last_used_at || "尚未通过本软件使用")}</span>
      </div>`;

    // Bind detail actions
    const btnRefreshIcon = document.getElementById("btn-detail-fetch-icon");
    if (btnRefreshIcon) {
      btnRefreshIcon.addEventListener("click", async () => {
        btnRefreshIcon.disabled = true;
        btnRefreshIcon.textContent = "获取中...";
        try {
          const res = await api("/api/favicon/fetch", {
            method: "POST",
            body: JSON.stringify({ url: entry.url, entry_id: entry.id }),
          });
          if (res.icon_data) {
            await refreshState(true);
            showToast(`已获取「${entry.title}」的网站图标`);
          } else {
            btnRefreshIcon.disabled = false;
            btnRefreshIcon.textContent = "刷新图标";
            showToast("未能获取到该网站图标，将继续显示首字母", true);
          }
        } catch (err) {
          btnRefreshIcon.disabled = false;
          btnRefreshIcon.textContent = "刷新图标";
          showToast(err.message || "获取图标失败", true);
        }
      });
    }

    document.getElementById("btn-detail-fav").addEventListener("click", async () => {
      await api(`/api/entries/${entry.id}/favorite`, { method: "PUT", body: "{}" });
      await refreshState(true);
      showToast(entry.favorite ? "已取消置顶收藏" : "已加入置顶收藏");
    });

    document.getElementById("btn-detail-edit").addEventListener("click", () => openAccountModal(entry));

    document.getElementById("btn-detail-delete").addEventListener("click", async () => {
      if (!confirm(`确定要删除账号「${entry.title}」吗？\n（删除前软件已自动保留历史加密快照）`)) return;
      await api(`/api/entries/${entry.id}`, { method: "DELETE" });
      state.selectedId = null;
      await refreshState(true);
      showToast(`已删除账号「${entry.title}」`);
    });

    const btnCopyUser = document.getElementById("btn-copy-user");
    if (btnCopyUser) btnCopyUser.addEventListener("click", () => copyText(entry.username, "账号", false, entry.id));

    const btnTogglePwd = document.getElementById("btn-toggle-detail-pwd");
    if (btnTogglePwd) {
      btnTogglePwd.addEventListener("click", () => {
        state.detailPwdVisible = !state.detailPwdVisible;
        renderDetailPanel();
      });
    }

    const btnCopyPwd = document.getElementById("btn-copy-pwd");
    if (btnCopyPwd) btnCopyPwd.addEventListener("click", () => copyText(entry.password, "密码", true, entry.id));

    const btnOpenUrl = document.getElementById("btn-open-url");
    if (btnOpenUrl) {
      btnOpenUrl.addEventListener("click", async () => {
        await api("/api/open-url", { method: "POST", body: JSON.stringify({ url: entry.url, entry_id: entry.id }) });
        await refreshState(false);
        showToast("已在默认浏览器打开网址");
      });
    }

    const btnCopyUrl = document.getElementById("btn-copy-url");
    if (btnCopyUrl) btnCopyUrl.addEventListener("click", () => copyText(entry.url, "网址", false, entry.id));

    const btnCopyBind = document.getElementById("btn-copy-bind");
    if (btnCopyBind) btnCopyBind.addEventListener("click", () => copyText(entry.bind_info, "绑定信息", false, entry.id));

    const btnCopyNotes = document.getElementById("btn-copy-notes");
    if (btnCopyNotes) btnCopyNotes.addEventListener("click", () => copyText(entry.notes, "备注", false, entry.id));
  }

  // ===========================================================================
  // Account Add / Edit Modal
  // ===========================================================================

  function updateModalIconPreview() {
    const title = document.getElementById("f-title").value.trim() || "A";
    const category = document.getElementById("f-category").value.trim() || "常用";
    const previewEl = document.getElementById("f-icon-preview");
    const statusEl = document.getElementById("f-icon-status");
    const clearBtn = document.getElementById("btn-form-clear-icon");

    previewEl.innerHTML = renderAccountAvatar({ title, category, icon_data: state.editingIconData }, "pastel-sm");
    if (state.editingIconData) {
      statusEl.textContent = "已缓存网站图标（离线永久可见）";
      clearBtn.classList.remove("hidden");
    } else {
      statusEl.textContent = "填写网址后将自动读取网站图标；无图标时显示名称首字母";
      clearBtn.classList.add("hidden");
    }
  }

  function openAccountModal(entry) {
    state.editingId = entry ? entry.id : null;
    state.editingIconData = entry ? (entry.icon_data || "") : "";
    document.getElementById("modal-title").textContent = entry ? "编辑账号" : "新建账号";

    const categories = (state.dashboard && state.dashboard.categories) || ["常用", "工作", "其他"];
    document.getElementById("category-datalist").innerHTML = categories
      .map((c) => `<option value="${esc(c)}"></option>`)
      .join("");

    const defaultCat = state.activeNav.startsWith("cat:") ? state.activeNav.slice(4) : "常用";

    document.getElementById("f-title").value = entry ? entry.title : "";
    document.getElementById("f-category").value = entry ? entry.category : defaultCat;
    document.getElementById("f-username").value = entry ? entry.username : "";
    document.getElementById("f-url").value = entry ? entry.url : "";
    const pwdInput = document.getElementById("f-password");
    pwdInput.value = entry ? entry.password : "";
    pwdInput.classList.add("pwd-masked");
    document.getElementById("btn-form-toggle-pwd").textContent = "显示";
    renderStrengthMeter("f-strength-bar", "f-strength-label", pwdInput.value);

    document.getElementById("f-bind").value = entry ? entry.bind_info : "";
    document.getElementById("f-notes").value = entry ? entry.notes : "";
    document.getElementById("f-favorite").checked = entry ? Boolean(entry.favorite) : false;
    updateModalIconPreview();

    document.getElementById("account-modal").classList.remove("hidden");
    setTimeout(() => document.getElementById("f-title").focus(), 30);
  }

  function closeAccountModal() {
    hideUsernameSuggestions();
    document.getElementById("account-modal").classList.add("hidden");
    state.editingId = null;
    state.editingIconData = "";
  }

  // ===========================================================================
  // Smart Username Autocomplete (matches existing emails / phones / usernames)
  // ===========================================================================

  function getUsernameCandidates(query) {
    const counts = new Map();
    for (const e of state.entries) {
      const u = (e.username || "").trim();
      if (!u) continue;
      counts.set(u, (counts.get(u) || 0) + 1);
    }

    const q = (query || "").trim().toLowerCase();
    const list = [];
    for (const [value, count] of counts.entries()) {
      const lower = value.toLowerCase();
      if (!q) {
        list.push({ value, count, rank: 0, matchIndex: -1, matchLen: 0 });
      } else if (lower.startsWith(q)) {
        if (lower === q && counts.size === 1) continue;
        list.push({ value, count, rank: 0, matchIndex: 0, matchLen: q.length });
      } else {
        const idx = lower.indexOf(q);
        if (idx >= 0) {
          list.push({ value, count, rank: 1, matchIndex: idx, matchLen: q.length });
        }
      }
    }

    // Hide if the only result already exactly matches what the user typed
    if (q && list.length === 1 && list[0].value.toLowerCase() === q) {
      return [];
    }

    list.sort((a, b) => a.rank - b.rank || b.count - a.count || a.value.localeCompare(b.value, "zh-CN"));
    return list.slice(0, 6);
  }

  function highlightMatch(text, idx, len) {
    if (idx < 0 || len <= 0) return esc(text);
    const before = esc(text.slice(0, idx));
    const hit = esc(text.slice(idx, idx + len));
    const after = esc(text.slice(idx + len));
    return `${before}<mark class="ac-hl">${hit}</mark>${after}`;
  }

  function hideUsernameSuggestions() {
    const menu = document.getElementById("f-username-suggest");
    if (menu) menu.classList.add("hidden");
    state.acItems = [];
    state.acIndex = -1;
  }

  function renderUsernameSuggestions() {
    const input = document.getElementById("f-username");
    const menu = document.getElementById("f-username-suggest");
    if (!input || !menu) return;

    const query = input.value;
    const items = getUsernameCandidates(query);
    state.acItems = items;
    if (!items.length) {
      hideUsernameSuggestions();
      return;
    }

    // Auto-highlight first match when user has typed a query
    state.acIndex = query.trim() ? 0 : -1;

    const headerText = query.trim() ? "匹配的常用账号（回车或点击填入）" : "历史常用账号（点击直接填入）";
    menu.innerHTML =
      `<div class="autocomplete-hint">${headerText}</div>` +
      items
        .map((item, idx) => {
          const active = idx === state.acIndex ? "active" : "";
          return `
            <div class="autocomplete-item ${active}" data-ac-idx="${idx}" role="option">
              <span class="autocomplete-val">${highlightMatch(item.value, item.matchIndex, item.matchLen)}</span>
              <span class="autocomplete-badge">${item.count} 个账号</span>
            </div>`;
        })
        .join("");

    menu.classList.remove("hidden");

    menu.querySelectorAll(".autocomplete-item").forEach((el) => {
      el.addEventListener("mousedown", (ev) => {
        ev.preventDefault();
        const idx = Number(el.dataset.acIdx);
        applyUsernameSuggestion(idx);
      });
    });
  }

  function updateUsernameActiveHighlight() {
    const menu = document.getElementById("f-username-suggest");
    if (!menu) return;
    menu.querySelectorAll(".autocomplete-item").forEach((el) => {
      const idx = Number(el.dataset.acIdx);
      const isAct = idx === state.acIndex;
      el.classList.toggle("active", isAct);
      if (isAct) el.scrollIntoView({ block: "nearest" });
    });
  }

  function applyUsernameSuggestion(idx) {
    const item = state.acItems[idx];
    if (!item) return;
    const input = document.getElementById("f-username");
    input.value = item.value;
    hideUsernameSuggestions();
    input.focus();
  }

  // ===========================================================================
  // Password Generator View
  // ===========================================================================

  async function generateInView() {
    const length = Number(document.getElementById("gen-length").value) || 16;
    document.getElementById("gen-length-val").textContent = `${length} 位`;
    const res = await api("/api/password/generate", {
      method: "POST",
      body: JSON.stringify({
        length,
        use_upper: document.getElementById("gen-upper").checked,
        use_lower: document.getElementById("gen-lower").checked,
        use_digits: document.getElementById("gen-digits").checked,
        use_symbols: document.getElementById("gen-symbols").checked,
        exclude_ambiguous: document.getElementById("gen-no-ambig").checked,
      }),
    });
    document.getElementById("gen-output").value = res.password;
    renderStrengthMeter("gen-strength-bar", "gen-strength-label", res.password);
  }

  // ===========================================================================
  // Settings & Backup View
  // ===========================================================================

  function renderSettingsView() {
    document.getElementById("set-auto-lock").value = String(state.settings.auto_lock_minutes ?? 10);
    document.getElementById("set-clip-clear").value = String(state.settings.clipboard_clear_seconds ?? 20);
    document.getElementById("settings-vault-path").textContent = `当前本机数据文件：${state.vaultPath}`;
  }

  async function downloadEndpoint(url, fallbackName) {
    const resp = await fetch(url, { headers: { "X-Vault-Token": TOKEN } });
    if (!resp.ok) throw new Error("导出失败");
    const blob = await resp.blob();
    const disp = resp.headers.get("content-disposition") || "";
    const match = disp.match(/filename="([^"]+)"/);
    const filename = match ? match[1] : fallbackName;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  function readFileAsBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = String(reader.result || "");
        const idx = result.indexOf(",");
        resolve(idx >= 0 ? result.slice(idx + 1) : result);
      };
      reader.onerror = () => reject(new Error("读取文件失败"));
      reader.readAsDataURL(file);
    });
  }

  // ===========================================================================
  // Quick Command Search (Ctrl+K)
  // ===========================================================================

  function openQuickSearch() {
    if (!state.unlocked) return;
    const modal = document.getElementById("quick-search-modal");
    modal.classList.remove("hidden");
    const input = document.getElementById("cmd-search-input");
    input.value = "";
    renderQuickSearchResults("");
    setTimeout(() => input.focus(), 20);
  }

  function closeQuickSearch() {
    document.getElementById("quick-search-modal").classList.add("hidden");
  }

  function renderQuickSearchResults(q) {
    const query = q.trim().toLowerCase();
    const matches = state.entries
      .filter((e) => {
        if (!query) return true;
        return `${e.title} ${e.username} ${e.category} ${e.url} ${e.bind_info} ${e.notes}`.toLowerCase().includes(query);
      })
      .slice(0, 8);

    const container = document.getElementById("cmd-results");
    if (!matches.length) {
      container.innerHTML = `<div class="empty-inline">没有找到匹配的账号</div>`;
      return;
    }

    container.innerHTML = matches
      .map((e) => {
        return `
          <div class="cmd-item" data-cmd-id="${esc(e.id)}">
            <div style="display:flex;align-items:center;gap:10px;min-width:0;">
              ${renderAccountAvatar(e, "pastel-sm")}
              <div style="min-width:0;">
                <div class="vault-item-title">${esc(e.title)}</div>
                <div class="vault-item-sub">${esc(e.username || e.bind_info || e.category)}</div>
              </div>
            </div>
            <div style="display:flex;align-items:center;gap:6px;flex-shrink:0;">
              ${e.password ? `<button class="btn btn-primary btn-xs" data-cmd-copy="${esc(e.id)}">复制密码</button>` : ""}
            </div>
          </div>`;
      })
      .join("");

    container.querySelectorAll(".cmd-item").forEach((row) => {
      row.addEventListener("click", (ev) => {
        const copyBtn = ev.target.closest("[data-cmd-copy]");
        if (copyBtn) {
          ev.stopPropagation();
          const entry = state.entries.find((x) => x.id === copyBtn.dataset.cmdCopy);
          if (entry) copyText(entry.password, "密码", true, entry.id);
          closeQuickSearch();
          return;
        }
        closeQuickSearch();
        setNav("all", { selectId: row.dataset.cmdId });
      });
    });
  }

  // ===========================================================================
  // Lock & Heartbeat
  // ===========================================================================

  async function lockVault(reason = "已手动锁定保险箱") {
    try {
      await api("/api/vault/lock", { method: "POST", body: JSON.stringify({ reason }) });
    } catch (_) {
      // Ignore network errors if already locked
    }
    showLockedState(reason);
  }

  function startHeartbeat() {
    ["mousemove", "keydown", "mousedown", "wheel"].forEach((evt) => {
      window.addEventListener(evt, () => {
        state.userActiveSinceBeat = true;
      }, { passive: true });
    });

    setInterval(async () => {
      const active = state.userActiveSinceBeat;
      state.userActiveSinceBeat = false;
      try {
        const res = await api("/api/heartbeat", {
          method: "POST",
          body: JSON.stringify({ active }),
        });
        if (state.unlocked && !res.unlocked) {
          showLockedState(res.lock_reason || "长时间无操作，已自动锁定");
        }
      } catch (_) {
        // Server shutting down
      }
    }, 2000);
  }

  // ===========================================================================
  // Event Bindings
  // ===========================================================================

  function bindEvents() {
    // Password eye toggle buttons on Auth screen (CSS masked, avoids browser Save Password prompt)
    document.querySelectorAll("[data-toggle-pwd]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = document.getElementById(btn.dataset.togglePwd);
        const reveal = target.classList.contains("pwd-masked");
        target.classList.toggle("pwd-masked", !reveal);
        btn.querySelector(".eye-icon").innerHTML = eyeSvg(reveal);
      });
    });

    // Drop onto "置顶收藏" in sidebar to favorite an account
    const favNavBtn = document.querySelector('.sidebar-nav .nav-item[data-nav="favorites"]');
    if (favNavBtn) {
      favNavBtn.addEventListener("dragover", (ev) => {
        if (!state.draggingEntryId) return;
        ev.preventDefault();
        ev.dataTransfer.dropEffect = "move";
        favNavBtn.classList.add("drop-target");
      });
      favNavBtn.addEventListener("dragleave", () => favNavBtn.classList.remove("drop-target"));
      favNavBtn.addEventListener("drop", async (ev) => {
        ev.preventDefault();
        favNavBtn.classList.remove("drop-target");
        document.querySelector(".sidebar").classList.remove("is-dragging");
        const entryId = ev.dataTransfer.getData("text/plain") || state.draggingEntryId;
        state.draggingEntryId = null;
        if (!entryId) return;
        const entry = state.entries.find((x) => x.id === entryId);
        if (!entry) return;
        if (entry.favorite) {
          showToast(`「${entry.title}」已在置顶收藏中`);
          return;
        }
        await api(`/api/entries/${entryId}/favorite`, { method: "PUT", body: "{}" });
        await refreshState(true);
        showToast(`已将「${entry.title}」加入置顶收藏`);
      });
    }

    // First-run create vault
    document.getElementById("create-pwd").addEventListener("input", (e) => {
      renderStrengthMeter("create-strength-bar", "create-strength-label", e.target.value);
    });

    document.getElementById("create-vault-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = document.getElementById("create-error");
      const p1 = document.getElementById("create-pwd").value;
      const p2 = document.getElementById("create-pwd-confirm").value;
      if (p1.length < 4) {
        errEl.textContent = "主密码长度至少为 4 位，建议 8 位以上。";
        errEl.classList.remove("hidden");
        return;
      }
      if (p1 !== p2) {
        errEl.textContent = "两次输入的主密码不一致，请重新检查。";
        errEl.classList.remove("hidden");
        return;
      }
      errEl.classList.add("hidden");
      try {
        await api("/api/vault/create", { method: "POST", body: JSON.stringify({ password: p1 }) });
        await enterWorkspace();
        showToast("本地加密保险箱已创建！");
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      }
    });

    // Unlock vault
    document.getElementById("unlock-vault-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = document.getElementById("unlock-error");
      const pwd = document.getElementById("unlock-pwd").value;
      errEl.classList.add("hidden");
      try {
        await api("/api/vault/unlock", { method: "POST", body: JSON.stringify({ password: pwd }) });
        await enterWorkspace();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
        const inp = document.getElementById("unlock-pwd");
        inp.select();
        inp.focus();
      }
    });

    // Sidebar nav
    document.getElementById("brand-home-btn").addEventListener("click", () => setNav("dashboard"));
    document.querySelectorAll(".sidebar-nav .nav-item").forEach((btn) => {
      btn.addEventListener("click", () => setNav(btn.dataset.nav));
    });

    // Theme switcher
    document.querySelectorAll(".theme-opt").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const mode = btn.dataset.theme;
        applyTheme(mode);
        if (state.unlocked) {
          state.settings.theme = mode;
          try {
            await api("/api/settings", { method: "POST", body: JSON.stringify({ theme: mode }) });
          } catch (_) {}
        }
      });
    });

    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
      if ((localStorage.getItem("av_theme") || "system") === "system") {
        applyTheme("system");
      }
    });

    // Topbar & Sidebar actions
    document.getElementById("btn-top-add").addEventListener("click", () => openAccountModal(null));
    document.getElementById("btn-top-lock").addEventListener("click", () => lockVault("已手动锁定保险箱"));
    document.getElementById("btn-sidebar-lock").addEventListener("click", () => lockVault("已手动锁定保险箱"));
    document.getElementById("btn-footer-lock").addEventListener("click", () => setNav("settings"));
    document.getElementById("btn-quick-search").addEventListener("click", openQuickSearch);

    // Dashboard KPI cards quick navigation
    document.getElementById("kpi-total-card").addEventListener("click", () => setNav("all", { sort: "default" }));
    document.getElementById("kpi-health-card").addEventListener("click", () => setNav("generator"));
    document.getElementById("kpi-dormant-card").addEventListener("click", () => setNav("all", { sort: "least_used" }));
    document.getElementById("kpi-backup-card").addEventListener("click", () => setNav("settings"));

    // Accounts search & sort
    document.getElementById("accounts-search").addEventListener("input", renderAccountsView);
    document.getElementById("accounts-sort").addEventListener("change", renderAccountsView);
    document.getElementById("btn-clear-search").addEventListener("click", () => {
      document.getElementById("accounts-search").value = "";
      renderAccountsView();
      document.getElementById("accounts-search").focus();
    });

    // Account modal events
    document.getElementById("btn-close-account-modal").addEventListener("click", closeAccountModal);
    document.getElementById("btn-cancel-account-modal").addEventListener("click", closeAccountModal);
    document.getElementById("account-modal").addEventListener("click", (e) => {
      if (e.target.id === "account-modal") closeAccountModal();
    });

    document.getElementById("f-title").addEventListener("input", updateModalIconPreview);
    document.getElementById("f-category").addEventListener("input", updateModalIconPreview);

    // Smart username autocomplete bindings
    const fUsernameInput = document.getElementById("f-username");
    fUsernameInput.addEventListener("focus", renderUsernameSuggestions);
    fUsernameInput.addEventListener("input", renderUsernameSuggestions);
    fUsernameInput.addEventListener("blur", () => {
      setTimeout(hideUsernameSuggestions, 120);
    });
    fUsernameInput.addEventListener("keydown", (ev) => {
      if (!state.acItems.length) return;
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        state.acIndex = (state.acIndex + 1) % state.acItems.length;
        updateUsernameActiveHighlight();
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        state.acIndex = state.acIndex <= 0 ? state.acItems.length - 1 : state.acIndex - 1;
        updateUsernameActiveHighlight();
      } else if ((ev.key === "Enter" || ev.key === "Tab") && state.acIndex >= 0) {
        ev.preventDefault();
        applyUsernameSuggestion(state.acIndex);
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation();
        hideUsernameSuggestions();
      }
    });

    document.getElementById("btn-form-clear-icon").addEventListener("click", () => {
      state.editingIconData = "";
      updateModalIconPreview();
    });

    document.getElementById("btn-form-fetch-icon").addEventListener("click", async () => {
      const urlVal = document.getElementById("f-url").value.trim();
      if (!urlVal) {
        showToast("请先填写网址，再获取网站图标", true);
        document.getElementById("f-url").focus();
        return;
      }
      const btn = document.getElementById("btn-form-fetch-icon");
      btn.disabled = true;
      btn.textContent = "获取中...";
      try {
        const res = await api("/api/favicon/fetch", {
          method: "POST",
          body: JSON.stringify({ url: urlVal }),
        });
        if (res.icon_data) {
          state.editingIconData = res.icon_data;
          updateModalIconPreview();
          showToast("已成功读取网站图标");
        } else {
          showToast("未能读取到该网站的图标，将使用首字母显示", true);
        }
      } catch (err) {
        showToast(err.message || "获取图标失败", true);
      } finally {
        btn.disabled = false;
        btn.textContent = "获取图标";
      }
    });

    document.getElementById("f-password").addEventListener("input", (e) => {
      renderStrengthMeter("f-strength-bar", "f-strength-label", e.target.value);
    });

    document.getElementById("btn-form-toggle-pwd").addEventListener("click", () => {
      const inp = document.getElementById("f-password");
      const reveal = inp.classList.contains("pwd-masked");
      inp.classList.toggle("pwd-masked", !reveal);
      document.getElementById("btn-form-toggle-pwd").textContent = reveal ? "隐藏" : "显示";
    });

    document.getElementById("btn-form-gen-pwd").addEventListener("click", async () => {
      const res = await api("/api/password/generate", {
        method: "POST",
        body: JSON.stringify({ length: 18, exclude_ambiguous: true }),
      });
      const inp = document.getElementById("f-password");
      inp.value = res.password;
      inp.classList.remove("pwd-masked");
      document.getElementById("btn-form-toggle-pwd").textContent = "隐藏";
      renderStrengthMeter("f-strength-bar", "f-strength-label", res.password);
    });

    document.getElementById("account-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const prevEntry = state.editingId ? state.entries.find((x) => x.id === state.editingId) : null;
      const newUrl = document.getElementById("f-url").value.trim();
      const urlChanged = prevEntry ? (prevEntry.url || "").trim() !== newUrl : Boolean(newUrl);

      const payload = {
        title: document.getElementById("f-title").value.trim(),
        category: document.getElementById("f-category").value.trim() || "其他",
        username: document.getElementById("f-username").value.trim(),
        password: document.getElementById("f-password").value,
        url: newUrl,
        bind_info: document.getElementById("f-bind").value.trim(),
        notes: document.getElementById("f-notes").value.trim(),
        icon_data: state.editingIconData || "",
        favorite: document.getElementById("f-favorite").checked,
      };
      if (!payload.title) {
        showToast("请填写网站或应用名称", true);
        return;
      }
      try {
        let savedId = state.editingId;
        if (state.editingId) {
          await api(`/api/entries/${state.editingId}`, { method: "PUT", body: JSON.stringify(payload) });
          state.selectedId = state.editingId;
          closeAccountModal();
          await refreshState(true);
          showToast(`已更新账号「${payload.title}」`);
        } else {
          const res = await api("/api/entries", { method: "POST", body: JSON.stringify(payload) });
          savedId = res.entry.id;
          state.selectedId = savedId;
          closeAccountModal();
          if (state.activeNav === "generator" || state.activeNav === "settings") {
            state.activeNav = "all";
          }
          await refreshState(true);
          showToast(`已添加账号「${payload.title}」并加密保存`);
        }

        // Background auto-fetch favicon if URL is present and icon not yet fetched (or URL changed)
        if (newUrl && (!payload.icon_data || urlChanged) && savedId) {
          api("/api/favicon/fetch", {
            method: "POST",
            body: JSON.stringify({ url: newUrl, entry_id: savedId }),
          })
            .then((res) => {
              if (res && res.icon_data && state.unlocked) {
                refreshState(true);
              }
            })
            .catch(() => {});
        }
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // Generator view events
    ["gen-length", "gen-upper", "gen-lower", "gen-digits", "gen-symbols", "gen-no-ambig"].forEach((id) => {
      document.getElementById(id).addEventListener("input", generateInView);
      document.getElementById(id).addEventListener("change", generateInView);
    });
    document.getElementById("btn-gen-refresh").addEventListener("click", generateInView);
    document.getElementById("btn-gen-copy").addEventListener("click", () => {
      copyText(document.getElementById("gen-output").value, "密码", true);
    });

    // Settings view events
    document.getElementById("btn-save-settings").addEventListener("click", async () => {
      const auto_lock_minutes = Number(document.getElementById("set-auto-lock").value);
      const clipboard_clear_seconds = Number(document.getElementById("set-clip-clear").value);
      await api("/api/settings", {
        method: "POST",
        body: JSON.stringify({ auto_lock_minutes, clipboard_clear_seconds }),
      });
      await refreshState(false);
      showToast("自动保护策略已保存");
    });

    document.getElementById("change-pwd-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const old_password = document.getElementById("chg-old-pwd").value;
      const new_password = document.getElementById("chg-new-pwd").value;
      const cfm = document.getElementById("chg-confirm-pwd").value;
      if (new_password.length < 4) {
        showToast("新主密码长度至少为 4 位", true);
        return;
      }
      if (new_password !== cfm) {
        showToast("两次输入的新主密码不一致", true);
        return;
      }
      try {
        await api("/api/vault/change-password", {
          method: "POST",
          body: JSON.stringify({ old_password, new_password }),
        });
        document.getElementById("chg-old-pwd").value = "";
        document.getElementById("chg-new-pwd").value = "";
        document.getElementById("chg-confirm-pwd").value = "";
        showToast("主密码已更新，请牢记新主密码！");
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // Backup & CSV actions
    document.getElementById("btn-export-enc").addEventListener("click", async () => {
      try {
        await downloadEndpoint("/api/backup/export", "AccountVault_backup.enc");
        showToast("已导出加密备份文件");
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("btn-open-data-dir").addEventListener("click", async () => {
      await api("/api/backup/open-dir", { method: "POST", body: "{}" });
    });

    document.getElementById("btn-fetch-all-icons").addEventListener("click", async () => {
      const targets = state.entries.filter((e) => e.url && !e.icon_data);
      if (!targets.length) {
        showToast("所有带网址的账号都已有图标（或暂无填写网址的账号）");
        return;
      }
      const btn = document.getElementById("btn-fetch-all-icons");
      btn.disabled = true;
      let okCount = 0;
      for (let i = 0; i < targets.length; i++) {
        btn.textContent = `获取图标中 (${i + 1}/${targets.length})...`;
        try {
          const res = await api("/api/favicon/fetch", {
            method: "POST",
            body: JSON.stringify({ url: targets[i].url, entry_id: targets[i].id }),
          });
          if (res.icon_data) okCount++;
        } catch (_) {}
      }
      btn.disabled = false;
      btn.textContent = "批量获取网站图标";
      await refreshState(true);
      showToast(`批量获取完成：成功获取 ${okCount} / ${targets.length} 个网站图标`);
    });

    document.getElementById("btn-import-enc").addEventListener("click", () => {
      const input = document.getElementById("file-import-enc");
      input.value = "";
      input.click();
    });

    document.getElementById("file-import-enc").addEventListener("change", async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      state.pendingBackupB64 = await readFileAsBase64(file);
      document.getElementById("backup-pwd-input").value = "";
      document.getElementById("backup-pwd-error").classList.add("hidden");
      document.getElementById("backup-pwd-modal").classList.remove("hidden");
      setTimeout(() => document.getElementById("backup-pwd-input").focus(), 30);
    });

    const closeBackupModal = () => {
      document.getElementById("backup-pwd-modal").classList.add("hidden");
      state.pendingBackupB64 = null;
    };
    document.getElementById("btn-close-backup-modal").addEventListener("click", closeBackupModal);
    document.getElementById("btn-cancel-backup-modal").addEventListener("click", closeBackupModal);

    document.getElementById("backup-pwd-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = document.getElementById("backup-pwd-error");
      const password = document.getElementById("backup-pwd-input").value;
      errEl.classList.add("hidden");
      try {
        const res = await api("/api/backup/import", {
          method: "POST",
          body: JSON.stringify({ content_b64: state.pendingBackupB64, password }),
        });
        closeBackupModal();
        await refreshState(true);
        showToast(`备份合并完成：新增 ${res.added} 条，更新 ${res.updated} 条`);
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      }
    });

    document.getElementById("btn-import-csv").addEventListener("click", () => {
      const input = document.getElementById("file-import-csv");
      input.value = "";
      input.click();
    });

    document.getElementById("file-import-csv").addEventListener("change", async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      try {
        const content_b64 = await readFileAsBase64(file);
        const res = await api("/api/csv/import", {
          method: "POST",
          body: JSON.stringify({ content_b64 }),
        });
        await refreshState(true);
        showToast(`已成功导入 ${res.added} 条账号记录`);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById("btn-export-csv").addEventListener("click", async () => {
      if (!confirm("安全警告：CSV 文件为明文未加密表格，任何能打开该文件的人都可以直接看到密码！\n\n确定要导出明文 CSV 吗？")) return;
      try {
        await downloadEndpoint("/api/csv/export", "AccountVault_plaintext.csv");
        showToast("已导出明文 CSV，使用后请及时删除");
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // Quick search events
    document.getElementById("quick-search-modal").addEventListener("click", (e) => {
      if (e.target.id === "quick-search-modal") closeQuickSearch();
    });
    document.getElementById("cmd-search-input").addEventListener("input", (e) => {
      renderQuickSearchResults(e.target.value);
    });

    // Global keyboard shortcuts
    window.addEventListener("keydown", (e) => {
      if (!state.unlocked) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        openQuickSearch();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
        e.preventDefault();
        if (!isAccountsView()) setNav("all");
        setTimeout(() => {
          const inp = document.getElementById("accounts-search");
          inp.focus();
          inp.select();
        }, 20);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "n") {
        e.preventDefault();
        openAccountModal(null);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "l") {
        e.preventDefault();
        lockVault("已快捷键锁定保险箱");
      } else if (e.key === "Escape") {
        closeQuickSearch();
        closeAccountModal();
        closeBackupModal();
      }
    });
  }

  bindEvents();
  startHeartbeat();
  boot();
})();
