const $ = s => document.querySelector(s);
let me = null, activeRequest = null, socket = null;
let reconnectTimer = null, reconnectAttempts = 0, socketManuallyClosed = false, socketConnecting = false;
const seenMessageIds = new Set();
let monitoringPollTimer = null;
let monitoringFetchInFlight = false;
let monitoringBaselineReady = false;
let monitoringSeenEventKeys = new Set();
let notificationAudioContext = null;
const deviceKey = "seria_admin_device_id";
const deviceId = () => {
  let v = localStorage.getItem(deviceKey);
  if (!v) { v = crypto.randomUUID(); localStorage.setItem(deviceKey, v); }
  return v;
};
async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.body) headers.set("content-type", "application/json");
  if (me?.role === "admin") headers.set("X-Device-Id", deviceId());
  const response = await fetch(path, { ...options, headers, credentials: "same-origin" });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "通信に失敗しました。");
  return data;
}
function notice(message, error = false) {
  const el = $("#notice"); el.textContent = message; el.classList.remove("hidden","error");
  if (error) el.classList.add("error");
}
function clearNotice(){ $("#notice").classList.add("hidden"); }
function closeMobileMenu(){
  $("#appSidebar").classList.remove("menu-open");
  $("#menuBackdrop").classList.remove("visible");
  $("#menuToggleBtn").setAttribute("aria-expanded", "false");
}
function setActivePage(page){
  if (page === "monitoring") clearSecurityAlert();
  document.querySelectorAll(".workspace-main [data-page]").forEach(panel => {
    panel.classList.toggle("page-hidden", panel.dataset.page !== page);
  });
  document.querySelectorAll("[data-page-target]").forEach(button => {
    const active = button.dataset.pageTarget === page;
    button.classList.toggle("active", active);
    if (active) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
  closeMobileMenu();
}
function showAuth(){
  stopMonitoringPolling();
  closeMobileMenu();
  $("#authView").classList.remove("hidden");
  $("#appView").classList.add("hidden");
  $("#logoutBtn").classList.add("hidden");
  $("#menuToggleBtn").classList.add("hidden");
}
function showApp(){
  $("#authView").classList.add("hidden");
  $("#appView").classList.remove("hidden");
  $("#logoutBtn").classList.remove("hidden");
  $("#menuToggleBtn").classList.remove("hidden");
  $("#welcomeTitle").textContent = `${me.name} さん`;
  $("#accountDisplayName").value = me.name || "";
  $("#rolePill").textContent = me.role === "admin" ? "管理者" : "利用者";
  const isAdmin = me.role === "admin";
  $("#adminEnroll").classList.toggle("hidden", !isAdmin);
  $("#adminUsersPanel").classList.toggle("hidden", !isAdmin);
  $("#adminEmailPanel").classList.toggle("hidden", !isAdmin);
  $("#adminShortLinksPanel").classList.toggle("hidden", !isAdmin);
  $("#adminGmedSupportersPanel").classList.toggle("hidden", !isAdmin);
  $("#adminMaintenancePanel").classList.toggle("hidden", !isAdmin);
  $("#adminMonitoringPanel").classList.toggle("hidden", !isAdmin);
  document.querySelectorAll(".admin-nav").forEach(item => item.classList.toggle("hidden", !isAdmin));
  $("#deleteChatAll").classList.toggle("hidden", !isAdmin);
  $("#requestFormPanel").classList.toggle("hidden", isAdmin);
  $("#listTitle").textContent = isAdmin ? "すべての依頼" : "自分の依頼";
  setActivePage("requests");
  loadRequests();
  if (isAdmin) {
    loadAdminUsers();
    loadShortLinks();
    loadGmedSupporters();
    loadMaintenance();
    startMonitoringPolling();
  }
}
document.querySelectorAll("[data-page-target]").forEach(button => {
  button.addEventListener("click", () => setActivePage(button.dataset.pageTarget));
});
$("#menuToggleBtn").addEventListener("click", () => {
  const open = $("#appSidebar").classList.toggle("menu-open");
  $("#menuBackdrop").classList.toggle("visible", open);
  $("#menuToggleBtn").setAttribute("aria-expanded", String(open));
});
$("#menuBackdrop").addEventListener("click", closeMobileMenu);
document.querySelectorAll(".tab").forEach(btn => btn.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach(x => x.classList.toggle("active", x === btn));
  $("#loginForm").classList.toggle("hidden", btn.dataset.tab !== "login");
  $("#registerForm").classList.toggle("hidden", btn.dataset.tab !== "register");
}));
$("#loginForm").addEventListener("submit", async e => {
  e.preventDefault(); clearNotice();
  const f = new FormData(e.currentTarget);
  try { await api("/api/auth/login",{method:"POST",body:JSON.stringify(Object.fromEntries(f))}); await boot(); notice("ログインしました。"); }
  catch(err){ notice(err.message,true); }
});

$("#registerForm").addEventListener("submit", async e => {
  e.preventDefault();
  clearNotice();

  const form = e.currentTarget;
  const acceptTerms = $("#acceptTerms").checked;
  const acceptPrivacy = $("#acceptPrivacy").checked;

  if (!acceptTerms || !acceptPrivacy) {
    notice("利用規約とプライバシーポリシーの両方に同意してください。", true);
    return;
  }

  try {
    const f = new FormData(form);
    const payload = Object.fromEntries(f);
    // チェック状態は送信するが、最終判定と記録は必ずWorker側で行う。
    payload.acceptTerms = acceptTerms;
    payload.acceptPrivacy = acceptPrivacy;

    const r = await api("/api/auth/register", {
      method: "POST",
      body: JSON.stringify(payload)
    });

    notice(r.message);
    form.reset();
  } catch(err) {
    notice(err.message, true);
  }
});

$("#logoutBtn").addEventListener("click", async () => {
  try { await api("/api/auth/logout",{method:"POST",body:"{}"}); } catch {}
  closeSocket(); me=null; stopMonitoringPolling(); showAuth(); notice("ログアウトしました。");
});

$("#nameChangeForm").addEventListener("submit", async e => {
  e.preventDefault();
  const form = e.currentTarget;
  const name = String(new FormData(form).get("name") || "").trim();
  if (!name || name.length > 40) {
    notice("名前は1〜40文字で入力してください。", true);
    return;
  }
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    const result = await api("/api/account/name", {
      method: "POST",
      body: JSON.stringify({ name })
    });
    me.name = result.name;
    $("#welcomeTitle").textContent = `${me.name} さん`;
    $("#accountDisplayName").value = me.name;
    notice(result.message);
  } catch (err) {
    notice(err.message, true);
  } finally {
    button.disabled = false;
  }
});

$("#passwordChangeForm").addEventListener("submit", async e => {
  e.preventDefault();
  const form = e.currentTarget;
  const values = Object.fromEntries(new FormData(form));
  if (values.newPassword !== values.confirmPassword) {
    notice("新しいパスワードと確認用の入力が一致しません。", true);
    return;
  }
  if (values.newPassword.length < 12 || values.newPassword.length > 128) {
    notice("新しいパスワードは12〜128文字で入力してください。", true);
    return;
  }
  if (!confirm("パスワードを変更しますか？変更後はすべての端末からログアウトされます。")) return;
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    const result = await api("/api/account/password", {
      method: "POST",
      body: JSON.stringify({ currentPassword: values.currentPassword, newPassword: values.newPassword })
    });
    closeSocket();
    me = null;
    form.reset();
    showAuth();
    notice(result.message);
  } catch (err) {
    notice(err.message, true);
  } finally {
    button.disabled = false;
  }
});
$("#deviceForm").addEventListener("submit", async e => {
  e.preventDefault();
  const f = new FormData(e.currentTarget);
  try { const r = await api("/api/device/register",{method:"POST",body:JSON.stringify({deviceId:deviceId(),...Object.fromEntries(f)})}); notice(r.message); await loadRequests(); await loadAdminUsers(); }
  catch(err){ notice(err.message,true); }
});

$("#requestForm").addEventListener("submit", async e => {
  e.preventDefault();

  const form = e.currentTarget;

  try {
    const r = await api("/api/requests", {
      method: "POST",
      body: JSON.stringify(Object.fromEntries(new FormData(form)))
    });

    form.reset();
    notice("依頼を送信しました。");
    await loadRequests();
    await openChat(r.requestId);
  } catch(err) {
    notice(err.message, true);
  }
});

async function loadAdminUsers() {
  if (me?.role !== "admin") return;
  try {
    const result = await api("/api/admin/users");
    const list = $("#adminUsersList"); list.replaceChildren();
    const recipientList = $("#emailRecipientList");
    recipientList.replaceChildren();
    const verifiedUsers = result.users.filter(user => user.email_verified_at);
    $("#emailRecipientTotal").textContent = `送信可能：${verifiedUsers.length}人`;

    if (!result.users.length) {
      const p=document.createElement("p"); p.className="muted"; p.textContent="一般ユーザーはいません。"; list.append(p);
    }
    for (const user of result.users) {
      const row=document.createElement("div"); row.className="admin-user-row";
      const meta=document.createElement("div"); meta.className="admin-user-meta";
      const name=document.createElement("strong"); name.textContent=user.display_name;
      const email=document.createElement("small"); email.textContent=user.email;
      const created=document.createElement("small"); created.textContent=`登録：${user.created_at || "不明"}`;
      meta.append(name,email,created);
      const actions=document.createElement("div"); actions.className="admin-user-actions";
      const anonymize=document.createElement("button"); anonymize.className="danger"; anonymize.textContent="匿名化";
      anonymize.addEventListener("click",()=>deleteUserWithEmailCode(user,"anonymize"));
      const permanent=document.createElement("button"); permanent.className="danger"; permanent.textContent="完全削除";
      permanent.addEventListener("click",()=>deleteUserWithEmailCode(user,"permanent"));
      actions.append(anonymize,permanent); row.append(meta,actions); list.append(row);
    }

    if (!verifiedUsers.length) {
      const empty=document.createElement("p"); empty.className="muted"; empty.textContent="メールアドレス確認済みのユーザーはいません。"; recipientList.append(empty);
    }
    for (const user of verifiedUsers) {
      const label=document.createElement("label"); label.className="email-recipient-option";
      const checkbox=document.createElement("input"); checkbox.type="checkbox"; checkbox.value=user.id; checkbox.className="email-recipient-checkbox";
      checkbox.addEventListener("change", updateEmailRecipientCount);
      const text=document.createElement("span");
      const strong=document.createElement("strong"); strong.textContent=user.display_name;
      const small=document.createElement("small"); small.textContent=user.email;
      text.append(strong,small); label.append(checkbox,text); recipientList.append(label);
    }
    updateEmailRecipientCount();
  } catch (err) { notice(err.message,true); }
}
function updateEmailRecipientCount() {
  const count = document.querySelectorAll(".email-recipient-checkbox:checked").length;
  const output = $("#emailRecipientCount");
  if (output) output.textContent = `${count}人選択中`;
  const mode = $("#emailTargetMode")?.value || "all";
  const panel = $("#emailRecipientPicker");
  if (panel) panel.classList.toggle("hidden", mode !== "selected");
}
$("#emailTargetMode")?.addEventListener("change", updateEmailRecipientCount);
$("#emailSelectAll")?.addEventListener("click", () => {
  document.querySelectorAll(".email-recipient-checkbox").forEach(input => { input.checked = true; });
  updateEmailRecipientCount();
});
$("#emailClearSelection")?.addEventListener("click", () => {
  document.querySelectorAll(".email-recipient-checkbox").forEach(input => { input.checked = false; });
  updateEmailRecipientCount();
});
async function deleteUserWithEmailCode(user, mode) {
  const label = mode === "anonymize" ? "匿名化（履歴を保持）" : "完全削除（依頼・チャット履歴も削除）";
  if (!confirm(`${user.display_name}（${user.email}）を「${label}」します。確認コードをメール送信しますか？`)) return;
  try {
    const issued = await api("/api/admin/user-deletion-code", { method:"POST", body:JSON.stringify({targetUserId:user.id,mode}) });
    notice(issued.message);
    const code = prompt("管理者メールに届いた8桁の確認コードを入力してください（有効期限5分）。");
    if (code === null) return;
    const result = await api(`/api/admin/users/${encodeURIComponent(user.id)}/delete`, { method:"POST", body:JSON.stringify({mode,code:code.trim()}) });
    notice(result.message); await loadAdminUsers(); await loadRequests();
  } catch (err) { notice(err.message,true); }
}
$("#refreshUsersBtn").addEventListener("click", loadAdminUsers);

async function loadShortLinks() {
  if (me?.role !== "admin") return;
  const list = $("#shortLinksList");
  try {
    const result = await api("/api/admin/short-links");
    list.replaceChildren();
    if (!result.shortLinks.length) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "短縮URLはまだありません。";
      list.append(empty);
      return;
    }
    for (const item of result.shortLinks) {
      const row = document.createElement("div");
      row.className = "short-link-row";
      const meta = document.createElement("div");
      meta.className = "short-link-meta";
      const shortUrl = `https://gmed.jp/${item.short_id}`;
      const link = document.createElement("a");
      link.href = shortUrl;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = shortUrl;
      const target = document.createElement("small");
      target.textContent = `転送先：${item.target_url}`;
      const created = document.createElement("small");
      created.textContent = `作成：${item.created_at || "不明"}`;
      meta.append(link, target, created);
      const actions = document.createElement("div");
      actions.className = "short-link-actions";
      const copy = document.createElement("button");
      copy.type = "button";
      copy.className = "ghost";
      copy.textContent = "コピー";
      copy.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(shortUrl);
          notice("短縮URLをコピーしました。");
        } catch {
          notice("コピーできませんでした。URLを選択してコピーしてください。", true);
        }
      });
      const edit = document.createElement("button");
      edit.type = "button";
      edit.className = "ghost";
      edit.textContent = "転送先を編集";
      edit.addEventListener("click", async () => {
        const nextUrl = prompt("新しい転送先URLを入力してください。", item.target_url);
        if (nextUrl === null) return;
        try {
          await api(`/api/admin/short-links/${encodeURIComponent(item.short_id)}`, {
            method: "PATCH", body: JSON.stringify({ targetUrl: nextUrl.trim() })
          });
          notice("転送先URLを更新しました。");
          await loadShortLinks();
        } catch (err) { notice(err.message, true); }
      });
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "danger";
      remove.textContent = "削除";
      remove.addEventListener("click", async () => {
        if (!confirm(`${shortUrl} を削除しますか？この短縮URLは利用できなくなります。`)) return;
        try {
          await api(`/api/admin/short-links/${encodeURIComponent(item.short_id)}`, { method: "DELETE" });
          notice("短縮URLを削除しました。");
          await loadShortLinks();
        } catch (err) { notice(err.message, true); }
      });
      actions.append(copy, edit, remove);
      row.append(meta, actions);
      list.append(row);
    }
  } catch (err) {
    list.replaceChildren();
    const error = document.createElement("p");
    error.className = "muted";
    error.textContent = `一覧を読み込めませんでした：${err.message}`;
    list.append(error);
  }
}
$("#refreshShortLinksBtn").addEventListener("click", loadShortLinks);
$("#shortLinkForm").addEventListener("submit", async event => {
  event.preventDefault();
  if (me?.role !== "admin") return;
  const form = event.currentTarget;
  const targetUrl = String(new FormData(form).get("targetUrl") || "").trim();
  const submit = form.querySelector("button[type=submit]");
  submit.disabled = true;
  try {
    const result = await api("/api/admin/short-links", {
      method: "POST", body: JSON.stringify({ targetUrl })
    });
    form.reset();
    notice(`短縮URLを作成しました：${result.shortUrl}`);
    await loadShortLinks();
  } catch (err) { notice(err.message, true); }
  finally { submit.disabled = false; }
});
async function loadGmedSupporters() {
  if (me?.role !== "admin") return;
  const list = $("#gmedSupportersList");
  list.replaceChildren();
  try {
    const data = await api("/api/admin/gmed/supporters");
    if (!data.supporters?.length) { const empty = document.createElement("p"); empty.className = "muted"; empty.textContent = "支援者アカウントはまだありません。"; list.append(empty); return; }
    for (const account of data.supporters) {
      const row = document.createElement("div"); row.className = "short-link-row";
      const meta = document.createElement("div"); meta.className = "short-link-meta";
      const title = document.createElement("strong"); title.textContent = account.login_id;
      const detail = document.createElement("small"); detail.textContent = `広告レベル ${account.ad_level} · ${account.status === "active" ? "有効" : "停止中"} · 端末 ${account.device_registered_at ? "登録済み" : "未登録"}`;
      const last = document.createElement("small"); last.textContent = `最終ログイン：${account.last_login_at || "なし"}`;
      meta.append(title, detail, last);
      const actions = document.createElement("div"); actions.className = "short-link-actions";
      const level = document.createElement("select"); level.setAttribute("aria-label", `${account.login_id}の広告レベル`);
      for (const [value,label] of [[1,"完全表示"],[2,"一部表示"],[3,"完全非表示"]]) { const option=document.createElement("option"); option.value=String(value); option.textContent=label; option.selected=Number(account.ad_level)===value; level.append(option); }
      const save = document.createElement("button"); save.type="button"; save.className="ghost"; save.textContent="レベル変更";
      save.addEventListener("click", async()=>{ try { await api(`/api/admin/gmed/supporters/${encodeURIComponent(account.id)}`,{method:"PATCH",body:JSON.stringify({adLevel:Number(level.value)})}); notice("広告表示レベルを更新しました。"); await loadGmedSupporters(); } catch(err){ notice(err.message,true); } });
      const toggle = document.createElement("button"); toggle.type="button"; toggle.className=account.status==="active"?"danger":"ghost"; toggle.textContent=account.status==="active"?"利用停止":"利用再開";
      toggle.addEventListener("click",async()=>{ const status=account.status==="active"?"disabled":"active"; if(!confirm(`${account.login_id}を${status==="active"?"利用再開":"利用停止"}しますか？`))return; try{await api(`/api/admin/gmed/supporters/${encodeURIComponent(account.id)}`,{method:"PATCH",body:JSON.stringify({status})});notice("アカウント状態を更新しました。");await loadGmedSupporters();}catch(err){notice(err.message,true);} });
      const reset = document.createElement("button"); reset.type="button"; reset.className="ghost"; reset.textContent="端末解除"; reset.disabled=!account.device_registered_at;
      reset.addEventListener("click",async()=>{if(!confirm(`${account.login_id}の登録端末を解除しますか？`))return;try{await api("/api/admin/gmed/supporters/device-reset",{method:"POST",body:JSON.stringify({accountId:account.id})});notice("端末登録を解除しました。");await loadGmedSupporters();}catch(err){notice(err.message,true);} });
      actions.append(level,save,toggle,reset); row.append(meta,actions); list.append(row);
    }
  } catch (err) { const error=document.createElement("p"); error.className="muted"; error.textContent=`一覧を読み込めませんでした：${err.message}`; list.append(error); }
}
$("#refreshGmedSupportersBtn").addEventListener("click", loadGmedSupporters);
$("#gmedSupporterForm").addEventListener("submit", async event => {
  event.preventDefault(); const form=event.currentTarget; const values=Object.fromEntries(new FormData(form));
  const button=form.querySelector("button[type=submit]"); button.disabled=true;
  try {
    const result=await api("/api/admin/gmed/supporters",{method:"POST",body:JSON.stringify({loginId:String(values.loginId||"").trim(),adLevel:Number(values.adLevel)})});
    const box=$("#gmedIssuedCredentials"); box.replaceChildren(); box.classList.remove("hidden","error");
    const heading=document.createElement("strong"); heading.textContent="発行しました。初期パスワードはこの画面で一度だけ表示されます。";
    const creds=document.createElement("p"); creds.textContent=`ログインID：${result.loginId}\n初期パスワード：${result.initialPassword}`; creds.style.whiteSpace="pre-wrap";
    const copy=document.createElement("button"); copy.type="button"; copy.className="ghost"; copy.textContent="認証情報をコピー"; copy.addEventListener("click",async()=>{try{await navigator.clipboard.writeText(`ログインID: ${result.loginId}\n初期パスワード: ${result.initialPassword}`);notice("認証情報をコピーしました。");}catch{notice("コピーできませんでした。画面から手動で控えてください。",true);}});
    box.append(heading,creds,copy); form.reset(); await loadGmedSupporters(); notice("支援者アカウントを発行しました。");
  } catch(err){notice(err.message,true);} finally{button.disabled=false;}
});

let maintenanceSelection = { codes: new Set(), sessions: new Set() };
function formatEpoch(value) {
  const date = new Date(Number(value) * 1000);
  return Number.isNaN(date.getTime()) ? "不明" : date.toLocaleString("ja-JP");
}
function makeMaintenanceRow(title, detail, checked, onChange) {
  const row = document.createElement("label"); row.className = "maintenance-row";
  const input = document.createElement("input"); input.type = "checkbox"; input.checked = checked; input.disabled = !checked && false;
  input.addEventListener("change", () => onChange(input.checked));
  const text = document.createElement("span"); text.className = "maintenance-row-text";
  const strong = document.createElement("strong"); strong.textContent = title;
  const small = document.createElement("small"); small.textContent = detail;
  text.append(strong, small); row.append(input, text); return row;
}
async function loadMaintenance() {
  if (me?.role !== "admin") return;
  try {
    const data = await api("/api/admin/maintenance");
    $("#maintenanceCodeTotal").textContent = data.counts.deletionCodes;
    $("#maintenanceCodeExpired").textContent = `整理可能：${data.counts.expiredDeletionCodes}件（使用済みを含む）`;
    $("#maintenanceSessionTotal").textContent = data.counts.sessions;
    $("#maintenanceSessionExpired").textContent = `期限切れ：${data.counts.expiredSessions}件`;
    const codes = $("#deletionCodesList"); codes.replaceChildren();
    if (!data.deletionCodes.length) { const p=document.createElement("p"); p.className="muted"; p.textContent="確認コードはありません。"; codes.append(p); }
    for (const item of data.deletionCodes) {
      const eligible = item.expired || item.consumed;
      const status = item.consumed ? "使用済み" : item.expired ? "期限切れ" : "有効・未使用";
      const detail = `${item.mode === "permanent" ? "完全削除" : "匿名化"}／${status}／失敗回数 ${item.attempts}／作成 ${formatEpoch(item.created_at)}／期限 ${formatEpoch(item.expires_at)}`;
      const row = makeMaintenanceRow(`確認コード ${item.id.slice(0,8)}…`, detail, maintenanceSelection.codes.has(item.id), checked => { checked ? maintenanceSelection.codes.add(item.id) : maintenanceSelection.codes.delete(item.id); updateMaintenanceButton(); });
      row.querySelector("input").disabled = !eligible;
      if (!eligible) row.classList.add("maintenance-disabled");
      codes.append(row);
    }
    const sessions = $("#sessionsList"); sessions.replaceChildren();
    if (!data.sessions.length) { const p=document.createElement("p"); p.className="muted"; p.textContent="セッションはありません。"; sessions.append(p); }
    for (const item of data.sessions) {
      const title = `ユーザー ${item.user_id.slice(0,8)}…`;
      const detail = `${item.expired ? "期限切れ" : "有効"}／作成 ${item.created_at}／期限 ${formatEpoch(item.expires_at)}`;
      const row = makeMaintenanceRow(title, detail, maintenanceSelection.sessions.has(item.token_hash), checked => { checked ? maintenanceSelection.sessions.add(item.token_hash) : maintenanceSelection.sessions.delete(item.token_hash); updateMaintenanceButton(); });
      row.querySelector("input").disabled = !item.expired;
      if (!item.expired) row.classList.add("maintenance-disabled");
      // HashはDOM属性・表示に出さず、クロージャ内だけで扱う。
      row.querySelector("input").dataset.sessionRow = "1";
      sessions.append(row);
      row._tokenHash = item.token_hash;
    }
    updateMaintenanceButton();
  } catch (err) { notice(`データベース情報を取得できませんでした：${err.message}`, true); }
}
function updateMaintenanceButton() {
  const button = $("#cleanupMaintenanceBtn");
  const count = maintenanceSelection.codes.size + maintenanceSelection.sessions.size;
  button.disabled = count === 0;
  button.textContent = `選択した期限切れデータを削除（${count}件）`;
}
$("#refreshMaintenanceBtn")?.addEventListener("click", loadMaintenance);
$("#cleanupMaintenanceBtn")?.addEventListener("click", async () => {
  if (me?.role !== "admin") return;
  const codeIds = [...maintenanceSelection.codes];
  // セッション選択値はAPIへ直接送る。画面にはハッシュを表示しない。
  const sessionRows = [...$("#sessionsList").children];
  const sessionTokenHashes = sessionRows.filter(row => row.querySelector("input")?.checked).map(row => row._tokenHash).filter(Boolean);
  const total = codeIds.length + sessionTokenHashes.length;
  if (!total || !confirm(`選択した${total}件の期限切れ・使用済みデータを削除します。
有効な確認コードとセッションは削除されません。続行しますか？`)) return;
  try {
    const result = await api("/api/admin/maintenance/cleanup", { method: "POST", body: JSON.stringify({ deletionCodeIds: codeIds, sessionTokenHashes }) });
    maintenanceSelection = { codes: new Set(), sessions: new Set() };
    notice(result.message); await loadMaintenance();
  } catch (err) { notice(err.message, true); }
});

function securityEventKey(item) {
  return [item.timestamp, item.severity, item.category, item.method, item.hostname, item.pathname, item.action, item.status]
    .map(value => String(value ?? ""))
    .join("|");
}
function clearSecurityAlert() {
  $("#securityAlertDot")?.classList.add("hidden");
}
function showSecurityAlert() {
  $("#securityAlertDot")?.classList.remove("hidden");
}
async function unlockNotificationAudio() {
  if (notificationAudioContext) {
    if (notificationAudioContext.state === "suspended") {
      try { await notificationAudioContext.resume(); } catch {}
    }
    return;
  }
  const AudioContextClass = window.AudioContext || window.webkitAudioContext;
  if (!AudioContextClass) return;
  try {
    notificationAudioContext = new AudioContextClass();
    if (notificationAudioContext.state === "suspended") await notificationAudioContext.resume();
  } catch {
    notificationAudioContext = null;
  }
}
window.addEventListener("pointerdown", unlockNotificationAudio, { once: true });
window.addEventListener("keydown", unlockNotificationAudio, { once: true });
function playSecurityPing() {
  const context = notificationAudioContext;
  if (!context || context.state !== "running") return;
  const startAt = context.currentTime + 0.015;
  // 短い2音で「ピコン」を表現。新着が複数件でも、この関数は1回だけ呼び出す。
  [[880, 0], [1174.66, 0.105]].forEach(([frequency, offset]) => {
    const oscillator = context.createOscillator();
    const gain = context.createGain();
    const start = startAt + offset;
    oscillator.type = "sine";
    oscillator.frequency.setValueAtTime(frequency, start);
    gain.gain.setValueAtTime(0.0001, start);
    gain.gain.exponentialRampToValueAtTime(0.12, start + 0.012);
    gain.gain.exponentialRampToValueAtTime(0.0001, start + 0.16);
    oscillator.connect(gain);
    gain.connect(context.destination);
    oscillator.start(start);
    oscillator.stop(start + 0.17);
  });
}
function startMonitoringPolling() {
  stopMonitoringPolling();
  monitoringBaselineReady = false;
  monitoringSeenEventKeys = new Set();
  loadMonitoring();
  monitoringPollTimer = window.setInterval(() => loadMonitoring(), 60000);
}
function stopMonitoringPolling() {
  if (monitoringPollTimer !== null) {
    window.clearInterval(monitoringPollTimer);
    monitoringPollTimer = null;
  }
  monitoringFetchInFlight = false;
  monitoringBaselineReady = false;
  monitoringSeenEventKeys = new Set();
  clearSecurityAlert();
}
async function loadMonitoring() {
  if (me?.role !== "admin" || monitoringFetchInFlight) return;
  monitoringFetchInFlight = true;
  const noticeEl = $("#monitoringNotice");
  try {
    const data = await api("/api/admin/security/overview");
    const security = data.security || {};
    const currentEvents = Array.isArray(security.recent) ? security.recent : [];
    const currentKeys = currentEvents.map(securityEventKey);
    if (!monitoringBaselineReady) {
      // 初回取得時点のイベントは既存分として扱い、ログイン直後の誤通知を防ぐ。
      monitoringSeenEventKeys = new Set(currentKeys);
      monitoringBaselineReady = true;
    } else {
      const newEvents = currentEvents.filter(item => !monitoringSeenEventKeys.has(securityEventKey(item)));
      if (newEvents.length) {
        if (document.querySelector('[data-page="monitoring"]:not(.page-hidden)')) clearSecurityAlert();
        else showSecurityAlert();
        playSecurityPing();
      }
      for (const key of currentKeys) monitoringSeenEventKeys.add(key);
      // 直近30件のAPI応答を前提に、重複判定用キーが無制限に増えないよう制限。
      if (monitoringSeenEventKeys.size > 120) monitoringSeenEventKeys = new Set([...monitoringSeenEventKeys].slice(-90));
    }
    noticeEl.textContent = security.message || (security.configured ? "Analytics Engineから監視データを取得しました。" : "Cloudflare Analyticsの接続設定が必要です。");
    $("#securityTotal").textContent = Number(security.total || 0).toLocaleString("ja-JP");
    const severityMap = Object.fromEntries((security.severity || []).map(x => [x.severity, Number(x.event_count || 0)]));
    $("#securityHigh").textContent = (severityMap.HIGH || 0).toLocaleString("ja-JP");
    $("#securityMedium").textContent = (severityMap.MEDIUM || 0).toLocaleString("ja-JP");
    $("#securityLow").textContent = (severityMap.LOW || 0).toLocaleString("ja-JP");
    const categoryList = $("#securityCategories"); categoryList.replaceChildren();
    for (const item of security.categories || []) {
      const row = document.createElement("div"); row.className = "monitoring-item";
      const name = document.createElement("strong"); name.textContent = item.category;
      const count = document.createElement("span"); count.textContent = Number(item.count || 0).toLocaleString("ja-JP");
      row.append(name,count); categoryList.append(row);
    }
    if (!categoryList.children.length) { const p=document.createElement("p"); p.className="muted"; p.textContent="検知データはまだありません。"; categoryList.append(p); }
    const recent = $("#securityRecent"); recent.replaceChildren();
    for (const item of security.recent || []) {
      const row = document.createElement("div"); row.className = "monitoring-event";
      const top = document.createElement("strong"); top.textContent = `${item.severity} · ${item.category}`;
      const path = document.createElement("code"); path.textContent = `${item.hostname || ""} · ${item.method} ${item.pathname}`;
      const meta = document.createElement("small"); meta.textContent = `${item.timestamp || ""}／${item.status || ""}／${item.action || ""}／AI: ${item.ai_severity || "未記録"}`;
      row.append(top,path,meta);
      if (item.ai_summary) {
        const analysis = document.createElement("small"); analysis.textContent = `AI分析：${item.ai_summary}`;
        row.append(analysis);
      }
      if (item.ai_recommendation) {
        const recommendation = document.createElement("small"); recommendation.textContent = `推奨：${item.ai_recommendation}`;
        row.append(recommendation);
      }
      recent.append(row);
    }
    if (!recent.children.length) { const p=document.createElement("p"); p.className="muted"; p.textContent="直近の検知イベントはありません。"; recent.append(p); }
    const metrics = data.metrics || {};
    $("#workerRequests").textContent = metrics.configured ? Number(metrics.requests || 0).toLocaleString("ja-JP") : "未設定";
    $("#workerErrors").textContent = metrics.configured ? Number(metrics.errors || 0).toLocaleString("ja-JP") : "未設定";
    $("#workerErrorRate").textContent = metrics.configured ? `エラー率：${metrics.errorRate}%` : (metrics.message || "設定が必要です");
    $("#workerCpu").textContent = metrics.configured ? `${metrics.averageCpuMs} ms` : "未設定";
    $("#workerCpuPercentiles").textContent = metrics.configured ? `P50 ${metrics.cpuP50Ms} ms／P99 ${metrics.cpuP99Ms} ms` : "-";
    $("#workerDuration").textContent = metrics.configured ? `${metrics.averageRequestMs} ms` : "未設定";
    if (metrics.error) noticeEl.textContent += ` ${metrics.error}`;
  } catch (err) { noticeEl.textContent = `監視情報を取得できませんでした：${err.message}`; }
  finally { monitoringFetchInFlight = false; }
}
$("#refreshMonitoringBtn")?.addEventListener("click", loadMonitoring);

$("#adminEmailForm").addEventListener("submit", async e => {
  e.preventDefault();
  if (me?.role !== "admin") return;
  const form = e.currentTarget;
  const formData = new FormData(form);
  const targetMode = String(formData.get("targetMode") || "all");
  const targetUserIds = [...document.querySelectorAll(".email-recipient-checkbox:checked")].map(input => input.value);
  if (targetMode === "selected" && !targetUserIds.length) {
    notice("送信するユーザーを1人以上選択してください。", true);
    return;
  }
  if (targetUserIds.length > 1000) {
    notice("一度に選択できるのは最大1,000人です。", true);
    return;
  }
  const selectedLabels = [...document.querySelectorAll(".email-recipient-checkbox:checked")].map(input => {
    const label = input.closest("label");
    return label?.querySelector("strong")?.textContent || "ユーザー";
  });
  const targetLabel = targetMode === "all"
    ? "すべての確認済み一般ユーザー"
    : `${targetUserIds.length}人（${selectedLabels.slice(0, 8).join("、")}${selectedLabels.length > 8 ? " ほか" : ""}）`;
  const subject = String(formData.get("subject") || "").trim();
  const content = String(formData.get("content") || "").trim();
  if (!subject || !content) {
    notice("件名と本文を入力してください。", true);
    return;
  }
  if (!confirm(`${targetLabel}へメールを送信します。\n件名：「${subject}」\n送信後は取り消せません。続行しますか？`)) return;
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    const result = await api("/api/admin/emails/send", {
      method: "POST",
      body: JSON.stringify({ targetMode, targetUserIds, subject, content })
    });
    notice(result.message || `送信成功：${result.sent}件`);
    form.reset();
    document.querySelectorAll(".email-recipient-checkbox").forEach(input => { input.checked = false; });
    updateEmailRecipientCount();
  } catch (err) {
    notice(err.message, true);
  } finally {
    button.disabled = false;
  }
});

$("#deleteChatAll").addEventListener("click", async () => {
  if (me?.role !== "admin" || !activeRequest) return;
  if (!confirm("この依頼のチャットメッセージをすべて削除します。この操作は取り消せません。続行しますか？")) return;
  try {
    await api(`/api/admin/requests/${encodeURIComponent(activeRequest)}/messages`, { method:"DELETE" });
    $("#chatMessages").replaceChildren(); seenMessageIds.clear(); notice("この依頼のチャットを全削除しました。");
  } catch (err) { notice(err.message,true); }
});

$("#refreshBtn").addEventListener("click", loadRequests);
$("#closeChat").addEventListener("click", () => { closeSocket(); $("#chatPanel").classList.add("hidden"); activeRequest=null; });
$("#messageForm").addEventListener("submit", async e => {
  e.preventDefault();
  if (!activeRequest) return;
  const form = e.currentTarget;
  const field = form.elements.body;
  const text = field.value.trim();
  if (!text) return;

  const sendButton = form.querySelector("button[type=submit],button:not([type])");
  if (sendButton) sendButton.disabled = true;
  try {
    const result = await api("/api/messages", {
      method: "POST",
      body: JSON.stringify({ requestId: activeRequest, body: text })
    });
    // DB保存成功時点で送信者の画面にも反映する。WebSocket側の通知と重複しない。
    if (result.message) addMessage(result.message);
    field.value = "";
    setChatConnectionStatus(socket?.readyState === WebSocket.OPEN ? "接続中" : "再接続待機中");
  } catch (err) {
    notice(err.message, true);
  } finally {
    if (sendButton) sendButton.disabled = false;
    field.focus();
  }
});
async function loadRequests(){
  try {
    const r=await api("/api/requests");
    const list=$("#requestList"); list.replaceChildren();
    if (me.role !== "admin") {
      const count = Number(r.roomCount || 0);
      const limit = Number(r.roomLimit || 3);
      $("#roomLimitNotice").textContent = `作成中のルーム：${count}/${limit}（ルームを削除すると新しく作成できます）`;
      const submit = $("#requestForm").querySelector("button[type=submit],button:not([type])");
      if (submit) submit.disabled = count >= limit;
    }
    if(!r.requests.length){ list.innerHTML='<p class="muted">まだ依頼はありません。</p>'; return; }
    for(const item of r.requests){
      const button=document.createElement("button"); button.className="request-item";
      const left=document.createElement("span");
      const strong=document.createElement("strong"); strong.textContent=item.title;
      const small=document.createElement("small"); small.textContent=`${item.user_name ? item.user_name+" · " : ""}${item.category} · ${new Date(item.created_at.replace(" ","T")+"Z").toLocaleString("ja-JP")}`;
      left.append(strong,small);
      const status=document.createElement("span"); status.className="status"; status.textContent=item.status;
      button.append(left,status); button.addEventListener("click",()=>openChat(item.id,item.title));
      list.append(button);
      if (me.role === "admin") {
        const controls=document.createElement("div"); controls.className="admin-status";
        const select=document.createElement("select");
        ["受付","対応中","完了","却下"].forEach(v=>{const o=document.createElement("option");o.value=v;o.textContent=v;o.selected=v===item.status;select.append(o);});
        select.addEventListener("change",async()=>{
          try { await api("/api/admin/status",{method:"PATCH",body:JSON.stringify({requestId:item.id,status:select.value})}); notice("依頼の状態を更新しました。"); }
          catch(err){ notice(err.message,true); }
        });
        controls.append(select);
        const removeRoom = document.createElement("button");
        removeRoom.className = "danger";
        removeRoom.textContent = "ルーム削除";
        removeRoom.addEventListener("click", async (event) => {
          event.stopPropagation();
          if (me?.role !== "admin") return;
          if (!confirm(`「${item.title}」のルームと関連するチャット履歴を完全に削除します。\\nこの操作は取り消せません。続行しますか？`)) return;
          try {
            await api(`/api/admin/requests/${encodeURIComponent(item.id)}`, { method: "DELETE" });
            if (activeRequest === item.id) {
              closeSocket();
              activeRequest = null;
              $("#chatPanel").classList.add("hidden");
              $("#chatMessages").replaceChildren();
            }
            notice("ルームと関連チャットを削除しました。");
            await loadRequests();
          } catch (err) { notice(err.message, true); }
        });
        controls.append(removeRoom);
        list.append(controls);
      }
    }
  } catch(err){ notice(err.message,true); }
}
function setChatConnectionStatus(label) {
  const el = $("#chatConnectionStatus");
  if (el) el.textContent = label;
}
function addMessage(m) {
  if (!m || !m.id || seenMessageIds.has(m.id)) return;
  seenMessageIds.add(m.id);
  const box = $("#chatMessages"), el = document.createElement("div");
  el.className = "message" + (m.sender_id === me.id ? " mine" : "");
  el.dataset.messageId = m.id;
  const who = document.createElement("small");
  const date = m.created_at?.includes("T") ? new Date(m.created_at) : new Date(String(m.created_at || "").replace(" ", "T") + "Z");
  who.textContent = `${m.sender_name || "ユーザー"} · ${Number.isNaN(date.getTime()) ? "" : date.toLocaleString("ja-JP")}`;
  const text = document.createElement("div");
  text.textContent = m.body || "";
  el.append(who, text);
  if (me?.role === "admin") {
    const actions=document.createElement("div"); actions.className="admin-message-actions";
    const remove=document.createElement("button"); remove.className="danger"; remove.textContent="このメッセージを削除";
    remove.addEventListener("click",async()=>{
      if (!confirm("このメッセージを削除します。よろしいですか？")) return;
      try { await api(`/api/admin/messages/${encodeURIComponent(m.id)}`,{method:"DELETE"}); el.remove(); seenMessageIds.delete(m.id); notice("メッセージを削除しました。"); }
      catch(err){ notice(err.message,true); }
    });
    actions.append(remove); el.append(actions);
  }
  box.append(el);
  box.scrollTop = box.scrollHeight;
}
async function loadChatHistory(requestId) {
  if (activeRequest !== requestId) return;
  const r = await api(`/api/requests/${encodeURIComponent(requestId)}/messages`);
  if (activeRequest !== requestId) return;
  r.messages.forEach(addMessage);
}
async function connectChatSocket(requestId) {
  if (activeRequest !== requestId || socketManuallyClosed || socket || socketConnecting) return;
  socketConnecting = true;
  const protocol = location.protocol === "https:" ? "wss:" : "ws:";
  setChatConnectionStatus("接続中…");
  try {
    let ticket = "";
    if (me?.role === "admin") {
      // 管理者端末の確認は通常APIで行い、WebSocket用の短期チケットを取得する。
      const result = await api("/api/chat/socket-ticket", {
        method: "POST",
        body: JSON.stringify({ requestId })
      });
      ticket = result.ticket;
    }
    if (activeRequest !== requestId || socketManuallyClosed) return;
    const query = new URLSearchParams({ requestId });
    if (ticket) query.set("ticket", ticket);
    const ws = new WebSocket(`${protocol}//${location.host}/api/chat/socket?${query.toString()}`);
    socket = ws;

    ws.addEventListener("open", async () => {
    if (socket !== ws || activeRequest !== requestId) return;
    reconnectAttempts = 0;
    setChatConnectionStatus("接続中");
    // 接続後に履歴を取得することで、接続前後の取りこぼしを抑える。
    try { await loadChatHistory(requestId); }
    catch (err) { notice(`チャット履歴を再取得できませんでした：${err.message}`, true); }
  });

    ws.addEventListener("message", event => {
      try {
        const data = JSON.parse(event.data);
        if (data.type === "message" && data.message) addMessage(data.message);
        if (data.type === "message-deleted" && data.requestId === activeRequest) {
          document.querySelector(`[data-message-id="${CSS.escape(data.messageId)}"]`)?.remove();
          seenMessageIds.delete(data.messageId);
        }
        if (data.type === "room-deleted" && data.requestId === activeRequest) {
          closeSocket();
          activeRequest = null;
          $("#chatPanel").classList.add("hidden");
          $("#chatMessages").replaceChildren();
          notice("このルームは管理者によって削除されました。");
          loadRequests();
          return;
        }
        if (data.type === "chat-cleared" && data.requestId === activeRequest) {
          $("#chatMessages").replaceChildren(); seenMessageIds.clear();
        }
      } catch (err) {
        console.warn("チャットメッセージの解析に失敗しました。", err);
      }
    });

    ws.addEventListener("close", () => {
      if (socket === ws) socket = null;
      if (activeRequest !== requestId || socketManuallyClosed) return;
      setChatConnectionStatus("切断されました。再接続しています…");
      scheduleChatReconnect(requestId);
    });

    ws.addEventListener("error", () => {
      setChatConnectionStatus("通信エラー。再接続しています…");
      // closeイベント側で再接続を一元管理する。
    });
  } catch (err) {
    if (activeRequest === requestId && !socketManuallyClosed) {
      setChatConnectionStatus(`接続準備に失敗しました。再試行します…`);
      console.warn("チャット接続の準備に失敗しました。", err);
      scheduleChatReconnect(requestId);
    }
  } finally {
    socketConnecting = false;
  }
}
function scheduleChatReconnect(requestId) {
  if (reconnectTimer || activeRequest !== requestId || socketManuallyClosed) return;
  reconnectAttempts += 1;
  const delay = Math.min(30000, 1000 * (2 ** Math.min(reconnectAttempts - 1, 5)));
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connectChatSocket(requestId);
  }, delay);
}
async function openChat(requestId, title = "依頼チャット") {
  setActivePage("requests");
  closeSocket();
  activeRequest = requestId;
  socketManuallyClosed = false;
  reconnectAttempts = 0;
  seenMessageIds.clear();
  $("#chatTitle").textContent = title;
  $("#chatPanel").classList.remove("hidden");
  $("#chatMessages").replaceChildren();
  setChatConnectionStatus("接続しています…");
  // WebSocket接続に失敗しても、保存済み履歴は先に表示する。
  loadChatHistory(requestId).catch(err => notice(err.message, true));
  connectChatSocket(requestId);
}
function closeSocket() {
  socketManuallyClosed = true;
  socketConnecting = false;
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  if (socket) {
    const oldSocket = socket;
    socket = null;
    oldSocket.close(1000, "Chat closed by user");
  }
  setChatConnectionStatus("未接続");
}
async function boot(){
  try {
    const r=await api("/api/me"); me=r.user;
    if(me) showApp(); else showAuth();
  } catch { showAuth(); }
}
(async()=>{
  const token=new URLSearchParams(location.search).get("verify");
  if(token){
    try { const r=await api("/api/auth/verify",{method:"POST",body:JSON.stringify({token})}); history.replaceState({}, "", "/"); notice(r.message); }
    catch(err){ history.replaceState({}, "", "/"); notice(err.message,true); }
  }
  await boot();
})();
