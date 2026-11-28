const $ = s => document.querySelector(s);
let me = null, activeRequest = null, socket = null;
let reconnectTimer = null, reconnectAttempts = 0, socketManuallyClosed = false, socketConnecting = false;
const seenMessageIds = new Set();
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
function showAuth(){ $("#authView").classList.remove("hidden"); $("#appView").classList.add("hidden"); $("#logoutBtn").classList.add("hidden"); }
function showApp(){
  $("#authView").classList.add("hidden"); $("#appView").classList.remove("hidden"); $("#logoutBtn").classList.remove("hidden");
  $("#welcomeTitle").textContent = `${me.name} さん`;
  $("#rolePill").textContent = me.role === "admin" ? "管理者" : "利用者";
  $("#adminEnroll").classList.toggle("hidden", me.role !== "admin");
  $("#requestFormPanel").classList.toggle("hidden", me.role === "admin");
  $("#listTitle").textContent = me.role === "admin" ? "すべての依頼" : "自分の依頼";
  loadRequests();
}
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

  try {
    const f = new FormData(form);
    const r = await api("/api/auth/register", {
      method: "POST",
      body: JSON.stringify(Object.fromEntries(f))
    });

    notice(r.message);
    form.reset();
  } catch(err) {
    notice(err.message, true);
  }
});

$("#logoutBtn").addEventListener("click", async () => {
  try { await api("/api/auth/logout",{method:"POST",body:"{}"}); } catch {}
  closeSocket(); me=null; showAuth(); notice("ログアウトしました。");
});
$("#deviceForm").addEventListener("submit", async e => {
  e.preventDefault();
  const f = new FormData(e.currentTarget);
  try { const r = await api("/api/device/register",{method:"POST",body:JSON.stringify({deviceId:deviceId(),...Object.fromEntries(f)})}); notice(r.message); }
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
        controls.append(select); list.append(controls);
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
  const who = document.createElement("small");
  const date = m.created_at?.includes("T") ? new Date(m.created_at) : new Date(String(m.created_at || "").replace(" ", "T") + "Z");
  who.textContent = `${m.sender_name || "ユーザー"} · ${Number.isNaN(date.getTime()) ? "" : date.toLocaleString("ja-JP")}`;
  const text = document.createElement("div");
  text.textContent = m.body || "";
  el.append(who, text);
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
