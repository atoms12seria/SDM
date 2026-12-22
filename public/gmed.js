(() => {
  const $ = selector => document.querySelector(selector);
  const deviceKey = "gmed_device_id_v1";
  let deviceId = localStorage.getItem(deviceKey);
  if (!deviceId) { deviceId = crypto.randomUUID(); localStorage.setItem(deviceKey, deviceId); }
  let supporter = { loggedIn: false, adLevel: 1, loginId: null };
  let monitorTimer = null;
  const headers = () => ({ "X-Gmed-Device": deviceId });
  async function api(path, options = {}) {
    const response = await fetch(path, { ...options, credentials: "same-origin", headers: { ...headers(), ...(options.headers || {}), ...(options.body ? { "content-type": "application/json" } : {}) } });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || "通信に失敗しました。");
    return data;
  }
  function notice(message, error = false) {
    const node = $("#notice"); node.textContent = message; node.classList.remove("hidden", "error");
    if (error) node.classList.add("error");
  }
  function applyAdLevel(level) {
    const primary = $("#adSlotPrimary"), secondary = $("#adSlotSecondary");
    primary.classList.toggle("hidden", level === 3);
    secondary.classList.toggle("hidden", level !== 1);
    document.body.dataset.adLevel = String(level);
  }
  async function loadSupporter() {
    try {
      const data = await api("/api/gmed/supporter/me");
      supporter = data;
    } catch { supporter = { loggedIn: false, adLevel: 1, loginId: null }; }
    applyAdLevel(supporter.adLevel || 1);
    $("#supporterLoginOpen").classList.toggle("hidden", supporter.loggedIn);
    $("#supporterLogout").classList.toggle("hidden", !supporter.loggedIn);
    $("#supporterBadge").classList.toggle("hidden", !supporter.loggedIn);
    $("#supporterBadge").textContent = supporter.loggedIn ? `支援者 · 広告レベル${supporter.adLevel}` : "";
  }
  $("#shortenForm").addEventListener("submit", async event => {
    event.preventDefault();
    const button = event.currentTarget.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      const targetUrl = $("#targetUrl").value.trim();
      const result = await api("/api/gmed/short-links", { method: "POST", body: JSON.stringify({ targetUrl }) });
      $("#shortUrlResult").href = result.shortUrl;
      $("#shortUrlResult").textContent = result.shortUrl;
      $("#resultPanel").classList.remove("hidden");
      notice("短縮URLを作成しました。");
    } catch (error) { notice(error.message, true); }
    finally { button.disabled = false; }
  });
  $("#copyResult").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("#shortUrlResult").href); notice("短縮URLをコピーしました。"); }
    catch { notice("コピーできませんでした。URLを選択してコピーしてください。", true); }
  });
  const dialog = $("#supporterDialog");
  const openDialog = () => dialog.showModal();
  $("#supporterLoginOpen").addEventListener("click", openDialog);
  $("#supporterLoginOpenAside").addEventListener("click", openDialog);
  $("#supporterLoginClose").addEventListener("click", () => dialog.close());
  $("#supporterLoginForm").addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    const button = form.querySelector("button[type=submit]"); button.disabled = true;
    try {
      await api("/api/gmed/supporter/login", { method: "POST", body: JSON.stringify({ loginId: fields.get("loginId"), password: fields.get("password") }) });
      dialog.close(); form.reset(); await loadSupporter(); notice("支援者としてログインしました。");
    } catch (error) { notice(error.message, true); }
    finally { button.disabled = false; }
  });
  $("#supporterLogout").addEventListener("click", async () => {
    try { await api("/api/gmed/supporter/logout", { method: "POST", body: "{}" }); await loadSupporter(); notice("ログアウトしました。"); }
    catch (error) { notice(error.message, true); }
  });
  async function monitor(trigger) {
    try {
      const issued = await api("/api/gmed/monitor/issue", { method: "POST", body: JSON.stringify({ trigger }) });
      await api("/api/gmed/monitor/return", { method: "POST", body: JSON.stringify({ token: issued.token, trigger }) });
    } catch (error) {
      // A failed round-trip is a connectivity/diagnostic failure, not proof of ad blocking.
      try { await api("/api/gmed/monitor/report", { method: "POST", body: JSON.stringify({ kind: "network_unavailable", trigger, note: "monitor_roundtrip_failed" }) }); } catch {}
    }
  }
  const reportedAdStates = new WeakSet();
  function inspectConfiguredAdSlots() {
    // AdSense等の広告コードを承認後に設置した場合だけ、実広告枠の状態を確認する。
    // 「未充足」は広告ブロックの確定ではなく、配信在庫なし等でも起こり得る。
    document.querySelectorAll(".adsbygoogle").forEach(slot => {
      if (slot.getAttribute("data-ad-status") === "unfilled" && !reportedAdStates.has(slot)) {
        reportedAdStates.add(slot);
        api("/api/gmed/monitor/report", { method: "POST", body: JSON.stringify({ kind: "ad_slot_unfilled", trigger: "ad_slot_state", note: "provider_marked_unfilled" }) }).catch(() => {});
      }
    });
  }
  window.addEventListener("error", event => {
    const target = event.target;
    if (target && target.tagName === "SCRIPT" && /googlesyndication|doubleclick|adsystem/i.test(target.src || "")) {
      api("/api/gmed/monitor/report", { method: "POST", body: JSON.stringify({ kind: "ad_script_error", trigger: "script_error", note: "ad_provider_script_load_failed" }) }).catch(() => {});
    }
  }, true);
  function startMonitoring() {
    if (monitorTimer) clearInterval(monitorTimer);
    monitor("page_access");
    inspectConfiguredAdSlots();
    const observer = new MutationObserver(inspectConfiguredAdSlots);
    observer.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["data-ad-status"] });
    monitorTimer = setInterval(() => {
      if (document.visibilityState === "visible") { loadSupporter(); monitor("five_minute_check"); inspectConfiguredAdSlots(); }
    }, 5 * 60 * 1000);
  }
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") monitor("tab_return");
  });
  loadSupporter().then(startMonitoring);
})();
