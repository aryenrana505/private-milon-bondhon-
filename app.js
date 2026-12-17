const $ = id => document.getElementById(id);
async function api(url, opts = {}) {
  const r = await fetch(url, {
    ...opts,
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) }
  });
  const d = await r.json();
  if (!r.ok) throw Error(d.error || "সমস্যা হয়েছে।");
  return d;
}
async function register() {
  const name = $("name").value.trim();
  const phone = $("phone").value.trim();
  const password = $("password").value;
  if (!name || !phone || !password) {
    $("authStatus").textContent = "নাম, মোবাইল নম্বর ও ৬ সংখ্যার পাসওয়ার্ড দাও।";
    return;
  }
  if (!/^[0-9]{6}$/.test(password)) {
    $("authStatus").textContent = "পাসওয়ার্ড ঠিক ৬ সংখ্যার হতে হবে।";
    return;
  }
  try {
    const d = await api("/api/register", {
      method: "POST",
      body: JSON.stringify({ name, phone, password })
    });
    await enter(d.name);
  } catch (e) { $("authStatus").textContent = e.message; }
}
async function login() {
  try {
    const d = await api("/api/login", {
      method: "POST",
      body: JSON.stringify({
        phone: $("loginPhone").value.trim(),
        password: $("loginPassword").value
      })
    });
    await enter(d.name);
  } catch (e) { $("authStatus").textContent = e.message; }
}
async function enter(name) {
  try { const me = await api("/api/me"); currentUserId = me.id; } catch (_) {}
  $("auth").classList.add("hidden");
  $("chat").classList.remove("hidden");
  $("welcome").textContent = "স্বাগতম, " + name;
  try {
    const people = await api("/api/users");
    $("people").innerHTML = '<option value="">ব্যবহারকারী বেছে নাও</option>' +
      people.map(p => `<option value="${p.id}">${escapeHtml(p.name)}</option>`).join("");
  } catch (e) { $("chatStatus").textContent = e.message; }
}
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({
    "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"
  }[c]));
}
async function loadMessages() {
  const id = Number($("people").value);
  if (!id) {
    $("messages").innerHTML = '<div class="empty-state">কথোপকথন শুরু করতে একজনকে বেছে নাও</div>';
    return;
  }
  try {
    const rows = await api("/api/messages/" + id);
    $("messages").innerHTML = "";
    rows.forEach(m => {
      const div = document.createElement("div");
      div.className = "bubble" + (m.sender_id === currentUserId ? " mine" : "");
      div.textContent = m.sender_name + ": " + m.body;
      $("messages").appendChild(div);
    });
    if (!rows.length) $("messages").innerHTML = '<div class="empty-state">এখনো কোনো মেসেজ নেই। প্রথম মেসেজ পাঠাও।</div>';
    $("messages").scrollTop = $("messages").scrollHeight;
  } catch (e) { $("chatStatus").textContent = e.message; }
}
let currentUserId = null;
async function sendMessage() {
  try {
    const recipientId = Number($("people").value);
    if (!recipientId) throw Error("আগে একজন ব্যবহারকারী বেছে নাও।");
    await api("/api/messages", {
      method: "POST",
      body: JSON.stringify({ recipientId, body: $("body").value })
    });
    $("body").value = "";
    await loadMessages();
    $("chatStatus").textContent = "মেসেজ পাঠানো হয়েছে।";
  } catch (e) { $("chatStatus").textContent = e.message; }
}
async function logout() {
  await api("/api/logout", { method: "POST" });
  location.reload();
}
async function restoreSession() {
  try {
    const me = await api("/api/me");
    currentUserId = me.id;
    await enter(me.name);
  } catch (_) {}
}
restoreSession();
