// ═══════════════════════════════════════════════════════════════
//  APP — uses CryptoRegistry.provider exclusively
//  No raw crypto calls here. Everything goes through the provider.
// ═══════════════════════════════════════════════════════════════

// Show active algorithm in UI
const meta = CryptoRegistry.provider.metadata;
document.getElementById("algo-pill").textContent = `${meta.keyExchange.split(" ")[0]} · ${meta.kdf} · ${meta.cipher}`;
document.getElementById("algo-name-hdr").textContent = `${meta.keyExchange.split(" ")[0]} + ${meta.kdf} + AES-GCM`;

// ── STATE ──────────────────────────────────────────────────────
let uname = "", mode = "", action = "", roomId = "", maxMem = 2;
let socket;
let keyPair = null;      // { publicKey, privateKey } from provider
let peerKeys = {};       // peerName → CryptoKey (pairwise, one per peer)
let peerFingerprints = {}; // peerName → short authentication string
let peerColors = {}, colorIdx = 0;
let isHost = false, curStep = 0, ctx2;
let socketInited = false;
let pendingTimerInterval = null;
let typingTimer = null, isTyping = false;

// ── INPUT SANITIZATION ─────────────────────────────────────────
function sanitizeName(s) {
  return String(s).replace(/[^a-zA-Z0-9\-_]/g, "").slice(0, 20);
}
function sanitizeRoomId(s) {
  return String(s).toLowerCase().replace(/[^a-z0-9\-_]/g, "").slice(0, 24);
}
function hasPeers() { return Object.keys(peerKeys).length > 0; }


// ── SCREEN NAV ─────────────────────────────────────────────────
function showScreen(id) {
  document.querySelectorAll(".screen").forEach(s => s.classList.remove("active"));
  const el = document.getElementById(id);
  if (el) el.classList.add("active");
}

function goMode() {
  const raw = document.getElementById("inp-name").value.trim();
  uname = sanitizeName(raw);
  if (!uname) { showNotice("e-name","err","Please enter a valid name (letters, numbers, hyphens)."); return; }
  if (uname !== raw) {
    document.getElementById("inp-name").value = uname;
    showNotice("e-name","info",`Name sanitized to: "${uname}"`);
    return;
  }
  hideNotice("e-name");
  showScreen("s-mode");
}
function goName() { showScreen("s-auth"); }

// ── MODE / ACTION ──────────────────────────────────────────────
function pickMode(m) {
  mode = m; action = "";
  document.getElementById("t-direct").classList.toggle("sel", m==="direct");
  document.getElementById("t-group").classList.toggle("sel", m==="group");
  document.getElementById("action-tiles").style.display = "grid";
  ["t-create","t-join"].forEach(id => document.getElementById(id).classList.remove("sel","blue"));
  document.getElementById("dyn-fields").style.display = "none";
  document.getElementById("dyn-fields").innerHTML = "";
  document.getElementById("btn-go").disabled = true;
  hideNotice("e-mode");
}

function pickAction(a) {
  action = a;
  const isGroup = mode === "group";
  ["t-create","t-join"].forEach(id => document.getElementById(id).classList.remove("sel","blue"));
  document.getElementById(`t-${a}`).classList.add("sel");
  if (isGroup) document.getElementById(`t-${a}`).classList.add("blue");

  const df = document.getElementById("dyn-fields");
  df.style.display = "flex"; df.innerHTML = "";

  if (a === "create") {
    df.innerHTML = `
      <div class="fl">
        <div class="lbl">Room Name</div>
        <input type="text" id="inp-rid" placeholder="e.g. alpha-7, my-room…" maxlength="24"/>
        <div class="notice info show">Active room names are blocked. Empty rooms are recycled.</div>
      </div>
      ${isGroup ? `<div class="fl"><div class="lbl">Max Members (2–10)</div><input type="number" id="inp-max" min="2" max="10" value="4"/></div>` : ""}`;
  } else {
    df.innerHTML = `
      <div class="fl">
        <div class="lbl">Room Code</div>
        <div style="display:flex;gap:8px;">
          <input type="text" id="inp-rid" placeholder="Enter room code…" maxlength="24" style="flex:1;"/>
          <button class="btn btn-ghost" id="btn-check-room" style="flex:0;padding:10px 14px;font-size:.65rem;">CHECK</button>
        </div>
        <div class="notice" id="room-check-msg" style="margin-top:4px;"></div>
      </div>`;
    document.getElementById("btn-check-room")?.addEventListener("click", checkRoom);
  }
  document.getElementById("btn-go").disabled = (a === "join");
  if (a === "create") document.getElementById("btn-go").disabled = false;

  setTimeout(() => document.getElementById("inp-rid")?.focus(), 50);
}

function checkRoom() {
  const rid = sanitizeRoomId(document.getElementById("inp-rid")?.value || "");
  if (!rid) return;
  initSocket();
  socket.emit("check_room", { roomId: rid });
  socket.once("room_check_result", ({ ok, reason, hostName, currentMembers, maxMembers: mx }) => {
    const el = document.getElementById("room-check-msg");
    if (!el) return;
    if (ok) {
      el.className = "notice ok show";
      el.textContent = `Room found — host: ${hostName}  ·  ${currentMembers}/${mx} members`;
      document.getElementById("btn-go").disabled = false;
    } else {
      el.className = "notice err show";
      el.textContent = reason;
      document.getElementById("btn-go").disabled = true;
    }
  });
}

document.addEventListener("keydown", e => {
  if (e.key === "Enter" && document.getElementById("inp-rid") === document.activeElement) {
    if (action === "join") checkRoom(); else if (action === "create") goConnect();
  }
});

// ── CONNECT ────────────────────────────────────────────────────
async function goConnect() {
  hideNotice("e-mode");
  const ridInp = document.getElementById("inp-rid");
  if (!ridInp || !ridInp.value.trim()) { showNotice("e-mode","err","Please enter a room name."); return; }

  roomId = sanitizeRoomId(ridInp.value);
  if (!roomId) { showNotice("e-mode","err","Room name can only contain letters, numbers, hyphens."); return; }

  maxMem = mode === "group" && action === "create"
    ? Math.min(Math.max(parseInt(document.getElementById("inp-max")?.value) || 4, 2), 10)
    : 2;

  initSocket();

  // Generate a fresh key pair for this session (PFS)
  try {
    keyPair = await CryptoRegistry.provider.generateKeyPair();
  } catch (err) {
    showNotice("e-mode", "err", `Could not generate keys: ${err.message}`);
    return;
  }

  if (action === "create") {
    socket.emit("create_room", { roomId, username: uname, maxMembers: maxMem, type: mode });
  } else {
    showScreen("s-pending");
    document.getElementById("screens").style.display = "flex";
    document.getElementById("pending-msg").textContent = `Request sent to "${roomId}". Waiting for host…`;
    startPendingTimeout();
    socket.emit("request_join", { roomId, username: uname });
  }
}

// ── TIMEOUT + CANCEL ───────────────────────────────────────────
const TIMEOUT_SEC = 30;

function startPendingTimeout() {
  let remaining = TIMEOUT_SEC;
  document.getElementById("timeout-count").textContent = `${remaining}s`;
  document.getElementById("timeout-bar").style.width = "100%";

  pendingTimerInterval = setInterval(() => {
    remaining--;
    const pct = (remaining / TIMEOUT_SEC) * 100;
    document.getElementById("timeout-count").textContent = `${remaining}s`;
    document.getElementById("timeout-bar").style.width = `${pct}%`;
    if (remaining <= 0) { clearPendingTimer(); onRequestTimeout(); }
  }, 1000);
}

function clearPendingTimer() {
  if (pendingTimerInterval) { clearInterval(pendingTimerInterval); pendingTimerInterval = null; }
}

function onRequestTimeout() {
  socket.emit("cancel_request", { roomId, username: uname });
  showNotice("e-pending","err","Request timed out. The host didn't respond in time.");
  document.getElementById("pending-msg").textContent = "Request expired.";
  document.querySelector("#s-pending .btn-r").textContent = "TRY AGAIN";
  document.querySelector("#s-pending .btn-r").onclick = () => location.reload();
}

function cancelRequest() {
  clearPendingTimer();
  socket.emit("cancel_request", { roomId, username: uname });
  showScreen("s-mode");
  document.getElementById("screens").style.display = "flex";
}

// ── SOCKET INIT ────────────────────────────────────────────────
function initSocket() {
  if (socketInited) return;
  socketInited = true;

  socket = io({ auth: { token: authToken || "" }, reconnection: true, reconnectionDelay: 1000, reconnectionAttempts: 10 });

  socket.on("connect", () => {
    setConn(true);
    console.log("[Socket] Connected:", socket.id);
  });

  socket.on("connect_error", (err) => {
    setConn(false);
    console.error("[Socket] Error:", err.message);
    if (err.message === "Authentication required" || err.message === "Invalid token") {
      localStorage.removeItem("dh_token");
      location.reload();
    }
  });

  socket.on("disconnect", (reason) => {
    setConn(false);
    setKey(false);
    disableChat();
    peerKeys = {};
    peerFingerprints = {};
    updateFingerprint(null);
    if (reason === "io server disconnect") return; // server ended the session
    if (document.getElementById("main").style.display !== "none") {
      addSys(`⚠️ Disconnected (${reason}). Reconnecting…`);
    }
  });

  // NOTE: reconnect / reconnect_failed are Manager events, not Socket events.
  socket.io.on("reconnect", async (attempt) => {
    setConn(true);
    addSys(`✓ Reconnected after ${attempt} attempt(s). Rebuilding the secure session…`);

    // Generate the new key pair BEFORE rejoining, so any peer_key the
    // server sends in response is computed against the new private key.
    keyPair = await CryptoRegistry.provider.generateKeyPair();
    peerKeys = {};
    peerFingerprints = {};
    setKey(false);
    disableChat();
    updateFingerprint(null);

    if (roomId) socket.emit("rejoin_room", { roomId });
  });

  socket.io.on("reconnect_failed", () => {
    addSys("✗ Could not reconnect. Please refresh the page.");
  });

  socket.on("rejoined", (data) => {
    isHost = Boolean(data.isHost);
    document.getElementById("host-lbl").style.display = isHost ? "inline" : "none";
    document.getElementById("approval-panel").classList.toggle("show", isHost);
    updateCount(data.currentMembers, data.maxMembers);

    // Rebuild the member list from the server's authoritative state
    document.getElementById("chips").innerHTML = "";
    (data.memberNames || [uname]).forEach((n) => addChip(n, n === uname));

    socket.emit("public_key", keyPair.publicKey);
    addSys("🔑 New session keys generated after reconnect. Verify the fingerprint again.");
  });

  socket.on("rejoin_failed", (reason) => {
    addSys(`⚠️ ${reason}`);
    disableChat();
    setKey(false);
    setTimeout(() => location.reload(), 2500);
  });

  socket.on("session_replaced", () => {
    addSys("⚠️ This session was opened in another tab. This tab is now disconnected.");
    disableChat();
    setKey(false);
    socket.disconnect();
  });

  socket.on("error_notice", (msg) => addSys(`⚠️ ${msg}`));

  // ── Room events ──
  socket.on("room_created", (data) => enterChat({ ...data, isHost: true }));
  socket.on("request_approved", (data) => { clearPendingTimer(); enterChat({ ...data, isHost: false }); });

  socket.on("request_rejected", ({ reason }) => {
    clearPendingTimer();
    showNotice("e-pending","err", reason || "Your request was rejected.");
    document.getElementById("pending-msg").textContent = "Entry denied.";
    document.querySelector("#s-pending .btn-r").textContent = "TRY AGAIN";
    document.querySelector("#s-pending .btn-r").onclick = () => location.reload();
  });

  socket.on("create_error", (msg) => {
    showScreen("s-mode");
    document.getElementById("screens").style.display = "flex";
    showNotice("e-mode","err", msg);
  });

  socket.on("join_error", (msg) => {
    clearPendingTimer();
    showNotice("e-pending","err", msg);
    document.getElementById("pending-msg").textContent = "Could not join.";
  });

  socket.on("peer_joined", ({ username, currentMembers, maxMembers: mx }) => {
    addChip(username, false);
    updateCount(currentMembers, mx);
    addSys(`${username} joined the room`);
    socket.emit("public_key", keyPair.publicKey);
  });

  socket.on("peer_key", async ({ key: pkStr, username: pName }) => {
    try {
      stepOn(5); document.getElementById("v5").textContent = `${pName}: key received`;
      stepOn(6);
      const secret = await CryptoRegistry.provider.computeSecret(pkStr, keyPair.privateKey);
      document.getElementById("v6").textContent = "shared secret computed locally ✓";
      stepOn(7);
      const derived = await CryptoRegistry.provider.deriveAESKey(secret);
      peerKeys[pName] = derived;

      // Short Authentication String — both users see the same value.
      // Compare it out loud to detect a server substituting public keys.
      const sas = await CryptoRegistry.provider.sessionFingerprint(keyPair.publicKey, pkStr);
      peerFingerprints[pName] = sas;
      updateFingerprint(pName, sas);

      document.getElementById("v7").textContent = `${meta.kdf} → AES-GCM [${Object.keys(peerKeys).length} peer(s)] ✓`;
      setKey(true);
      enableChat();
      addSys(`🔐 Secure channel ready with ${pName}`);
      addSys(`🔑 Verify with ${pName}: ${sas}`);
      flashCanvas();
      document.getElementById("wt-peer").style.display = "none";
      document.getElementById("messages").style.display = "flex";
      setTimeout(() => document.getElementById("msg-input").focus(), 100);
    } catch (err) {
      console.error("Key exchange failed", err);
      addSys(`⚠️ Key exchange with ${pName} failed: ${err.message}`);
    }
  });

  socket.on("message", async ({ iv, data, senderName }) => {
    const key = peerKeys[senderName];
    if (!key) {
      addSys(`⚠️ No key for ${senderName} yet — message skipped.`);
      return;
    }
    try {
      const text = await CryptoRegistry.provider.decrypt({ iv, data }, key);
      addMsg("peer", text, senderName);
    } catch {
      addSys("⚠️ Decryption failed — keys may be out of sync. Reconnect to re-exchange keys.");
    }
  });

  socket.on("peer_left", ({ username, currentMembers, maxMembers: mx }) => {
    addSys(`${username} left`);
    markChipOffline(username);
    delete peerKeys[username];
    delete peerFingerprints[username];
    if (currentMembers !== undefined) updateCount(currentMembers, mx);

    const remaining = Object.keys(peerFingerprints);
    if (remaining.length) updateFingerprint(remaining[0], peerFingerprints[remaining[0]]);
    else updateFingerprint(null);

    if (!hasPeers()) { disableChat(); setKey(false); }
  });

  socket.on("host_changed", ({ newHost }) => {
    addSys(`👑 ${newHost} is now the host`);
    if (newHost === uname) {
      isHost = true;
      document.getElementById("host-lbl").style.display = "inline";
      document.getElementById("approval-panel").classList.add("show");
    }
  });

  socket.on("join_request", ({ reqId, username, socketId }) => showJoinRequest(reqId, username, socketId));

  socket.on("request_cancelled", ({ socketId, username }) => {
    document.getElementById(`req-${socketId}`)?.remove();
    updateReqCount();
    addSys(`${username} cancelled their join request`);
  });

  socket.on("room_full", ({ memberNames }) => addSys(`🔒 Room full: ${memberNames.join(", ")}`));

  socket.on("typing", ({ username: tn }) => {
    if (tn !== uname) {
      document.getElementById("typing-indicator").textContent = `${tn} is typing…`;
      clearTimeout(typingTimer);
      typingTimer = setTimeout(() => { document.getElementById("typing-indicator").textContent = ""; }, 2500);
    }
  });

  socket.on("name_taken", () => {
    showNotice("e-pending","err","That name is already taken in this room. Please go back and choose another.");
  });
}

// ── ENTER CHAT ─────────────────────────────────────────────────
function enterChat(data) {
  isHost = data.isHost || false;
  document.getElementById("screens").style.display = "none";
  document.getElementById("main").style.display = "flex";

  const rType = data.type || mode;
  const mMax = data.maxMembers || maxMem;
  const mCur = data.currentMembers || 1;

  mode = rType;
  maxMem = mMax;

  document.getElementById("lbl-room").textContent = data.roomId || roomId;
  document.getElementById("lbl-rtype").textContent = rType;
  document.getElementById("lbl-rtype").className = "rtag " + rType;
  document.getElementById("lbl-mm").textContent = mMax;
  document.getElementById("lbl-mc").textContent = mCur;
  document.getElementById("mm").textContent = mMax;
  document.getElementById("mc").textContent = mCur;

  if (isHost) {
    document.getElementById("host-lbl").style.display = "inline";
    document.getElementById("approval-panel").classList.add("show");
    document.getElementById("wt-msg").textContent = "Room created. Share this code:";
    document.getElementById("wt-code").textContent = data.roomId || roomId;
    document.getElementById("wt-hint").style.display = "block";
  } else {
    document.getElementById("wt-msg").textContent = "Approved! Setting up encryption…";
    document.getElementById("wt-code").style.display = "none";
    document.getElementById("wt-hint").style.display = "none";
  }

  addChip(uname, true);
  if (data.memberNames) data.memberNames.forEach(n => { if (n !== uname) addChip(n, false); });

  updateFingerprint(null);
  initCanvas();
  runDHVisual();
  socket.emit("public_key", keyPair.publicKey);
}

// ── FINGERPRINT UI ─────────────────────────────────────────────
async function updateFingerprint(peerName, sas) {
  const el = document.getElementById("fp-val");
  if (!el) return;
  if (!peerName || !sas) {
    const own = keyPair
      ? await CryptoRegistry.provider.fingerprint(keyPair.publicKey).catch(() => null)
      : null;
    el.textContent = own ? `you: ${own} — waiting for a peer…` : "waiting for a peer…";
    return;
  }
  el.textContent = `${peerName} ↔ you: ${sas}`;
}

// ── DH VISUAL ─────────────────────────────────────────────────
function runDHVisual() {
  curStep = 0;
  stepOn(1); document.getElementById("v1").textContent = meta.keyExchange;
  setTimeout(() => {
    stepOn(2);
    document.getElementById("v2").textContent = "crypto.getRandomValues() → private exponent";
    stepOn(3);
    document.getElementById("v3").textContent = "private key: [in memory only]";
    stepOn(4);
    document.getElementById("v4").textContent = "public key: " + keyPair.publicKey.slice(0, 16) + "…";
  }, 80);
}

function stepOn(n) {
  if (curStep > 0) {
    const p = document.getElementById("st"+curStep);
    if (p) { p.classList.remove("on","blue"); p.classList.add("don"); }
  }
  curStep = n;
  const el = document.getElementById("st"+n);
  if (el) { el.classList.add("on"); if (mode==="group") el.classList.add("blue"); }
  drawCanvas(n);
}

// ── SEND MESSAGE ───────────────────────────────────────────────
// The server never has a key, so in a group we encrypt once per peer
// and address each envelope to that peer. This replaces the old single
// `aesKey` that was overwritten by whichever key arrived last.
async function sendMsg() {
  const targets = Object.keys(peerKeys);
  if (!targets.length) return;

  const inp = document.getElementById("msg-input");
  const txt = inp.value.trim().slice(0, 2000);
  if (!txt) return;

  for (const name of targets) {
    try {
      const enc = await CryptoRegistry.provider.encrypt(txt, peerKeys[name]);
      socket.emit("message", { ...enc, to: name });
    } catch (err) {
      console.error("Encryption failed for", name, err);
    }
  }

  addMsg("me", txt, uname);
  inp.value = "";
  isTyping = false;
}

document.getElementById("msg-input").addEventListener("keydown", e => {
  if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendMsg(); }
});

// Typing indicator
document.getElementById("msg-input").addEventListener("input", () => {
  if (!socket || !roomId) return;
  if (!isTyping) {
    isTyping = true;
    socket.emit("typing", { roomId });
    setTimeout(() => { isTyping = false; }, 2000);
  }
});

// ── HOST APPROVAL ──────────────────────────────────────────────
function showJoinRequest(reqId, username, socketId) {
  const list = document.getElementById("req-list");
  const card = document.createElement("div");
  card.className = "req-card";
  card.id = `req-${socketId}`;

  const name = document.createElement("div");
  name.className = "req-name";
  name.textContent = username;
  const small = document.createElement("small");
  small.textContent = "wants to join";
  name.appendChild(small);

  const btns = document.createElement("div");
  btns.className = "req-btns";

  const accept = document.createElement("button");
  accept.className = "rbtn acc";
  accept.textContent = "✓ Accept";
  accept.addEventListener("click", () => approveReq(reqId, socketId));

  const reject = document.createElement("button");
  reject.className = "rbtn rej";
  reject.textContent = "✗ Reject";
  reject.addEventListener("click", () => rejectReq(reqId, socketId));

  btns.append(accept, reject);
  card.append(name, btns);
  list.appendChild(card);

  updateReqCount();
  // Flash the panel header so the host notices
  const panel = document.getElementById("approval-panel");
  panel.style.outline = "1px solid var(--y)";
  setTimeout(() => { panel.style.outline = "none"; }, 1200);
}

function approveReq(reqId, socketId) {
  socket.emit("approve_request", { reqId, socketId });
  document.getElementById(`req-${socketId}`)?.remove();
  updateReqCount();
}
function rejectReq(reqId, socketId) {
  socket.emit("reject_request", { reqId, socketId });
  document.getElementById(`req-${socketId}`)?.remove();
  updateReqCount();
}
function updateReqCount() {
  const n = document.getElementById("req-list").children.length;
  document.getElementById("req-count").textContent = n;
}

// ── ROOM CODE COPY ─────────────────────────────────────────────
function copyRoomCode() {
  const code = document.getElementById("wt-code").textContent;
  navigator.clipboard?.writeText(code).then(() => {
    document.getElementById("wt-hint").textContent = "Copied!";
    setTimeout(() => { document.getElementById("wt-hint").textContent = "Click to copy room code"; }, 1500);
  });
}

// ── UI HELPERS ─────────────────────────────────────────────────
function enableChat() {
  document.getElementById("msg-input").disabled = false;
  document.getElementById("send-btn").disabled = false;
}
function disableChat() {
  document.getElementById("msg-input").disabled = true;
  document.getElementById("send-btn").disabled = true;
}
function addMsg(who, text, name) {
  const w = document.getElementById("messages");
  const d = document.createElement("div");
  const cc = who === "me" ? "" : getPeerColor(name);
  d.className = `msg ${who} ${cc}`.trim();

  if (mode === "group") {
    const n = document.createElement("div");
    n.className = "mname";
    n.textContent = name;
    d.appendChild(n);
  }

  const bubble = document.createElement("div");
  bubble.className = "bubble";
  bubble.textContent = text;
  d.appendChild(bubble);

  const t = document.createElement("div");
  t.className = "mtime";
  t.textContent = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  d.appendChild(t);

  w.appendChild(d);
  w.scrollTop = w.scrollHeight;
}
function addSys(txt) {
  const w = document.getElementById("messages");
  if (w.style.display === "none") w.style.display = "flex";
  const d = document.createElement("div");
  d.className = "sysmsg";
  d.textContent = txt;
  w.appendChild(d);
  w.scrollTop = w.scrollHeight;
}
function getPeerColor(n) {
  if (!peerColors[n]) { colorIdx = (colorIdx % 3) + 1; peerColors[n] = `c${colorIdx}`; }
  return peerColors[n];
}
function addChip(name, isMe) {
  const existing = document.querySelector(`.chip[data-n="${CSS.escape(name)}"]`);
  if (existing) {
    existing.classList.add(isMe ? "me" : "live");
    const dot = existing.querySelector(".cdot");
    if (dot) dot.style.background = "";
    return;
  }
  const c = document.createElement("div");
  c.className = `chip ${isMe ? "me" : "live"}`;
  c.dataset.n = name;

  const dot = document.createElement("span");
  dot.className = "cdot";
  c.appendChild(dot);
  c.appendChild(document.createTextNode(name + (isMe ? " (you)" : "")));

  document.getElementById("chips").appendChild(c);
}
function markChipOffline(name) {
  const c = document.querySelector(`.chip[data-n="${CSS.escape(name)}"]`);
  if (c) { c.classList.remove("live"); c.querySelector(".cdot").style.background = "var(--dim)"; }
}
function updateCount(cur, max) {
  document.getElementById("mc").textContent = cur;
  document.getElementById("mm").textContent = max;
  document.getElementById("lbl-mc").textContent = cur;
  document.getElementById("lbl-mm").textContent = max;
}
function setConn(on) {
  document.getElementById("cdot").className = "dot"+(on?" on":"");
  document.getElementById("clbl").textContent = on?"connected":"offline";
}
function setKey(on) {
  document.getElementById("kdot").className = "dot"+(on?" key":"");
  document.getElementById("klbl").textContent = on?"E2E active":"no key";
}
function showNotice(id, type, msg) { const e=document.getElementById(id); e.className=`notice ${type} show`; e.textContent=msg; }
function hideNotice(id) { document.getElementById(id).classList.remove("show"); }
function toggleDHPanel() { document.getElementById("dh-panel").classList.toggle("mob-open"); }

// ── CANVAS ─────────────────────────────────────────────────────
function initCanvas() { ctx2 = document.getElementById("dhc").getContext("2d"); drawCanvas(0); }

function drawCanvas(step) {
  if (!ctx2) return;
  const W=264, H=180;
  ctx2.clearRect(0,0,W,H); ctx2.fillStyle="#07080d"; ctx2.fillRect(0,0,W,H);
  ctx2.strokeStyle="rgba(30,32,48,.6)"; ctx2.lineWidth=1;
  for(let x=0;x<W;x+=26){ctx2.beginPath();ctx2.moveTo(x,0);ctx2.lineTo(x,H);ctx2.stroke();}
  for(let y=0;y<H;y+=18){ctx2.beginPath();ctx2.moveTo(0,y);ctx2.lineTo(W,y);ctx2.stroke();}
  if(mode==="group"){
    const you=[42,90],srv=[132,36],p1=[222,55],p2=[222,125];
    cnode(you[0],you[1],"#00f5a0","YOU",step>=3);
    cnode(srv[0],srv[1],"#4a5070","SRV",true);
    cnode(p1[0],p1[1],"#00d4ff","P1",step>=5);
    cnode(p2[0],p2[1],"#ffd166","P2",step>=5);
    if(step>=4){carrow(you[0],you[1],srv[0],srv[1],"#00f5a0");carrow(srv[0],srv[1],p1[0],p1[1],"#00d4ff");carrow(srv[0],srv[1],p2[0],p2[1],"#ffd166");}
    if(step>=6){ctx2.strokeStyle="#ff6b6b";ctx2.lineWidth=1.5;ctx2.setLineDash([5,4]);ctx2.beginPath();ctx2.moveTo(you[0]+18,you[1]+8);ctx2.quadraticCurveTo(132,165,p1[0]-18,p1[1]+8);ctx2.stroke();ctx2.beginPath();ctx2.moveTo(you[0]+18,you[1]+8);ctx2.quadraticCurveTo(132,165,p2[0]-18,p2[1]+5);ctx2.stroke();ctx2.setLineDash([]);ctx2.fillStyle="#ff6b6b";ctx2.font="7px JetBrains Mono";ctx2.textAlign="center";ctx2.fillText("shared secrets (local)",132,172);}
    if(step>=7){ctx2.fillStyle="#00f5a0";ctx2.font="bold 9px JetBrains Mono";ctx2.textAlign="center";ctx2.fillText("AES-GCM READY",132,148);}
  } else {
    const you=[46,90],srv=[132,38],peer=[218,90];
    cnode(you[0],you[1],"#00f5a0","YOU",step>=3);
    cnode(srv[0],srv[1],"#4a5070","SRV",true);
    cnode(peer[0],peer[1],"#00d4ff","PEER",step>=5);
    if(step>=4){carrow(you[0],you[1],srv[0],srv[1],"#00f5a0");carrow(srv[0],srv[1],peer[0],peer[1],"#00d4ff");}
    if(step>=6){ctx2.strokeStyle="#ff6b6b";ctx2.lineWidth=1.5;ctx2.setLineDash([5,4]);ctx2.beginPath();ctx2.moveTo(you[0]+18,you[1]+14);ctx2.quadraticCurveTo(132,160,peer[0]-18,peer[1]+14);ctx2.stroke();ctx2.setLineDash([]);ctx2.fillStyle="#ff6b6b";ctx2.font="7px JetBrains Mono";ctx2.textAlign="center";ctx2.fillText("shared secret (never sent)",132,172);}
    if(step>=7){ctx2.fillStyle="#00f5a0";ctx2.font="bold 9px JetBrains Mono";ctx2.textAlign="center";ctx2.fillText("AES-GCM READY ✓",132,148);}
  }
}
function cnode(x,y,color,lbl,active){ctx2.beginPath();ctx2.arc(x,y,18,0,Math.PI*2);ctx2.fillStyle=active?color+"22":"#0f1018";ctx2.fill();ctx2.strokeStyle=active?color:"#1e2030";ctx2.lineWidth=2;ctx2.stroke();ctx2.fillStyle=active?color:"#4a5070";ctx2.font="bold 8px JetBrains Mono";ctx2.textAlign="center";ctx2.textBaseline="middle";ctx2.fillText(lbl,x,y);}
function carrow(x1,y1,x2,y2,color){ctx2.strokeStyle=color;ctx2.lineWidth=1.2;ctx2.setLineDash([4,3]);ctx2.beginPath();ctx2.moveTo(x1,y1);ctx2.lineTo(x2,y2);ctx2.stroke();ctx2.setLineDash([]);}
function flashCanvas(){let a=0;const f=()=>{if(!ctx2)return;a+=0.07;ctx2.fillStyle=`rgba(0,245,160,${Math.sin(a)*.07})`;ctx2.fillRect(0,0,264,180);if(a<Math.PI)requestAnimationFrame(f);else drawCanvas(7);};f();}

// ═══════════════════════════════════════════════════════
//  AUTH SYSTEM
// ═══════════════════════════════════════════════════════
let authToken = localStorage.getItem("dh_token") || "";
let authMode = "login";

function switchAuth(m) {
  authMode = m;
  document.getElementById("tab-login").classList.toggle("active", m === "login");
  document.getElementById("tab-register").classList.toggle("active", m === "register");
  document.getElementById("auth-btn").textContent = m.toUpperCase();
  hideNotice("e-auth");
}

function renderUserPill(name) {
  const wrap = document.getElementById("user-pill-wrap");
  wrap.innerHTML = "";
  if (!name) return;
  const pill = document.createElement("span");
  pill.className = "user-pill";
  pill.title = "Logout";
  pill.textContent = `👤 ${name} ✕`;
  pill.addEventListener("click", logout);
  wrap.appendChild(pill);
}

async function doAuth() {
  const username = sanitizeName(document.getElementById("auth-name").value.trim());
  const password = document.getElementById("auth-pass").value;

  if (!username) { showNotice("e-auth", "err", "Enter a username."); return; }
  if (authMode === "register" && password.length < 8) {
    showNotice("e-auth", "err", "Password must be at least 8 characters.");
    return;
  }
  if (!password) { showNotice("e-auth", "err", "Enter your password."); return; }

  const btn = document.getElementById("auth-btn");
  btn.disabled = true; btn.textContent = "…";
  try {
    const res = await fetch("/api/auth/" + authMode, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json();
    if (!res.ok) {
      showNotice("e-auth", "err", data.errors?.[0]?.msg || data.error || "Auth failed.");
      return;
    }
    authToken = data.token;
    uname = data.username;
    localStorage.setItem("dh_token", authToken);
    document.getElementById("inp-name").value = uname;
    renderUserPill(uname);
    showScreen("s-mode");
  } catch {
    showNotice("e-auth", "err", "Network error. Check your connection.");
  } finally {
    btn.disabled = false;
    btn.textContent = authMode.toUpperCase();
  }
}

function logout() {
  localStorage.removeItem("dh_token");
  location.reload();
}

// ── EVENT BINDINGS (no inline handlers → strict CSP) ───────────
function on(id, event, handler) {
  document.getElementById(id)?.addEventListener(event, handler);
}

on("dh-toggle-btn", "click", toggleDHPanel);
on("tab-login", "click", () => switchAuth("login"));
on("tab-register", "click", () => switchAuth("register"));
on("auth-btn", "click", doAuth);
on("btn-continue", "click", goMode);
on("btn-back", "click", goName);
on("btn-go", "click", goConnect);
on("btn-cancel-request", "click", cancelRequest);
on("wt-code", "click", copyRoomCode);
on("send-btn", "click", sendMsg);
on("t-direct", "click", () => pickMode("direct"));
on("t-group", "click", () => pickMode("group"));
on("t-create", "click", () => pickAction("create"));
on("t-join", "click", () => pickAction("join"));

document.getElementById("inp-name").addEventListener("keydown", e => { if (e.key === "Enter") goMode(); });
document.getElementById("auth-pass").addEventListener("keydown", e => { if (e.key === "Enter") doAuth(); });
document.getElementById("auth-name").addEventListener("keydown", e => { if (e.key === "Enter") document.getElementById("auth-pass").focus(); });

// Auto-login on page load if a token exists
(async function autoLogin() {
  if (!authToken) return;
  try {
    const res = await fetch("/api/auth/me", { headers: { Authorization: "Bearer " + authToken } });
    if (!res.ok) { localStorage.removeItem("dh_token"); authToken = ""; return; }
    const data = await res.json();
    uname = data.username;
    document.getElementById("inp-name").value = uname;
    renderUserPill(uname);
    showScreen("s-mode");
  } catch { /* stay on the auth screen */ }
})();
