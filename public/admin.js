function fmtDuration(startIso) {
  const ms = Date.now() - new Date(startIso).getTime();
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

function fmtUptime(sec) {
  sec = Math.floor(sec);
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m`;
  return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`;
}

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// ── Admin JWT auth ────────────────────────────────────────────
let adminToken = localStorage.getItem("dh_admin_token") || "";

async function adminLogin() {
  const u = document.getElementById("admin-user")?.value.trim();
  const p = document.getElementById("admin-pass")?.value;
  const errEl = document.getElementById("login-err");
  if (!u || !p) {
    errEl.textContent = "Enter a username and password.";
    return;
  }

  const btn = document.getElementById("admin-login-btn");
  btn.disabled = true;
  btn.textContent = "…";

  try {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: u, password: p }),
    });
    const data = await res.json().catch(() => ({}));

    if (!res.ok || data.role !== "admin") {
      errEl.textContent = data.errors?.[0]?.msg || data.error || "Not an admin account.";
      return;
    }

    adminToken = data.token;
    localStorage.setItem("dh_admin_token", adminToken);
    document.getElementById("login-screen").style.display = "none";
    document.getElementById("dashboard").style.display = "block";
    loadHealth();
    loadStats();
  } catch {
    errEl.textContent = "Network error. Try again.";
  } finally {
    btn.disabled = false;
    btn.textContent = "LOGIN →";
  }
}

function logout() {
  localStorage.removeItem("dh_admin_token");
  adminToken = "";
  location.reload();
}

function authHeaders() {
  return { "Content-Type": "application/json", Authorization: `Bearer ${adminToken}` };
}

async function loadHealth() {
  try {
    const res = await fetch("/health");
    const data = await res.json();
    document.getElementById("srv-dot").className = "hc-dot ok";
    document.getElementById("srv-status").textContent = data.status;
    document.getElementById("up-dot").className = "hc-dot ok";
    document.getElementById("srv-uptime").textContent = fmtUptime(data.uptime);
  } catch {
    document.getElementById("srv-dot").className = "hc-dot warn";
    document.getElementById("srv-status").textContent = "unreachable";
  }
}

async function loadStats() {
  document.getElementById("last-refresh").textContent = new Date().toLocaleTimeString();
  if (!adminToken) return;

  try {
    const res = await fetch("/api/admin/stats", { headers: authHeaders() });

    if (res.status === 401 || res.status === 403) {
      localStorage.removeItem("dh_admin_token");
      location.reload();
      return;
    }

    const ct = res.headers.get("content-type") || "";
    if (!ct.includes("application/json")) return;

    const data = await res.json();

    // ── Stat cards ──
    document.getElementById("st-total").textContent = data.totalConnections ?? "—";
    document.getElementById("st-active").textContent = data.activeSessions ?? "—";
    document.getElementById("st-active-rooms").textContent = data.activeRooms ?? "—";
    document.getElementById("st-total-rooms").textContent = data.totalRooms ?? "—";
    document.getElementById("st-msgs").textContent = data.totalMessages ?? "—";

    // ── Badges ──
    const rooms = data.rooms || [];
    const activeRooms = rooms.filter((r) => r.memberCount > 0);
    const idleRooms = rooms.filter((r) => r.memberCount === 0);
    const totalPending = rooms.reduce((s, r) => s + (r.pendingCount || 0), 0);

    document.getElementById("badge-active-rooms").textContent = `${activeRooms.length} active`;
    document.getElementById("badge-idle-rooms").textContent = `${idleRooms.length} idle`;
    document.getElementById("badge-pending").textContent = `${totalPending} pending req`;

    // ── Rooms table ──
    if (rooms.length === 0) {
      document.getElementById("rooms-body").innerHTML = '<div class="empty">No rooms yet.</div>';
    } else {
      const sorted = [...rooms].sort((a, b) => {
        if (b.memberCount !== a.memberCount) return b.memberCount - a.memberCount;
        return new Date(b.lastActivity) - new Date(a.lastActivity);
      });

      const rows = sorted.map((r) => {
        const isActive = r.memberCount > 0;
        const capPct = r.maxMembers > 0 ? Math.round((r.memberCount / r.maxMembers) * 100) : 0;
        const capClass = capPct >= 100 ? "full" : capPct >= 70 ? "warn" : "";
        const lastAct = new Date(r.lastActivity).toLocaleTimeString();
        const memberNames = (r.members || []).map(esc).join(", ") || "—";

        return `
          <tr>
            <td><span class="room-id">${esc(r.id)}</span></td>
            <td>
              <span class="badge ${isActive ? "active" : "idle"}">${isActive ? "ACTIVE" : "IDLE"}</span>
              &nbsp;
              <span class="type-pill ${esc(r.type || "group")}">${esc(r.type || "group")}</span>
            </td>
            <td><span class="host-name">${esc(r.host || "—")}</span></td>
            <td>
              ${r.memberCount}/${r.maxMembers}
              <div class="cap-bar"><div class="cap-fill ${capClass}" style="width:${capPct}%"></div></div>
            </td>
            <td>${r.pendingCount > 0 ? `<span class="badge pending">${r.pendingCount} waiting</span>` : "—"}</td>
            <td>${r.messageCount || 0}</td>
            <td>${fmtDuration(r.startTime)}</td>
            <td style="color:var(--dim);font-size:.6rem;">${lastAct}</td>
            <td class="members-list" style="max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${memberNames}</td>
          </tr>`;
      }).join("");

      document.getElementById("rooms-body").innerHTML = `
        <table>
          <thead>
            <tr>
              <th>Room ID</th>
              <th>Status</th>
              <th>Host</th>
              <th>Members</th>
              <th>Pending</th>
              <th>Messages</th>
              <th>Duration</th>
              <th>Last Activity</th>
              <th>Member Names</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>`;
    }

    // ── Event log ──
    const events = data.recentEvents || [];
    document.getElementById("badge-events").textContent = `${events.length} events`;

    if (events.length === 0) {
      document.getElementById("event-log").innerHTML = '<div class="empty">No events yet.</div>';
    } else {
      document.getElementById("event-log").innerHTML = events.map((e) => {
        const t = new Date(e.time).toLocaleTimeString();
        const evClass = (e.event || "").replace(/[^A-Z_]/g, "");
        return `
          <div class="ev-row">
            <span class="ev-time">${t}</span>
            <span class="ev-event ${evClass}">${esc(e.event)}</span>
            <span class="ev-room">${esc(e.roomId)}</span>
            <span class="ev-detail">${esc(e.detail)}</span>
          </div>`;
      }).join("");
    }
  } catch (err) {
    console.error("Failed to load admin stats:", err);
  }
}

// ── Change password ──────────────────────────────────────────
function openPwModal() {
  document.getElementById("pw-modal").classList.add("show");
  document.getElementById("pw-err").textContent = "";
  document.getElementById("pw-old").value = "";
  document.getElementById("pw-new").value = "";
  document.getElementById("pw-old").focus();
}

function closePwModal() {
  document.getElementById("pw-modal").classList.remove("show");
}

async function savePassword() {
  const oldPassword = document.getElementById("pw-old").value;
  const newPassword = document.getElementById("pw-new").value;
  const errEl = document.getElementById("pw-err");

  if (newPassword.length < 8) {
    errEl.textContent = "New password must be at least 8 characters.";
    return;
  }

  const btn = document.getElementById("pw-save");
  btn.disabled = true;
  try {
    const res = await fetch("/api/auth/change-password", {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify({ oldPassword, newPassword }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      errEl.textContent = data.errors?.[0]?.msg || data.error || "Could not change password.";
      return;
    }
    closePwModal();
    alert("Password updated.");
  } catch {
    errEl.textContent = "Network error. Try again.";
  } finally {
    btn.disabled = false;
  }
}

// ── Event bindings (no inline handlers) ──────────────────────
document.getElementById("admin-login-btn")?.addEventListener("click", adminLogin);
document.getElementById("admin-user")?.addEventListener("keydown", (e) => {
  if (e.key === "Enter") adminLogin();
});
document.getElementById("admin-pass")?.addEventListener("keydown", (e) => {
  if (e.key === "Enter") adminLogin();
});
document.getElementById("refresh-btn")?.addEventListener("click", loadStats);
document.getElementById("logout-btn")?.addEventListener("click", logout);
document.getElementById("change-pass-btn")?.addEventListener("click", openPwModal);
document.getElementById("pw-cancel")?.addEventListener("click", closePwModal);
document.getElementById("pw-save")?.addEventListener("click", savePassword);
document.getElementById("pw-modal")?.addEventListener("click", (e) => {
  if (e.target.id === "pw-modal") closePwModal();
});

// Auto-login if a token is saved
loadHealth();
if (adminToken) {
  fetch("/api/admin/stats", { headers: authHeaders() })
    .then((r) => {
      if (r.ok) {
        document.getElementById("login-screen").style.display = "none";
        document.getElementById("dashboard").style.display = "block";
        loadStats();
      } else {
        localStorage.removeItem("dh_admin_token");
        adminToken = "";
      }
    })
    .catch(() => {});
}

setInterval(() => {
  loadHealth();
  if (adminToken) loadStats();
}, 10_000);
