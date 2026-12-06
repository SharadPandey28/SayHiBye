// ─────────────────────────────────────────────────────────────
//  SHARED SANITIZERS
//  Usernames and room IDs are whitelisted at the edge and again
//  before every socket operation.
// ─────────────────────────────────────────────────────────────

export function sanitizeRoom(value) {
  return String(value || "")
    .toLowerCase()
    .replace(/[^a-z0-9\-_]/g, "")
    .slice(0, 24);
}

export function sanitizeName(value) {
  return String(value || "")
    .replace(/[^a-zA-Z0-9\-_]/g, "")
    .slice(0, 20);
}
