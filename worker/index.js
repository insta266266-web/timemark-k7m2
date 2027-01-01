const DEFAULT_ADDRESS = "Von-der-Tann-Straße 31, 90439 Nürnberg";
const VALID_MODES = new Set(["locked", "once", "unlimited"]);

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "*";
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
}

function json(request, data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...corsHeaders(request),
    },
  });
}

function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomHex(bytes = 24) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return toHex(arr);
}

function randomCode(len = 6) {
  const chars = "abcdefghjkmnpqrstuvwxyz23456789";
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  let out = "";
  for (let i = 0; i < len; i++) out += chars[arr[i] % chars.length];
  return out;
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function hashPassword(password, salt) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: enc.encode(salt),
      iterations: 100000,
      hash: "SHA-256",
    },
    key,
    256
  );
  return toHex(bits);
}

export class AccessStore {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.sql = state.storage.sql;
    this.initSchema();
  }

  initSchema() {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS links (
        code TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        address TEXT NOT NULL,
        mode TEXT NOT NULL DEFAULT 'locked',
        bind_device INTEGER NOT NULL DEFAULT 0,
        device_id TEXT,
        edit_count INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        last_seen_at INTEGER
      );
    `);
  }

  getMeta(key) {
    const rows = this.sql.exec("SELECT value FROM meta WHERE key = ?", key).toArray();
    return rows.length ? rows[0].value : null;
  }

  setMeta(key, value) {
    this.sql.exec(
      "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      key,
      String(value)
    );
  }

  getDefaultAddress() {
    return this.getMeta("default_address") || DEFAULT_ADDRESS;
  }

  isAdminInitialized() {
    return Boolean((this.env && this.env.ADMIN_SECRET) || this.getMeta("admin_hash"));
  }

  async verifyAdminPassword(password) {
    if (!password || typeof password !== "string") return false;
    if (this.env && this.env.ADMIN_SECRET) {
      return safeEqual(password, this.env.ADMIN_SECRET);
    }
    const salt = this.getMeta("admin_salt");
    const hash = this.getMeta("admin_hash");
    if (!salt || !hash) return false;
    const computed = await hashPassword(password, salt);
    return safeEqual(computed, hash);
  }

  checkAuth(request) {
    const auth = request.headers.get("Authorization") || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (!token) return false;
    const stored = this.getMeta("admin_token");
    return Boolean(stored && safeEqual(token, stored));
  }

  formatRow(r) {
    return {
      code: r.code,
      name: r.name,
      address: r.address,
      mode: r.mode,
      bindDevice: Boolean(r.bind_device),
      hasDevice: Boolean(r.device_id),
      editCount: r.edit_count || 0,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
      lastSeenAt: r.last_seen_at || null,
    };
  }

  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    try {
      // Health check
      if (request.method === "GET" && (path === "/" || path === "/health")) {
        return json(request, { ok: true, service: "timemark-k7m2-api" });
      }

      // Public / Personalized link check
      if (request.method === "GET" && path === "/api/access") {
        const code = (url.searchParams.get("k") || "").trim().toLowerCase();
        const deviceId = (url.searchParams.get("d") || "").trim().slice(0, 80);
        const defAddr = this.getDefaultAddress();

        if (!code) {
          return json(request, {
            ok: true,
            public: true,
            name: "",
            mode: "locked",
            address: defAddr,
          });
        }

        const rows = this.sql.exec("SELECT * FROM links WHERE code = ?", code).toArray();
        if (!rows.length) {
          return json(
            request,
            {
              ok: false,
              error: "invalid_key",
              name: "",
              mode: "locked",
              address: defAddr,
            },
            404
          );
        }

        const row = rows[0];
        const now = Date.now();

        if (row.bind_device) {
          if (!row.device_id && deviceId) {
            this.sql.exec(
              "UPDATE links SET device_id = ?, last_seen_at = ? WHERE code = ?",
              deviceId,
              now,
              code
            );
            row.device_id = deviceId;
          } else if (row.device_id && deviceId && row.device_id !== deviceId) {
            return json(
              request,
              {
                ok: false,
                error: "device_mismatch",
                name: row.name,
                mode: "locked",
                address: row.address,
              },
              403
            );
          } else {
            this.sql.exec("UPDATE links SET last_seen_at = ? WHERE code = ?", now, code);
          }
        } else {
          this.sql.exec("UPDATE links SET last_seen_at = ? WHERE code = ?", now, code);
        }

        return json(request, {
          ok: true,
          code: row.code,
          name: row.name,
          address: row.address,
          mode: row.mode,
          editCount: row.edit_count || 0,
        });
      }

      // User saves address (allowed in 'once' or 'unlimited' mode)
      if (request.method === "POST" && path === "/api/save-address") {
        const body = await request.json().catch(() => ({}));
        const code = String(body.key || "").trim().toLowerCase();
        const address = String(body.address || "").trim().slice(0, 200);
        const deviceId = String(body.deviceId || "").trim().slice(0, 80);

        if (!code || !address) {
          return json(request, { ok: false, error: "missing_fields" }, 400);
        }

        const rows = this.sql.exec("SELECT * FROM links WHERE code = ?", code).toArray();
        if (!rows.length) {
          return json(request, { ok: false, error: "invalid_key" }, 404);
        }

        const row = rows[0];
        if (row.bind_device && row.device_id && deviceId && row.device_id !== deviceId) {
          return json(request, { ok: false, error: "device_mismatch", mode: "locked" }, 403);
        }

        if (row.mode === "locked") {
          return json(
            request,
            { ok: false, error: "locked", mode: "locked", address: row.address },
            403
          );
        }

        const nextMode = row.mode === "once" ? "locked" : "unlimited";
        const nextCount = (row.edit_count || 0) + 1;
        const now = Date.now();

        this.sql.exec(
          "UPDATE links SET address = ?, mode = ?, edit_count = ?, updated_at = ?, last_seen_at = ? WHERE code = ?",
          address,
          nextMode,
          nextCount,
          now,
          now,
          code
        );

        return json(request, {
          ok: true,
          code,
          name: row.name,
          address,
          mode: nextMode,
          editCount: nextCount,
        });
      }

      // Admin status
      if (request.method === "GET" && path === "/api/admin/status") {
        return json(request, {
          ok: true,
          initialized: this.isAdminInitialized(),
          envManaged: Boolean(this.env && this.env.ADMIN_SECRET),
        });
      }

      // Admin first-time password setup
      if (request.method === "POST" && path === "/api/admin/setup") {
        if (this.isAdminInitialized()) {
          return json(request, { ok: false, error: "already_initialized" }, 409);
        }
        const body = await request.json().catch(() => ({}));
        const password = String(body.password || "").trim();
        if (password.length < 4) {
          return json(request, { ok: false, error: "password_too_short" }, 400);
        }
        const salt = randomHex(16);
        const hash = await hashPassword(password, salt);
        const token = randomHex(32);
        this.setMeta("admin_salt", salt);
        this.setMeta("admin_hash", hash);
        this.setMeta("admin_token", token);
        return json(request, { ok: true, token });
      }

      // Admin login
      if (request.method === "POST" && path === "/api/admin/login") {
        if (!this.isAdminInitialized()) {
          return json(request, { ok: false, error: "not_initialized" }, 400);
        }
        const body = await request.json().catch(() => ({}));
        const password = String(body.password || "").trim();
        const valid = await this.verifyAdminPassword(password);
        if (!valid) {
          return json(request, { ok: false, error: "invalid_password" }, 401);
        }
        let token = this.getMeta("admin_token");
        if (!token) {
          token = randomHex(32);
          this.setMeta("admin_token", token);
        }
        return json(request, { ok: true, token });
      }

      // Protected admin routes
      if (path.startsWith("/api/admin/")) {
        if (!this.checkAuth(request)) {
          return json(request, { ok: false, error: "unauthorized" }, 401);
        }

        // List all links + default address
        if (request.method === "GET" && path === "/api/admin/links") {
          const rows = this.sql
            .exec("SELECT * FROM links ORDER BY created_at DESC")
            .toArray();
          return json(request, {
            ok: true,
            defaultAddress: this.getDefaultAddress(),
            links: rows.map((r) => this.formatRow(r)),
          });
        }

        // Create new link
        if (request.method === "POST" && path === "/api/admin/links") {
          const body = await request.json().catch(() => ({}));
          const name = String(body.name || "").trim().slice(0, 60);
          const address = String(body.address || this.getDefaultAddress()).trim().slice(0, 200);
          const mode = VALID_MODES.has(body.mode) ? body.mode : "locked";
          const bindDevice = body.bindDevice ? 1 : 0;

          if (!name) {
            return json(request, { ok: false, error: "name_required" }, 400);
          }

          let code = String(body.code || "")
            .trim()
            .toLowerCase()
            .replace(/[^a-z0-9_-]/g, "")
            .slice(0, 24);
          if (!code) {
            for (let i = 0; i < 10; i++) {
              const candidate = randomCode(6);
              const exists = this.sql
                .exec("SELECT 1 FROM links WHERE code = ?", candidate)
                .toArray();
              if (!exists.length) {
                code = candidate;
                break;
              }
            }
          } else {
            const exists = this.sql.exec("SELECT 1 FROM links WHERE code = ?", code).toArray();
            if (exists.length) {
              return json(request, { ok: false, error: "code_exists" }, 409);
            }
          }

          const now = Date.now();
          this.sql.exec(
            "INSERT INTO links (code, name, address, mode, bind_device, device_id, edit_count, created_at, updated_at) VALUES (?, ?, ?, ?, ?, NULL, 0, ?, ?)",
            code,
            name,
            address,
            mode,
            bindDevice,
            now,
            now
          );
          const row = this.sql.exec("SELECT * FROM links WHERE code = ?", code).toArray()[0];
          return json(request, { ok: true, link: this.formatRow(row) }, 201);
        }

        // Update link
        if (request.method === "PATCH" && path.startsWith("/api/admin/links/")) {
          const code = decodeURIComponent(path.slice("/api/admin/links/".length)).toLowerCase();
          const rows = this.sql.exec("SELECT * FROM links WHERE code = ?", code).toArray();
          if (!rows.length) {
            return json(request, { ok: false, error: "not_found" }, 404);
          }
          const cur = rows[0];
          const body = await request.json().catch(() => ({}));
          const name =
            body.name !== undefined ? String(body.name).trim().slice(0, 60) || cur.name : cur.name;
          const address =
            body.address !== undefined
              ? String(body.address).trim().slice(0, 200) || cur.address
              : cur.address;
          const mode =
            body.mode !== undefined && VALID_MODES.has(body.mode) ? body.mode : cur.mode;
          const bindDevice =
            body.bindDevice !== undefined ? (body.bindDevice ? 1 : 0) : cur.bind_device;
          const deviceId = body.resetDevice || !bindDevice ? null : cur.device_id;
          const now = Date.now();

          this.sql.exec(
            "UPDATE links SET name = ?, address = ?, mode = ?, bind_device = ?, device_id = ?, updated_at = ? WHERE code = ?",
            name,
            address,
            mode,
            bindDevice,
            deviceId,
            now,
            code
          );
          const updated = this.sql.exec("SELECT * FROM links WHERE code = ?", code).toArray()[0];
          return json(request, { ok: true, link: this.formatRow(updated) });
        }

        // Delete link
        if (request.method === "DELETE" && path.startsWith("/api/admin/links/")) {
          const code = decodeURIComponent(path.slice("/api/admin/links/".length)).toLowerCase();
          this.sql.exec("DELETE FROM links WHERE code = ?", code);
          return json(request, { ok: true, deleted: code });
        }

        // Update global default address
        if (request.method === "PUT" && path === "/api/admin/default-address") {
          const body = await request.json().catch(() => ({}));
          const address = String(body.address || "").trim().slice(0, 200);
          if (!address) return json(request, { ok: false, error: "address_required" }, 400);
          this.setMeta("default_address", address);
          return json(request, { ok: true, defaultAddress: address });
        }

        // Change admin password
        if (request.method === "POST" && path === "/api/admin/change-password") {
          if (this.env && this.env.ADMIN_SECRET) {
            return json(request, { ok: false, error: "env_managed" }, 400);
          }
          const body = await request.json().catch(() => ({}));
          const ok = await this.verifyAdminPassword(String(body.currentPassword || ""));
          if (!ok) return json(request, { ok: false, error: "invalid_password" }, 401);
          const next = String(body.newPassword || "").trim();
          if (next.length < 4) return json(request, { ok: false, error: "password_too_short" }, 400);
          const salt = randomHex(16);
          const hash = await hashPassword(next, salt);
          const token = randomHex(32);
          this.setMeta("admin_salt", salt);
          this.setMeta("admin_hash", hash);
          this.setMeta("admin_token", token);
          return json(request, { ok: true, token });
        }
      }

      return json(request, { ok: false, error: "not_found" }, 404);
    } catch (err) {
      return json(request, { ok: false, error: "server_error", detail: String(err?.message || err) }, 500);
    }
  }
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }
    const id = env.ACCESS_STORE.idFromName("global");
    const stub = env.ACCESS_STORE.get(id);
    return stub.fetch(request);
  },
};
