"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const express = require("express");

const SESSION_COOKIE = "bodega_session";
const SESSION_DURATION_MS = 12 * 60 * 60 * 1000;

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function validateInventoryState(payload) {
  if (!isObject(payload) || !Array.isArray(payload.products) || !Array.isArray(payload.movements)) {
    return "El inventario debe contener listas de productos y movimientos.";
  }
  if (payload.products.length > 20000 || payload.movements.length > 100000) {
    return "El inventario excede el límite de registros.";
  }
  const validProducts = payload.products.every(function (product) {
    if (!isObject(product) || typeof product.id !== "string" || product.id.length > 128 ||
        typeof product.name !== "string" || product.name.length > 200 ||
        typeof product.category !== "string" || product.category.length > 80 ||
        typeof product.location !== "string" || product.location.length > 100 ||
        !(typeof product.presentation === "string" || typeof product.sku === "string") ||
        !Number.isSafeInteger(product.quantity) || product.quantity < 0 ||
        !Number.isSafeInteger(product.minimum) || product.minimum < 0) return false;
    const pieces = product.piecesPerUnit;
    const validPieces = pieces === undefined ||
      (Number.isSafeInteger(pieces) && pieces > 0) ||
      (Array.isArray(pieces) && pieces.length === product.quantity &&
        pieces.every(function (count) { return Number.isSafeInteger(count) && count > 0; }));
    const meters = product.rollMeters;
    const validMeters = meters === undefined ||
      (Array.isArray(meters) && meters.length <= 1000000 &&
        meters.every(function (value) { return Number.isFinite(value) && value >= 0; }));
    return validPieces && validMeters;
  });
  if (!validProducts) return "Uno o más productos tienen datos inválidos.";
  const validMovements = payload.movements.every(function (movement) {
    return isObject(movement) && typeof movement.id === "string" && movement.id.length <= 128 &&
      typeof movement.productId === "string" && movement.productId.length <= 128 &&
      typeof movement.type === "string" && (movement.type === "in" || movement.type === "out") &&
      Number.isSafeInteger(movement.quantity) && movement.quantity >= 0 &&
      typeof movement.date === "string" && Number.isFinite(Date.parse(movement.date));
  });
  if (!validMovements) return "Uno o más movimientos tienen datos inválidos.";
  return null;
}

function createApp(options) {
  const settings = options || {};
  const dataDirectory = settings.dataDirectory || process.env.DATA_DIR || path.join(__dirname, "data");
  fs.mkdirSync(dataDirectory, { recursive: true });
  const database = new Database(path.join(dataDirectory, "inventario.sqlite"));
  database.pragma("journal_mode = WAL");
  database.exec(
    "CREATE TABLE IF NOT EXISTS users (" +
      "id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL" +
    ");" +
    "CREATE TABLE IF NOT EXISTS sessions (" +
      "token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL" +
    ");" +
    "CREATE TABLE IF NOT EXISTS inventory_state (" +
      "id INTEGER PRIMARY KEY CHECK (id = 1), payload TEXT NOT NULL, updated_at INTEGER NOT NULL" +
    ");"
  );
  database.pragma("foreign_keys = ON");
  database.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(Date.now());

  const app = express();
  const loginAttempts = new Map();
  const sessionCookie = function (token, maxAge) {
    const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
    return SESSION_COOKIE + "=" + encodeURIComponent(token) +
      "; HttpOnly; SameSite=Strict; Path=/; Max-Age=" + maxAge + secure;
  };
  const clearSessionCookie = function () {
    const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
    return SESSION_COOKIE + "=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0" + secure;
  };
  const saveState = database.prepare(
    "INSERT INTO inventory_state (id, payload, updated_at) VALUES (1, ?, ?) " +
    "ON CONFLICT(id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at"
  );

  app.disable("x-powered-by");
  app.use(function (request, response, next) {
    response.set("X-Content-Type-Options", "nosniff");
    response.set("X-Frame-Options", "DENY");
    response.set("Referrer-Policy", "no-referrer");
    next();
  });
  app.use(express.json({ limit: "10mb" }));

  function sameOrigin(request, response, next) {
    const origin = request.get("origin");
    if (!origin) return next();
    let originHost;
    try {
      originHost = new URL(origin).host;
    } catch (error) {
      return response.status(403).json({ error: "Origen de solicitud no permitido." });
    }
    if (originHost !== request.get("host")) {
      return response.status(403).json({ error: "Origen de solicitud no permitido." });
    }
    next();
  }

  function readSession(request) {
    const cookieHeader = request.get("cookie") || "";
    const cookie = cookieHeader.split(";").map(function (part) { return part.trim(); })
      .find(function (part) { return part.startsWith(SESSION_COOKIE + "="); });
    if (!cookie) return null;
    let token;
    try {
      token = decodeURIComponent(cookie.slice(SESSION_COOKIE.length + 1));
    } catch (error) {
      return null;
    }
    if (!/^[0-9a-f]{64}$/i.test(token)) return null;
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    const row = database.prepare(
      "SELECT sessions.token_hash, users.username FROM sessions " +
      "JOIN users ON users.id = sessions.user_id WHERE sessions.token_hash = ? AND sessions.expires_at > ?"
    ).get(tokenHash, Date.now());
    return row || null;
  }

  function requireSession(request, response, next) {
    request.session = readSession(request);
    if (!request.session) return response.status(401).json({ error: "Inicia sesión para continuar." });
    next();
  }

  function readStoredState() {
    const row = database.prepare("SELECT payload FROM inventory_state WHERE id = 1").get();
    return row ? { ...JSON.parse(row.payload), hasData: true } : { products: [], movements: [], hasData: false };
  }

  function issueSession(response, userId) {
    const token = crypto.randomBytes(32).toString("hex");
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    const expiresAt = Date.now() + SESSION_DURATION_MS;
    database.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
      .run(tokenHash, userId, expiresAt);
    response.set("Set-Cookie", sessionCookie(token, SESSION_DURATION_MS / 1000));
  }

  app.get("/api/session", function (request, response) {
    const session = readSession(request);
    response.json({
      authenticated: Boolean(session),
      username: session ? session.username : null,
      setupRequired: database.prepare("SELECT COUNT(*) AS count FROM users").get().count === 0
    });
  });

  app.post("/api/setup", sameOrigin, async function (request, response) {
    const username = typeof request.body.username === "string" ? request.body.username.trim().toLowerCase() : "";
    const password = typeof request.body.password === "string" ? request.body.password : "";
    if (!/^[a-z0-9._-]{3,32}$/.test(username)) {
      return response.status(400).json({ error: "El usuario debe tener entre 3 y 32 caracteres: letras, números, punto, guion o guion bajo." });
    }
    if (password.length < 10 || password.length > 128) {
      return response.status(400).json({ error: "La contraseña debe tener entre 10 y 128 caracteres." });
    }
    try {
      const passwordHash = await bcrypt.hash(password, settings.bcryptRounds || 12);
      const createUser = database.transaction(function () {
        if (database.prepare("SELECT COUNT(*) AS count FROM users").get().count !== 0) {
          const error = new Error("La configuración inicial ya fue completada.");
          error.status = 409;
          throw error;
        }
        return database.prepare("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)")
          .run(username, passwordHash, Date.now()).lastInsertRowid;
      });
      const userId = createUser();
      issueSession(response, userId);
      response.status(201).json({ authenticated: true, username: username });
    } catch (error) {
      if (error.status) return response.status(error.status).json({ error: error.message });
      if (error.code === "SQLITE_CONSTRAINT_UNIQUE") {
        return response.status(409).json({ error: "Ese nombre de usuario ya está registrado." });
      }
      throw error;
    }
  });

  app.post("/api/login", sameOrigin, async function (request, response) {
    const address = request.ip || request.socket.remoteAddress || "unknown";
    const attempts = loginAttempts.get(address);
    if (attempts && attempts.blockedUntil > Date.now()) {
      return response.status(429).json({ error: "Demasiados intentos. Espera 15 minutos antes de volver a intentarlo." });
    }
    const username = typeof request.body.username === "string" ? request.body.username.trim().toLowerCase() : "";
    const password = typeof request.body.password === "string" ? request.body.password : "";
    const user = database.prepare("SELECT id, username, password_hash FROM users WHERE username = ?").get(username);
    const validPassword = user && password.length <= 128 && await bcrypt.compare(password, user.password_hash);
    if (!validPassword) {
      const current = loginAttempts.get(address) || { count: 0, blockedUntil: 0 };
      current.count += 1;
      if (current.count >= 8) {
        current.count = 0;
        current.blockedUntil = Date.now() + 15 * 60 * 1000;
      }
      loginAttempts.set(address, current);
      return response.status(401).json({ error: "Usuario o contraseña incorrectos." });
    }
    loginAttempts.delete(address);
    issueSession(response, user.id);
    response.json({ authenticated: true, username: user.username });
  });

  app.post("/api/logout", sameOrigin, requireSession, function (request, response) {
    database.prepare("DELETE FROM sessions WHERE token_hash = ?").run(request.session.token_hash);
    response.set("Set-Cookie", clearSessionCookie());
    response.json({ authenticated: false });
  });

  app.get("/api/state", requireSession, function (request, response) {
    response.json(readStoredState());
  });

  app.put("/api/state", sameOrigin, requireSession, function (request, response) {
    const validationError = validateInventoryState(request.body);
    if (validationError) return response.status(400).json({ error: validationError });
    saveState.run(JSON.stringify(request.body), Date.now());
    response.json({ saved: true });
  });

  app.post("/api/migrate", sameOrigin, requireSession, function (request, response) {
    const validationError = validateInventoryState(request.body);
    if (validationError) return response.status(400).json({ error: validationError });
    const migrate = database.transaction(function () {
      if (database.prepare("SELECT id FROM inventory_state WHERE id = 1").get()) {
        const error = new Error("El servidor ya tiene un inventario; no se importó el respaldo para evitar sobrescribir datos.");
        error.status = 409;
        throw error;
      }
      saveState.run(JSON.stringify(request.body), Date.now());
    });
    try {
      migrate();
      response.status(201).json({ imported: true });
    } catch (error) {
      if (error.status) return response.status(error.status).json({ error: error.message });
      throw error;
    }
  });

  app.get("/api/*path", function (request, response) {
    response.status(404).json({ error: "Ruta de API no encontrada." });
  });

  app.get("/", function (request, response) {
    response.sendFile(path.join(__dirname, "index.html"));
  });

  app.use(function (error, request, response, next) {
    if (response.headersSent) return next(error);
    const status = Number.isInteger(error.status) ? error.status : 500;
    if (status >= 500) console.error("Error en el servidor:", error);
    response.status(status).json({
      error: status >= 500 ? "Ocurrió un error interno. Revisa la consola del servidor." : error.message
    });
  });

  return { app: app, database: database, close: function () { database.close(); } };
}

if (require.main === module) {
  const backend = createApp();
  const port = Number(process.env.PORT || 3000);
  const host = process.env.HOST || "127.0.0.1";
  const server = backend.app.listen(port, host, function () {
    console.log("Inventario disponible en http://" + host + ":" + port);
    console.log("Base de datos local: " + path.join(__dirname, "data", "inventario.sqlite"));
  });
  function shutdown() {
    server.close(function () {
      backend.close();
      process.exit(0);
    });
  }
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

module.exports = { createApp: createApp, validateInventoryState: validateInventoryState };
