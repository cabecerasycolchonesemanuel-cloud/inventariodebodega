"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { createApp } = require("./server");

async function startBackend(directory) {
  const backend = createApp({ dataDirectory: directory, bcryptRounds: 4 });
  const server = backend.app.listen(0, "127.0.0.1");
  await new Promise(function (resolve) { server.once("listening", resolve); });
  const address = server.address();
  return {
    backend: backend,
    server: server,
    baseUrl: "http://127.0.0.1:" + address.port,
    stop: async function () {
      server.closeAllConnections();
      await new Promise(function (resolve, reject) {
        server.close(function (error) { if (error) reject(error); else resolve(); });
      });
      backend.close();
    }
  };
}

async function jsonRequest(baseUrl, route, options) {
  const response = await fetch(baseUrl + route, options);
  let body;
  try {
    body = await response.json();
  } catch (error) {
    body = null;
  }
  return { response: response, body: body };
}

test("first-run setup, login, and inventory persistence require authentication", async function (t) {
  const dataDirectory = fs.mkdtempSync(path.join(os.tmpdir(), "bodega-backend-"));
  let running = await startBackend(dataDirectory);
  t.after(async function () {
    if (running) await running.stop();
    fs.rmSync(dataDirectory, { recursive: true, force: true });
  });

  const session = await jsonRequest(running.baseUrl, "/api/session");
  assert.equal(session.body.setupRequired, true);
  assert.equal(session.body.authenticated, false);

  const denied = await jsonRequest(running.baseUrl, "/api/state");
  assert.equal(denied.response.status, 401);

  const setup = await jsonRequest(running.baseUrl, "/api/setup", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "admin", password: "clave-segura-123" })
  });
  assert.equal(setup.response.status, 201);
  const cookie = setup.response.headers.get("set-cookie").split(";")[0];

  const inventory = {
    products: [{
      id: "product-1", name: "Tela lino", presentation: "Lino azul", category: "Tela",
      unit: "metros", location: "Estante A", quantity: 12, piecesPerUnit: Array(12).fill(1), minimum: 2
    }],
    movements: [{
      id: "movement-1", productId: "product-1", type: "in", quantity: 12,
      date: new Date().toISOString()
    }]
  };
  const saved = await jsonRequest(running.baseUrl, "/api/state", {
    method: "PUT",
    headers: { "content-type": "application/json", cookie: cookie },
    body: JSON.stringify(inventory)
  });
  assert.equal(saved.response.status, 200);

  await running.stop();
  running = null;
  running = await startBackend(dataDirectory);
  const login = await jsonRequest(running.baseUrl, "/api/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "ADMIN", password: "clave-segura-123" })
  });
  assert.equal(login.response.status, 200);
  const newCookie = login.response.headers.get("set-cookie").split(";")[0];
  const loaded = await jsonRequest(running.baseUrl, "/api/state", { headers: { cookie: newCookie } });
  assert.equal(loaded.response.status, 200);
  assert.deepEqual(loaded.body.products, inventory.products);
  assert.deepEqual(loaded.body.movements, inventory.movements);
  assert.equal(loaded.body.hasData, true);

  const duplicateSetup = await jsonRequest(running.baseUrl, "/api/setup", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "second", password: "otra-clave-segura" })
  });
  assert.equal(duplicateSetup.response.status, 409);
});

test("inventory state validation rejects malformed payloads", async function () {
  const { validateInventoryState } = require("./server");
  assert.equal(validateInventoryState({ products: [], movements: [] }), null);
  assert.equal(validateInventoryState({ products: [{ id: "x", quantity: -1 }], movements: [] }), "Uno o más productos tienen datos inválidos.");
});

test("legacy migration imports once and never overwrites an existing inventory", async function (t) {
  const dataDirectory = fs.mkdtempSync(path.join(os.tmpdir(), "bodega-migration-"));
  const running = await startBackend(dataDirectory);
  t.after(async function () {
    await running.stop();
    fs.rmSync(dataDirectory, { recursive: true, force: true });
  });
  const setup = await jsonRequest(running.baseUrl, "/api/setup", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "admin", password: "clave-segura-123" })
  });
  const cookie = setup.response.headers.get("set-cookie").split(";")[0];
  const backup = {
    products: [{
      id: "legacy-1", name: "Tela guardada", presentation: "Lino", category: "Tela",
      unit: "metros", location: "Estante B", quantity: 3, piecesPerUnit: [1, 1, 1], minimum: 1
    }],
    movements: []
  };
  const migrated = await jsonRequest(running.baseUrl, "/api/migrate", {
    method: "POST",
    headers: { "content-type": "application/json", cookie: cookie },
    body: JSON.stringify(backup)
  });
  assert.equal(migrated.response.status, 201);

  const rejected = await jsonRequest(running.baseUrl, "/api/migrate", {
    method: "POST",
    headers: { "content-type": "application/json", cookie: cookie },
    body: JSON.stringify({ products: [], movements: [] })
  });
  assert.equal(rejected.response.status, 409);

  const current = await jsonRequest(running.baseUrl, "/api/state", { headers: { cookie: cookie } });
  assert.deepEqual(current.body.products, backup.products);
});
