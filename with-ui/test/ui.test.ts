/**
 * Pruebas del servidor HTTP local de la UI (ui/server.ts).
 *
 * Levanta el servidor en un puerto efimero, con un directorio temporal y un
 * cifrado falso inyectado: no toca DPAPI, red externa ni dependencias.
 * node --test con type stripping.
 */

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { MAX_BODY_BYTES, SECURITY_HEADERS, startUiServer } from "../ui/server.ts";
import type { UiServer } from "../ui/server.ts";
import type { VaultCryptoLike } from "../lib/vault.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "../../..");
const TMP_ROOT = join(REPO_ROOT, ".tmp");

let ui: UiServer;
let workDir = "";

class FakeCrypto implements VaultCryptoLike {
  readonly kind = "fake";

  async protect(data: Buffer): Promise<string> {
    return "FAKE:" + data.toString("base64");
  }

  async unprotect(b64: string): Promise<Buffer> {
    const blob = b64.trim();
    if (!blob.startsWith("FAKE:")) throw new Error("fake.unprotect: prefijo invalido");
    return Buffer.from(blob.slice("FAKE:".length), "base64");
  }
}

before(async () => {
  await fs.mkdir(TMP_ROOT, { recursive: true });
  workDir = await fs.mkdtemp(join(TMP_ROOT, "ui-test-"));
  ui = await startUiServer({ dir: workDir, crypto: new FakeCrypto(), port: 0 });
});

after(async () => {
  if (ui !== undefined) await ui.close();
  if (workDir !== "") await fs.rm(workDir, { recursive: true, force: true });
});

function baseUrl(): string {
  return "http://127.0.0.1:" + String(ui.port);
}

function authed(headers?: Record<string, string>): Record<string, string> {
  return Object.assign({ "x-vault-token": ui.token }, headers ?? {});
}

async function getApi(path: string, headers?: Record<string, string>): Promise<Response> {
  return fetch(baseUrl() + path, { headers: authed(headers) });
}

async function postApi(path: string, body: unknown, headers?: Record<string, string>): Promise<Response> {
  return fetch(baseUrl() + path, {
    method: "POST",
    headers: authed(Object.assign({ "content-type": "application/json" }, headers ?? {})),
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

test("escucha solo en 127.0.0.1 y genera un token de 32 bytes", () => {
  assert.match(ui.token, /^[0-9a-f]{64}$/);
  assert.ok(ui.port > 0);
  assert.equal(ui.url, "http://127.0.0.1:" + String(ui.port) + "/?token=" + ui.token);

  const address = ui.server.address();
  assert.ok(address !== null && typeof address === "object");
  if (address !== null && typeof address === "object") {
    assert.equal(address.address, "127.0.0.1");
    assert.equal(address.port, ui.port);
  }
});

test("sin token -> 401; con token por cabecera o query -> 200", async () => {
  const denied = await fetch(baseUrl() + "/api/status");
  assert.equal(denied.status, 401);
  assert.match(denied.headers.get("content-type") ?? "", /application\/json/);
  const deniedBody = (await denied.json()) as { error?: { code?: string; message?: string } };
  assert.ok(deniedBody.error);
  assert.equal(typeof deniedBody.error?.code, "string");
  assert.equal(typeof deniedBody.error?.message, "string");

  const byHeader = await getApi("/api/status");
  assert.equal(byHeader.status, 200);
  const headerBody = (await byHeader.json()) as {
    entries: number;
    encrypted: boolean;
    file: string;
    options: { redaction: boolean; minRedactLength: number };
  };
  assert.equal(headerBody.entries, 0);
  assert.equal(headerBody.encrypted, true);
  assert.ok(headerBody.file.endsWith("vault.enc"));
  assert.equal(typeof headerBody.options.redaction, "boolean");

  const byQuery = await fetch(baseUrl() + "/api/options?token=" + ui.token);
  assert.equal(byQuery.status, 200);
  const queryBody = (await byQuery.json()) as { redaction: boolean; minRedactLength: number };
  assert.equal(typeof queryBody.minRedactLength, "number");

  const wrong = await fetch(baseUrl() + "/api/status", {
    headers: { "x-vault-token": "0".repeat(64) },
  });
  assert.equal(wrong.status, 401);
});

test("/api/list no incluye valores", async () => {
  const secret = "LISTA-VALOR-ULTRA-SECRETO-7f3a";
  const created = await postApi("/api/set", {
    name: "ui-list",
    type: "login",
    fields: { username: "ana-list", password: secret, url: "https://ejemplo.test" },
  });
  assert.equal(created.status, 200);

  const response = await getApi("/api/list");
  assert.equal(response.status, 200);
  const body = (await response.json()) as {
    entries: Array<{ name: string; type: string; fields: string[] }>;
  };
  const entry = body.entries.find((item) => item.name === "ui-list");
  assert.ok(entry);
  assert.equal(entry?.type, "login");
  assert.deepEqual(entry?.fields, ["username", "password", "url"]);

  const serialized = JSON.stringify(body);
  assert.ok(!serialized.includes(secret), "list filtro el valor");
  assert.ok(!serialized.includes("ana-list"), "list filtro el usuario");
});

test("set + get + rm funcionan y get audita con source ui", async () => {
  const secret = "CRUD-VALOR-SECRETO-91bd";
  const setResponse = await postApi("/api/set", {
    name: "ui-crud",
    type: "api_key",
    fields: { value: secret },
  });
  assert.equal(setResponse.status, 200);
  const setBody = (await setResponse.json()) as { name: string; type: string; fields: string[] };
  assert.deepEqual(setBody, { name: "ui-crud", type: "api_key", fields: ["value"] });

  const getResponse = await getApi("/api/get?name=ui-crud&field=value");
  assert.equal(getResponse.status, 200);
  const getBody = (await getResponse.json()) as {
    name: string;
    field: string;
    value: string;
    type: string;
  };
  assert.deepEqual(getBody, { name: "ui-crud", field: "value", value: secret, type: "api_key" });

  const auditResponse = await getApi("/api/audit?limit=50");
  assert.equal(auditResponse.status, 200);
  const auditBody = (await auditResponse.json()) as {
    events: Array<{ action: string; name: string; field?: string; source: string }>;
  };
  const getEvent = auditBody.events.find(
    (event) => event.action === "get" && event.name === "ui-crud" && event.field === "value",
  );
  assert.ok(getEvent, "falta el evento get");
  assert.equal(getEvent?.source, "ui");
  assert.ok(!JSON.stringify(auditBody).includes(secret), "audit filtro el valor");

  const rmResponse = await postApi("/api/rm", { name: "ui-crud" });
  assert.equal(rmResponse.status, 200);
  assert.deepEqual(await rmResponse.json(), { removed: true });

  const gone = await getApi("/api/get?name=ui-crud&field=value");
  assert.equal(gone.status, 404);
  const goneBody = (await gone.json()) as { error: { code: string } };
  assert.equal(goneBody.error.code, "NO_ENCONTRADO");
});

test("body > 64 KB -> 413/400 sin tocar la boveda", async () => {
  const huge = JSON.stringify({
    name: "ui-huge",
    type: "password",
    fields: { password: "x".repeat(MAX_BODY_BYTES + 4096) },
  });
  assert.ok(Buffer.byteLength(huge) > MAX_BODY_BYTES);

  const response = await postApi("/api/set", huge);
  assert.ok(response.status === 413 || response.status === 400, "estado inesperado: " + response.status);
  const body = (await response.json()) as { error?: { code?: string; message?: string } };
  assert.ok(body.error);
  assert.equal(typeof body.error?.code, "string");

  const list = await getApi("/api/list");
  const listed = (await list.json()) as { entries: Array<{ name: string }> };
  assert.ok(!listed.entries.some((entry) => entry.name === "ui-huge"));
});

test("rutas desconocidas -> 404 y metodos no permitidos -> 405", async () => {
  const unknownApi = await getApi("/api/desconocida");
  assert.equal(unknownApi.status, 404);
  const unknownApiBody = (await unknownApi.json()) as { error: { code: string } };
  assert.equal(unknownApiBody.error.code, "NO_ENCONTRADO");

  const unknownPage = await getApi("/no-existe");
  assert.equal(unknownPage.status, 404);

  const badMethod = await postApi("/api/list", {});
  assert.equal(badMethod.status, 405);
  assert.equal(badMethod.headers.get("allow"), "GET");
});

test("JSON invalido -> 400", async () => {
  const response = await postApi("/api/set", "{ esto no es json");
  assert.equal(response.status, 400);
  const body = (await response.json()) as { error: { code: string; message: string } };
  assert.equal(body.error.code, "CAMPO_INVALIDO");
});

test("cabeceras de seguridad presentes en HTML y API", async () => {
  const secret = "HTML-VALOR-SECRETO-c4e1";
  await postApi("/api/set", {
    name: "ui-html",
    type: "token",
    fields: { value: secret },
  });

  const page = await getApi("/");
  assert.equal(page.status, 200);
  assert.match(page.headers.get("content-type") ?? "", /text\/html/);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    assert.equal(page.headers.get(name.toLowerCase()), value, "cabecera " + name);
  }

  const html = await page.text();
  assert.ok(html.includes("opencode-vault"));
  assert.ok(!html.includes(secret), "el HTML no debe contener valores");

  const api = await getApi("/api/status");
  assert.equal(api.status, 200);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    assert.equal(api.headers.get(name.toLowerCase()), value, "cabecera " + name);
  }
});

test("options GET/POST valida y persiste", async () => {
  const beforeOptions = await getApi("/api/options");
  assert.equal(beforeOptions.status, 200);

  const updated = await postApi("/api/options", { redaction: false, minRedactLength: 9 });
  assert.equal(updated.status, 200);
  assert.deepEqual(await updated.json(), { redaction: false, minRedactLength: 9 });

  const invalid = await postApi("/api/options", { minRedactLength: -1 });
  assert.equal(invalid.status, 400);
  const invalidBody = (await invalid.json()) as { error: { code: string } };
  assert.equal(invalidBody.error.code, "CAMPO_INVALIDO");
});