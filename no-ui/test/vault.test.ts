/**
 * Pruebas de lib/vault.ts con un cifrado falso en memoria.
 *
 * No requieren DPAPI, red ni dependencias: node --test con type stripping.
 * Cada prueba usa un subdirectorio propio dentro de .tmp/ del repo y todo el
 * arbol temporal se borra en after().
 */

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { openVault } from "../lib/vault.ts";
import { VaultError } from "../lib/types.ts";
import type { VaultCryptoLike, Vault } from "../lib/vault.ts";
import type { VaultEntryType, VaultOptions } from "../lib/types.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "../../..");
const TMP_ROOT = join(REPO_ROOT, ".tmp");

let workRoot = "";
let seq = 0;

before(async () => {
  await fs.mkdir(TMP_ROOT, { recursive: true });
  workRoot = await fs.mkdtemp(join(TMP_ROOT, "vault-test-"));
});

after(async () => {
  await fs.rm(workRoot, { recursive: true, force: true });
});

/** Directorio aislado por prueba. */
function newDir(label: string): string {
  seq += 1;
  return join(workRoot, String(seq).padStart(2, "0") + "-" + label);
}

/** Cifrado falso: identidad + base64; registra llamadas para probar la cache. */
class FakeCrypto implements VaultCryptoLike {
  readonly kind = "fake";
  protectCalls = 0;
  unprotectCalls = 0;
  failProtect = false;
  failUnprotect = false;

  async protect(data: Buffer): Promise<string> {
    this.protectCalls += 1;
    if (this.failProtect) throw new Error("protect fallo");
    return data.toString("base64");
  }

  async unprotect(b64: string): Promise<Buffer> {
    this.unprotectCalls += 1;
    if (this.failUnprotect) throw new Error("unprotect fallo");
    const blob = b64.trim();
    if (blob.length === 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(blob)) {
      throw new Error("blob no es base64");
    }
    return Buffer.from(blob, "base64");
  }
}

async function rejectsWithCode(promise: Promise<unknown>, code: string): Promise<VaultError> {
  try {
    await promise;
  } catch (error) {
    assert.ok(error instanceof VaultError, "esperaba VaultError, llego " + String(error));
    assert.equal(error.code, code, "codigo de error inesperado: " + error.message);
    return error;
  }
  assert.fail("esperaba VaultError(" + code + ") y la promesa resolvio");
}

function open(dir: string, crypto: VaultCryptoLike = new FakeCrypto()): Vault {
  return openVault({ dir, crypto });
}

test("primer uso sin vault.enc: boveda vacia y archivo ausente", async () => {
  const dir = newDir("vacio");
  const crypto = new FakeCrypto();
  const vault = open(dir, crypto);

  const status = await vault.status();
  assert.equal(status.entries, 0);
  assert.equal(status.encrypted, true);
  assert.ok(status.file.endsWith("vault.enc"));
  assert.deepEqual(status.options, { redaction: true, minRedactLength: 6 });
  assert.deepEqual(await vault.list(), []);
  assert.equal(crypto.protectCalls, 0);
  assert.equal(crypto.unprotectCalls, 0);

  await assert.rejects(fs.stat(join(dir, "vault.enc")), (error: unknown) => {
    return (error as NodeJS.ErrnoException).code === "ENOENT";
  });

  await vault.set("primera", "password", { password: "valor-uno" });
  assert.equal((await vault.status()).entries, 1);
  assert.ok((await fs.stat(join(dir, "vault.enc"))).size > 0);
});

test("alta, lectura y borrado de una entrada", async () => {
  const dir = newDir("crud");
  const vault = open(dir);

  const created = await vault.set("correo", "password", { password: "secreto-uno" });
  assert.equal(created.type, "password");
  assert.equal(created.fields.password, "secreto-uno");
  assert.match(created.created, /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(created.created, created.updated);

  const got = await vault.get("correo");
  assert.deepEqual(got.fields, { password: "secreto-uno" });
  assert.equal(await vault.getField("correo"), "secreto-uno");
  assert.equal(await vault.getField("correo", "password"), "secreto-uno");

  // La cache no se expone: mutar el resultado no cambia lo guardado.
  got.fields.password = "mutado";
  assert.equal(await vault.getField("correo"), "secreto-uno");

  assert.equal(await vault.remove("correo"), true);
  assert.equal(await vault.remove("correo"), false);
  await rejectsWithCode(vault.get("correo"), "NO_ENCONTRADO");
  await rejectsWithCode(vault.getField("correo", "password"), "NO_ENCONTRADO");
});

test("rechaza nombres invalidos y acepta el maximo de 64", async () => {
  const dir = newDir("nombres");
  const vault = open(dir);

  const invalidos = ["", "Correo", "-inicio", "a b", "a.b", "a".repeat(65), "acentuado-Ã¡"];
  for (const name of invalidos) {
    await rejectsWithCode(vault.set(name, "password", { password: "x-larga" }), "NOMBRE_INVALIDO");
  }
  const valido = "a".repeat(64);
  const entry = await vault.set(valido, "password", { password: "x-larga" });
  assert.equal(entry.fields.password, "x-larga");
  assert.equal(await vault.remove(valido), true);
});

test("campo por defecto segun el tipo", async () => {
  const dir = newDir("defaults");
  const vault = open(dir);

  await vault.set("login-uno", "login", {
    username: "ana",
    password: "clave-login",
    url: "https://ejemplo.test",
  });
  await vault.set("api-uno", "api_key", { value: "clave-api" });
  await vault.set("token-uno", "token", { value: "tok-123" });
  await vault.set("nota-uno", "note", { text: "texto-nota" });
  await vault.set("tarjeta-uno", "card", {
    holder: "Ana Perez",
    number: "4111111111111111",
    cvv: "123",
    expiry: "12/30",
  });

  assert.equal(await vault.getField("login-uno"), "clave-login");
  assert.equal(await vault.getField("api-uno"), "clave-api");
  assert.equal(await vault.getField("token-uno"), "tok-123");
  assert.equal(await vault.getField("nota-uno"), "texto-nota");
  assert.equal(await vault.getField("tarjeta-uno"), "4111111111111111");
});

test("custom exige campo explicito y nombres de campo validos", async () => {
  const dir = newDir("custom");
  const vault = open(dir);

  const entry = await vault.set("wifi-casa", "custom", { ssid: "MiRed", pin: "9876" });
  assert.deepEqual(entry.fields, { ssid: "MiRed", pin: "9876" });
  assert.equal(await vault.getField("wifi-casa", "pin"), "9876");

  const error = await rejectsWithCode(vault.getField("wifi-casa"), "CAMPO_INVALIDO");
  assert.match(error.message, /custom/);

  await rejectsWithCode(vault.set("vacio", "custom", {}), "CAMPO_INVALIDO");
  await rejectsWithCode(vault.set("mayus", "custom", { Pin: "1234" }), "CAMPO_INVALIDO");
  await rejectsWithCode(vault.set("largo", "custom", { ["a".repeat(33)]: "x" }), "CAMPO_INVALIDO");
  await rejectsWithCode(vault.set("guion", "custom", { "mi-campo": "x" }), "CAMPO_INVALIDO");
  await rejectsWithCode(vault.getField("wifi-casa", "noexiste"), "CAMPO_INVALIDO");
});

test("valida campos permitidos y campo obligatorio por tipo", async () => {
  const dir = newDir("campos");
  const vault = open(dir);

  await rejectsWithCode(
    vault.set("password-extra", "password", { password: "x-larga", otro: "y" }),
    "CAMPO_INVALIDO",
  );
  await rejectsWithCode(
    vault.set("login-sin-clave", "login", { username: "ana" }),
    "CAMPO_INVALIDO",
  );
  await rejectsWithCode(
    vault.set("login-vacio", "login", { username: "ana", password: "" }),
    "CAMPO_INVALIDO",
  );
  await rejectsWithCode(
    vault.set("tipo-malo", "bogus" as unknown as VaultEntryType, { value: "x-larga" }),
    "CAMPO_INVALIDO",
  );

  // Los errores de campo no filtran el valor tecleado.
  const error = await rejectsWithCode(
    vault.set("login-vacio2", "login", { username: "ana", password: "" }),
    "CAMPO_INVALIDO",
  );
  assert.ok(!error.message.includes("ana"));
});

test("list() y audit() jamas exponen valores", async () => {
  const dir = newDir("sin-valores");
  const vault = open(dir);
  const secreto = "VALOR-ULTRA-SECRETO-9f8e7d";

  await vault.set("login-uno", "login", {
    username: "ana",
    password: secreto,
    url: "https://ejemplo.test",
  });
  await vault.set("nota-dos", "note", { text: "otro-" + secreto });

  const listed = await vault.list();
  assert.deepEqual(listed.map((item) => item.name), ["login-uno", "nota-dos"]);
  assert.deepEqual(listed[0].fields, ["username", "password", "url"]);
  assert.equal(listed[0].type, "login");
  const listedJson = JSON.stringify(listed);
  assert.ok(!listedJson.includes(secreto), "list() filtro el valor");
  assert.ok(!listedJson.includes("ana"), "list() filtro el usuario");

  await vault.appendAudit({ action: "set", name: "login-uno", source: "test" });
  await vault.appendAudit({ action: "get", name: "login-uno", field: "password", source: "test" });
  // Linea corrupta intercalada: se ignora y no aborta.
  await fs.appendFile(join(dir, "audit.jsonl"), "esto no es json\n", "utf8");

  const events = await vault.audit();
  assert.equal(events.length, 2);
  assert.equal(events[0].action, "set");
  assert.equal(events[1].field, "password");
  assert.match(events[0].ts, /^\d{4}-\d{2}-\d{2}T/);
  const eventsJson = JSON.stringify(events);
  assert.ok(!eventsJson.includes(secreto), "audit() filtro el valor");
  assert.ok(!eventsJson.includes("ana"), "audit() filtro el usuario");
  assert.ok(!(await fs.readFile(join(dir, "audit.jsonl"), "utf8")).includes(secreto));
});

test("escritura atomica: solo vault.enc y ningun temporal", async () => {
  const dir = newDir("atomico");
  const vault = open(dir);

  await vault.set("uno", "password", { password: "a".repeat(12) });
  await vault.set("dos", "note", { text: "b".repeat(12) });
  await vault.set("uno", "password", { password: "c".repeat(12) });

  const names = (await fs.readdir(dir)).sort();
  assert.deepEqual(names, [".gitignore", "vault.enc"]);
  assert.deepEqual(names.filter((name) => name.includes(".tmp-")), []);

  const blob = await fs.readFile(join(dir, "vault.enc"), "utf8");
  assert.match(blob, /^[A-Za-z0-9+/]+={0,2}$/);
  assert.ok(!blob.includes("\n"));
});

test("cache: descifra una vez y se invalida al cambiar vault.enc", async () => {
  const dir = newDir("cache");
  const crypto = new FakeCrypto();
  const vault = open(dir, crypto);

  await vault.set("clave", "password", { password: "primer-valor-largo" });
  assert.equal(crypto.unprotectCalls, 0);
  assert.equal(await vault.getField("clave"), "primer-valor-largo");
  assert.equal(await vault.getField("clave"), "primer-valor-largo");
  assert.equal(crypto.unprotectCalls, 0, "no debe descifrar si mtime/size no cambian");

  // Otro cliente con cache vacia si descifra una vez.
  const segundo = open(dir, crypto);
  assert.equal(await segundo.getField("clave"), "primer-valor-largo");
  assert.equal(crypto.unprotectCalls, 1);

  // Cambio externo del blob (otro contenido y otro tamano) -> se relee.
  const otroContenido = {
    version: 1,
    entries: {
      clave: {
        type: "password",
        fields: { password: "segundo-valor-mucho-mas-largo" },
        created: new Date().toISOString(),
        updated: new Date().toISOString(),
      },
    },
  };
  const blob = await crypto.protect(Buffer.from(JSON.stringify(otroContenido), "utf8"));
  await fs.writeFile(join(dir, "vault.enc"), blob, "utf8");

  assert.equal(await vault.getField("clave"), "segundo-valor-mucho-mas-largo");
  assert.equal(crypto.unprotectCalls, 2);
});

test("blob corrupto produce ERROR_CIFRADO sin filtrar contenido", async () => {
  const dir = newDir("corrupto");
  const crypto = new FakeCrypto();
  const vault = open(dir, crypto);
  await vault.set("x", "password", { password: "valor-privado-123" });
  assert.equal(await vault.getField("x"), "valor-privado-123");

  // No es base64.
  await fs.writeFile(join(dir, "vault.enc"), "%%% no es base64 %%%", "utf8");
  const error = await rejectsWithCode(vault.get("x"), "ERROR_CIFRADO");
  assert.ok(!error.message.includes("valor-privado-123"));
  assert.ok(!error.message.includes("%%%"));

  // Base64 valido con JSON invalido.
  await fs.writeFile(join(dir, "vault.enc"), Buffer.from("no-json", "utf8").toString("base64"), "utf8");
  await rejectsWithCode(open(dir).get("x"), "ERROR_CIFRADO");

  // Blob vacio.
  await fs.writeFile(join(dir, "vault.enc"), "", "utf8");
  await rejectsWithCode(open(dir).get("x"), "ERROR_CIFRADO");

  // Descifrado que falla en el propio cifrado.
  const roto = new FakeCrypto();
  roto.failUnprotect = true;
  await rejectsWithCode(open(dir, roto).get("x"), "ERROR_CIFRADO");
});

test("fallo de cifrado en set: ERROR_CIFRADO y sin temporales", async () => {
  const dir = newDir("fallo-protect");
  const crypto = new FakeCrypto();
  crypto.failProtect = true;
  const vault = open(dir, crypto);

  const error = await rejectsWithCode(
    vault.set("uno", "password", { password: "valor-privado" }),
    "ERROR_CIFRADO",
  );
  assert.ok(!error.message.includes("valor-privado"));
  assert.deepEqual(
    (await fs.readdir(dir)).filter((name) => name.includes(".tmp-")),
    [],
  );
  await assert.rejects(fs.stat(join(dir, "vault.enc")), (err: unknown) => {
    return (err as NodeJS.ErrnoException).code === "ENOENT";
  });
});

test("rota audit.jsonl a audit.jsonl.1 al superar 1 MB", async () => {
  const dir = newDir("rotacion");
  const vault = open(dir);
  await fs.mkdir(dir, { recursive: true });

  const line =
    JSON.stringify({ ts: new Date().toISOString(), action: "get", name: "viejo", source: "test" }) + "\n";
  const times = Math.ceil((1024 * 1024 + 4096) / line.length);
  await fs.writeFile(join(dir, "audit.jsonl"), line.repeat(times), "utf8");
  // audit.jsonl.1 previo: debe ser sobrescrito por la rotacion.
  await fs.writeFile(join(dir, "audit.jsonl.1"), "resto-viejo\n", "utf8");

  const sizeBefore = (await fs.stat(join(dir, "audit.jsonl"))).size;
  assert.ok(sizeBefore > 1024 * 1024);

  await vault.appendAudit({ action: "set", name: "nuevo", source: "test" });

  assert.equal((await fs.stat(join(dir, "audit.jsonl.1"))).size, sizeBefore);
  const current = await fs.readFile(join(dir, "audit.jsonl"), "utf8");
  assert.equal(current.trim().split(/\r?\n/).length, 1);
  assert.ok(current.includes('"nuevo"'));

  const events = await vault.audit(5);
  assert.equal(events.length, 1);
  assert.equal(events[0].name, "nuevo");
});

test("setOption persiste, mergea defaults y valida", async () => {
  const dir = newDir("opciones");
  const vault = open(dir);

  assert.deepEqual(await vault.getOptions(), { redaction: true, minRedactLength: 6 });
  const next = await vault.setOption("minRedactLength", 12);
  assert.deepEqual(next, { redaction: true, minRedactLength: 12 });

  const segundo = open(dir);
  assert.deepEqual(await segundo.getOptions(), { redaction: true, minRedactLength: 12 });
  await segundo.setOption("redaction", false);

  const tercero = open(dir);
  assert.deepEqual(await tercero.getOptions(), { redaction: false, minRedactLength: 12 });
  const raw = await fs.readFile(join(dir, "options.json"), "utf8");
  assert.match(raw, /"redaction": false/);

  await rejectsWithCode(
    tercero.setOption("redaction", "si" as unknown as boolean),
    "CAMPO_INVALIDO",
  );
  await rejectsWithCode(
    tercero.setOption("minRedactLength", -1),
    "CAMPO_INVALIDO",
  );
  await rejectsWithCode(
    tercero.setOption("desconocida" as unknown as keyof VaultOptions, 1 as never),
    "CAMPO_INVALIDO",
  );

  // options.json corrupto -> defaults, sin romper la boveda.
  await fs.writeFile(join(dir, "options.json"), "{ roto", "utf8");
  assert.deepEqual(await tercero.getOptions(), { redaction: true, minRedactLength: 6 });
  assert.deepEqual(
    (await fs.readdir(dir)).filter((name) => name.includes(".tmp-")),
    [],
  );
});

test("actualizar conserva created y refresca updated; meta se conserva", async () => {
  const dir = newDir("fechas");
  const vault = open(dir);

  const primero = await vault.set("uno", "api_key", { value: "v1-larga" });
  const segundo = await vault.set("uno", "api_key", { value: "v2-larga" });
  assert.equal(segundo.created, primero.created);
  assert.ok(Date.parse(segundo.updated) >= Date.parse(primero.updated));
  assert.equal(segundo.fields.value, "v2-larga");
  // El tipo se puede cambiar al actualizar.
  const tercero = await vault.set("uno", "token", { value: "tok-larga" });
  assert.equal(tercero.type, "token");
  assert.equal(tercero.created, primero.created);

  const conMeta = await vault.set("dos", "token", { value: "tok-1" }, { nota: "meta-uno" });
  assert.deepEqual(conMeta.meta, { nota: "meta-uno" });
  const sinMeta = await vault.set("dos", "token", { value: "tok-2" });
  assert.deepEqual(sinMeta.meta, { nota: "meta-uno" });
});

test("listValues devuelve todos los pares campo/valor ordenados", async () => {
  const dir = newDir("valores");
  const vault = open(dir);

  await vault.set("login-a", "login", {
    username: "ana",
    password: "clave-larga",
    url: "https://x.test",
  });
  await vault.set("api-b", "api_key", { value: "token-largo" });

  const pairs = await vault.listValues();
  assert.deepEqual(
    pairs.map((pair) => pair.name + "." + pair.field),
    ["api-b.value", "login-a.username", "login-a.password", "login-a.url"],
  );
  assert.equal(pairs.length, 4);
  assert.ok(JSON.stringify(pairs).includes("clave-larga"));
});

test("crea .gitignore al estrenar el directorio sin descifrar ni crear vault.enc", async () => {
  const dir = newDir("gitignore-nuevo");
  const crypto = new FakeCrypto();
  const vault = open(dir, crypto);

  await vault.status();

  assert.equal(await fs.readFile(join(dir, ".gitignore"), "utf8"), "*\n!.gitignore\n");
  assert.equal(crypto.protectCalls, 0);
  assert.equal(crypto.unprotectCalls, 0);
  await assert.rejects(fs.stat(join(dir, "vault.enc")), (error: unknown) => {
    return (error as NodeJS.ErrnoException).code === "ENOENT";
  });
  assert.deepEqual((await fs.readdir(dir)).sort(), [".gitignore"]);
});

test("no sobrescribe un .gitignore existente del usuario", async () => {
  const dir = newDir("gitignore-usuario");
  await fs.mkdir(dir, { recursive: true });
  const propio = "# reglas propias\n*.local\nsecreto.txt\n";
  await fs.writeFile(join(dir, ".gitignore"), propio, "utf8");

  const vault = open(dir);
  await vault.status();
  await vault.set("uno", "password", { password: "valor-largo" });

  assert.equal(await fs.readFile(join(dir, ".gitignore"), "utf8"), propio);
});

test("elimina temporales huerfanos vault.enc.tmp-* y respeta el resto", async () => {
  const dir = newDir("temporales-huerfanos");
  await fs.mkdir(dir, { recursive: true });
  await fs.writeFile(join(dir, "vault.enc.tmp-123-abc"), "resto-de-escritura", "utf8");
  await fs.writeFile(join(dir, "otro.txt"), "no-tocar", "utf8");

  const vault = open(dir);
  const status = await vault.status();

  assert.equal(status.entries, 0);
  assert.equal(await fs.readFile(join(dir, "otro.txt"), "utf8"), "no-tocar");
  assert.deepEqual((await fs.readdir(dir)).sort(), [".gitignore", "otro.txt"]);
});
