/**
 * Tests del backend de cifrado DPAPI de opencode-vault (node:test).
 *
 * Sin VAULT_TEST_DPAPI se ejercita solo createFakeCrypto() (reversible, sin
 * tocar el SO). Con VAULT_TEST_DPAPI=1 en Windows se anaden los tests del
 * backend DPAPI real; en cualquier otro caso quedan como skip.
 *
 * Nota de codificacion: el archivo es ASCII puro; los caracteres acentuados
 * del test de texto se construyen con escapes \\uXXXX para no depender del
 * encoding con el que se lea el archivo fuente.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createDpapi, createFakeCrypto } from "../lib/dpapi.ts";
import type { VaultCrypto } from "../lib/dpapi.ts";

const runDpapi = process.env.VAULT_TEST_DPAPI === "1" && process.platform === "win32";
const skipDpapi = runDpapi ? false : "requiere VAULT_TEST_DPAPI=1 en Windows";

const fake = createFakeCrypto();

/** 64 bytes aleatorios con NUL y binario no UTF-8 garantizados. */
function sampleBytes64(): Buffer {
  const b = randomBytes(64);
  b[0] = 0x00;
  b[1] = 0xff;
  b[2] = 0xc3;
  b[3] = 0x28; // secuencia UTF-8 rota
  b[62] = 0xed;
  b[63] = 0x00;
  return b;
}

/** Comprueba protect -> unprotect identico byte a byte. */
async function checkRoundtrip(c: VaultCrypto, plain: Buffer): Promise<void> {
  const sealed = await c.protect(plain);
  assert.equal(typeof sealed, "string");
  assert.ok(sealed.length > 0);
  const opened = await c.unprotect(sealed);
  assert.ok(Buffer.isBuffer(opened));
  assert.equal(opened.length, plain.length, "mismo tamano tras el ciclo");
  assert.ok(opened.equals(plain), "identico byte a byte");
}

// ---------------------------------------------------------------------------
// createFakeCrypto() -- corre siempre
// ---------------------------------------------------------------------------

test("fake: ida y vuelta con 64 bytes aleatorios (binario no UTF-8 y NUL)", async () => {
  assert.equal(fake.kind, "fake");
  for (let i = 0; i < 3; i++) {
    await checkRoundtrip(fake, sampleBytes64());
  }
});

test("fake: ida y vuelta con string vacio", async () => {
  await checkRoundtrip(fake, Buffer.alloc(0));
  await checkRoundtrip(fake, Buffer.from("", "utf8"));
});

test("fake: unprotect(protect(x)) identico byte a byte", async () => {
  const samples = [
    sampleBytes64(),
    Buffer.from("A\u00f1oranza y \u00e9xitos -- ping\u00fcinos", "utf8"),
    Buffer.from([0x00, 0x01, 0x02, 0xff, 0xfe, 0x00]),
    Buffer.alloc(1, 0x00),
  ];
  for (const plain of samples) {
    const round = await fake.unprotect(await fake.protect(plain));
    assert.deepEqual(round, plain);
  }
});

test("fake: base64 malformado -> error controlado", async () => {
  await assert.rejects(() => fake.unprotect("esto no es base64 !!"), /prefijo/);
  await assert.rejects(() => fake.unprotect("FAKE:%%%malformado%%%"), /base64/);
  await assert.rejects(() => fake.unprotect("FAKE:abc"), /base64/);
  await assert.rejects(() => fake.unprotect("QUJD"), /prefijo/);
});

// ---------------------------------------------------------------------------
// createDpapi() -- solo con VAULT_TEST_DPAPI=1 en Windows
// ---------------------------------------------------------------------------

test("dpapi: ida y vuelta de 64 bytes aleatorios", { skip: skipDpapi }, async () => {
  const dpapi = createDpapi();
  assert.equal(dpapi.kind, "dpapi");
  await checkRoundtrip(dpapi, sampleBytes64());
});

test("dpapi: ida y vuelta con tildes y enes", { skip: skipDpapi }, async () => {
  const dpapi = createDpapi();
  const txt = "El veloz murci\u00e9lago hind\u00fa comi\u00f3a feliz cardillo y kiwi: \u00a1a\u00f1oranza, ma\u00f1ana, \u00c1ngel, \u00d1and\u00fa, \u00dcrsula!";
  await checkRoundtrip(dpapi, Buffer.from(txt, "utf8"));
});

test("dpapi: rechaza base64 invalido", { skip: skipDpapi }, async () => {
  const dpapi = createDpapi();
  await assert.rejects(() => dpapi.unprotect("@@no-base64@@"), /base64/);
  await assert.rejects(() => dpapi.unprotect("QUJD="), /base64/);
  await assert.rejects(() => dpapi.unprotect("abc"), /base64/);
  await assert.rejects(() => dpapi.unprotect(""), /vacia/);
});