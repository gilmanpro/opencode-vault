/**
 * Tests de lib/redact.ts con una boveda falsa en memoria.
 *
 * Ejecutar: node --test plugins/opencode-vault/test/redact.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";

import { DEFAULT_FIELD, FIELDS, VaultError } from "../lib/types.ts";
import type { VaultEntryType } from "../lib/types.ts";
import {
  buildRedactor,
  envName,
  redactText,
  resolveMarkers,
  VaultRefError,
} from "../lib/redact.ts";
import type { VaultSource } from "../lib/redact.ts";

interface FakeEntry {
  type: VaultEntryType;
  fields: Record<string, string>;
}

/** Boveda de prueba: mismas reglas de error que el store real. */
function makeVault(
  seed: Record<string, FakeEntry>,
  opts: { listValues?: boolean } = {},
): VaultSource {
  const entries = new Map(Object.entries(seed));

  const vault: VaultSource = {
    getField(name: string, field?: string): string {
      const entry = entries.get(name);
      if (!entry) {
        throw new VaultError("NO_ENCONTRADO", `No existe la entrada "${name}"`);
      }
      const allowed = FIELDS[entry.type];
      const resolved = field ?? DEFAULT_FIELD[entry.type];
      if (resolved === null || !allowed.includes(resolved)) {
        throw new VaultError("CAMPO_INVALIDO", `Campo invalido para "${name}"`);
      }
      const value = entry.fields[resolved];
      if (typeof value !== "string") {
        throw new VaultError("CAMPO_INVALIDO", `Campo sin valor para "${name}"`);
      }
      return value;
    },

    typeOf(name: string): VaultEntryType {
      const entry = entries.get(name);
      if (!entry) {
        throw new VaultError("NO_ENCONTRADO", `No existe la entrada "${name}"`);
      }
      return entry.type;
    },
  };

  if (opts.listValues !== false) {
    vault.listValues = () => {
      const values: Array<{ name: string; field: string; value: string }> = [];
      for (const [name, entry] of entries) {
        for (const [field, value] of Object.entries(entry.fields)) {
          values.push({ name, field, value });
        }
      }
      return values;
    };
  }

  return vault;
}

const SEED: Record<string, FakeEntry> = {
  db: { type: "password", fields: { password: "placeholder-pass-not-real" } },
  web: {
    type: "login",
    fields: {
      username: "admin",
      password: "placeholder-web-pass-not-real",
      url: "https://example.test",
    },
  },
  tok: { type: "api_key", fields: { value: "placeholder-api-key-not-real" } },
  visa: {
    type: "card",
    fields: {
      holder: "PLACEHOLDER HOLDER",
      number: "4111111111111111",
      cvv: "123",
      expiry: "12/29",
    },
  },
};

test("1. {{vault:x}} resuelve el campo por defecto del tipo", () => {
  const vault = makeVault(SEED);
  const result = resolveMarkers("run --password={{vault:db}}", vault);

  assert.equal(result.command, "run --password=placeholder-pass-not-real");
  assert.deepEqual(result.reads, [{ name: "db", field: "password" }]);
  assert.deepEqual(result.env, { OPENCODE_VAULT_DB: "placeholder-pass-not-real" });
});

test("1b. el campo por defecto de login es password", () => {
  const vault = makeVault(SEED);
  const result = resolveMarkers("{{vault:web}}", vault);

  assert.equal(result.command, "placeholder-web-pass-not-real");
  assert.deepEqual(result.reads, [{ name: "web", field: "password" }]);
});

test("2. {{vault:x.campo}} resuelve el campo explicito", () => {
  const vault = makeVault(SEED);
  const result = resolveMarkers("login --user {{vault:web.username}}", vault);

  assert.equal(result.command, "login --user admin");
  assert.deepEqual(result.reads, [{ name: "web", field: "username" }]);
  // env usa el campo por defecto de la entrada, no el campo leido.
  assert.deepEqual(result.env, { OPENCODE_VAULT_WEB: "placeholder-web-pass-not-real" });
});

test("3. referencia inexistente: VaultRefError nombra el marcador y no filtra valores", () => {
  const vault = makeVault(SEED);

  assert.throws(
    () => resolveMarkers("run {{vault:fantasma.value}}", vault),
    (error: unknown) => {
      assert.ok(error instanceof VaultRefError);
      assert.equal(error.marker, "{{vault:fantasma.value}}");
      assert.match(error.message, /\{\{vault:fantasma\.value\}\}/);
      assert.match(error.message, /NO_ENCONTRADO/);
      assert.ok(!error.message.includes("placeholder-pass-not-real"));
      assert.ok(!error.message.includes("placeholder-api-key-not-real"));
      return true;
    },
  );
});

test("3b. campo invalido: VaultRefError con codigo CAMPO_INVALIDO", () => {
  const vault = makeVault(SEED);

  assert.throws(
    () => resolveMarkers("{{vault:db.username}}", vault),
    (error: unknown) => {
      assert.ok(error instanceof VaultRefError);
      assert.equal(error.marker, "{{vault:db.username}}");
      assert.match(error.message, /CAMPO_INVALIDO/);
      assert.ok(!error.message.includes("placeholder-pass-not-real"));
      return true;
    },
  );
});

test("4. varias referencias: env tiene una variable por entrada, sin duplicados", () => {
  const vault = makeVault(SEED);
  const result = resolveMarkers(
    "DB={{vault:db}} PW={{vault:db}} API={{vault:tok.value}} WEB={{vault:web}}",
    vault,
  );

  assert.equal(
    result.command,
    "DB=placeholder-pass-not-real PW=placeholder-pass-not-real API=placeholder-api-key-not-real WEB=placeholder-web-pass-not-real",
  );
  assert.deepEqual(Object.keys(result.env).sort(), [
    "OPENCODE_VAULT_DB",
    "OPENCODE_VAULT_TOK",
    "OPENCODE_VAULT_WEB",
  ]);
  assert.equal(Object.keys(result.env).length, 3);
  assert.equal(result.env.OPENCODE_VAULT_TOK, "placeholder-api-key-not-real");
});

test("5. reads coincide exactamente con las referencias resueltas", () => {
  const vault = makeVault(SEED);
  const result = resolveMarkers(
    "{{vault:db}} {{vault:web.username}} {{vault:tok.value}}",
    vault,
  );

  assert.deepEqual(result.reads, [
    { name: "db", field: "password" },
    { name: "web", field: "username" },
    { name: "tok", field: "value" },
  ]);
});

test("5b. un marcador repetido produce una lectura por aparicion", () => {
  const vault = makeVault(SEED);
  const result = resolveMarkers("{{vault:db}} {{vault:db}}", vault);

  assert.deepEqual(result.reads, [
    { name: "db", field: "password" },
    { name: "db", field: "password" },
  ]);
  assert.deepEqual(Object.keys(result.env), ["OPENCODE_VAULT_DB"]);
});

test("6. redaccion: CVV de 3 caracteres no se redacta, numero de 16 si", () => {
  const vault = makeVault(SEED);
  const redact = buildRedactor(vault);

  assert.equal(
    redact("cvv=123 tarjeta=4111111111111111"),
    "cvv=123 tarjeta={{vault:visa.number}}",
  );
});

test("6b. minLength configurable redacta valores mas cortos", () => {
  const vault = makeVault(SEED);
  const redact = buildRedactor(vault, { minLength: 3 });

  assert.equal(redact("cvv=123"), "cvv={{vault:visa.cvv}}");
});

test("7. reemplazo ordenado por longitud descendente", () => {
  const pairs = [
    { placeholder: "{{vault:a.short}}", value: "abc123" },
    { placeholder: "{{vault:a.long}}", value: "abc123456789" },
  ];

  assert.equal(redactText("abc123456789", pairs), "{{vault:a.long}}");
  assert.equal(redactText("abc123", pairs), "{{vault:a.short}}");
  assert.equal(
    redactText("xabc123456789yabc123z", pairs),
    "x{{vault:a.long}}y{{vault:a.short}}z",
  );
});

test("8. idempotencia de la redaccion", () => {
  const vault = makeVault(SEED);
  const redact = buildRedactor(vault);
  const original = "pass=placeholder-pass-not-real token=placeholder-api-key-not-real";

  const once = redact(original);
  const twice = redact(once);

  assert.equal(twice, once);
  assert.match(once, /\{\{vault:db\.password\}\}/);
  assert.match(once, /\{\{vault:tok\.value\}\}/);
  assert.ok(!once.includes("placeholder-pass-not-real"));
});

test("8b. idempotencia aunque un valor sea prefijo de la sintaxis del marcador", () => {
  const pairs = [{ placeholder: "{{vault:db.password}}", value: "vault:" }];
  const once = redactText("x vault: y", pairs);

  assert.equal(once, "x {{vault:db.password}} y");
  assert.equal(redactText(once, pairs), once);
});

test("9. buildRedactor sin listValues devuelve la identidad", () => {
  const vault = makeVault(SEED, { listValues: false });
  const redact = buildRedactor(vault);
  const text = "pass=placeholder-pass-not-real";

  assert.equal(typeof redact, "function");
  assert.equal(redact(text), text);
});

test("10. envName normaliza a variable de entorno estable", () => {
  assert.equal(envName("web"), "OPENCODE_VAULT_WEB");
  assert.equal(envName("api-key_1"), "OPENCODE_VAULT_API_KEY_1");
});

test("11. comando sin marcadores pasa intacto, sin lecturas ni env", () => {
  const vault = makeVault(SEED);
  const result = resolveMarkers("echo hola", vault);

  assert.deepEqual(result, { command: "echo hola", env: {}, reads: [] });
});