/**
 * Pruebas de lib/command.ts: parser y ejecutor del comando /vault del prompt.
 *
 * Sin dependencias ni red: node --test con type stripping. La boveda es un
 * falso en memoria que implementa la interfaz Vault de lib/vault.ts (con la
 * misma semantica de errores) y el portapapeles es un espia que registra lo
 * recibido.
 *
 * INVARIANTES bajo prueba:
 *  - Ningun notice ni mensaje de error incluye valores de la boveda; el
 *    unico destino de un valor es el espia del portapapeles (get).
 *  - Ningun mensaje de error hace eco de lo tecleado (podrian ser valores).
 *  - set/rm/get dejan auditoria con source "prompt".
 *
 * Ejecutar: node --test plugins/opencode-vault/test/command.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  executeVaultText,
  formatHelp,
  normalizeType,
  parseVaultCommand,
  runVaultCommand,
} from "../lib/command.ts";
import type { CommandDeps } from "../lib/command.ts";
import { DEFAULT_FIELD, DEFAULT_OPTIONS, VaultError } from "../lib/types.ts";
import type {
  AuditEvent,
  VaultEntry,
  VaultEntryType,
  VaultOptions,
} from "../lib/types.ts";
import type { Vault, VaultListedEntry, VaultStatus } from "../lib/vault.ts";

/** Valor secreto de prueba: jamas debe aparecer en notices ni errores. */
const SECRETO = "placeholder-token-not-real";
const SECRETO_CVV = "987_SECRETO_CVV";

/** Boveda falsa en memoria con la semantica de errores de lib/vault.ts. */
class FakeVault implements Vault {
  readonly entries = new Map<string, VaultEntry>();
  readonly auditLog: AuditEvent[] = [];
  options: VaultOptions = { ...DEFAULT_OPTIONS };

  async get(name: string): Promise<VaultEntry> {
    const entry = this.entries.get(name);
    if (entry === undefined) {
      throw new VaultError("NO_ENCONTRADO", 'No existe la entrada "' + name + '" en la boveda.');
    }
    return { ...entry, fields: { ...entry.fields } };
  }

  async getField(name: string, field?: string): Promise<string> {
    const entry = await this.get(name);
    let target = field;
    if (target === undefined) {
      const fallback = DEFAULT_FIELD[entry.type];
      if (fallback === null) {
        throw new VaultError(
          "CAMPO_INVALIDO",
          'La entrada "' + name + '" es de tipo custom: indica el campo explicitamente.',
        );
      }
      target = fallback;
    }
    const value = entry.fields[target];
    if (typeof value !== "string") {
      throw new VaultError(
        "CAMPO_INVALIDO",
        'La entrada "' + name + '" no tiene el campo "' + target + '".',
      );
    }
    return value;
  }

  async set(
    name: string,
    type: VaultEntryType,
    fields: Record<string, string>,
    meta?: Record<string, string>,
  ): Promise<VaultEntry> {
    const now = new Date().toISOString();
    const previous = this.entries.get(name);
    const entry: VaultEntry = {
      type,
      fields: { ...fields },
      created: previous !== undefined ? previous.created : now,
      updated: now,
    };
    if (meta !== undefined) entry.meta = { ...meta };
    this.entries.set(name, entry);
    return { ...entry, fields: { ...entry.fields } };
  }

  async remove(name: string): Promise<boolean> {
    return this.entries.delete(name);
  }

  async list(): Promise<VaultListedEntry[]> {
    const listed: VaultListedEntry[] = [];
    for (const name of [...this.entries.keys()].sort()) {
      const entry = this.entries.get(name);
      if (entry === undefined) continue;
      listed.push({ name, type: entry.type, fields: Object.keys(entry.fields) });
    }
    return listed;
  }

  async status(): Promise<VaultStatus> {
    return {
      entries: this.entries.size,
      encrypted: true,
      file: "fake://vault.enc",
      options: { ...this.options },
    };
  }

  async audit(limit = 50): Promise<AuditEvent[]> {
    const max = Number.isFinite(limit) ? Math.max(0, Math.floor(limit)) : 50;
    if (max === 0) return [];
    return this.auditLog.slice(-max).map((event) => ({ ...event }));
  }

  async appendAudit(event: Omit<AuditEvent, "ts">): Promise<void> {
    this.auditLog.push({ ts: new Date().toISOString(), ...event });
  }

  async getOptions(): Promise<VaultOptions> {
    return { ...this.options };
  }

  async setOption<K extends keyof VaultOptions>(
    key: K,
    value: VaultOptions[K],
  ): Promise<VaultOptions> {
    this.options = { ...this.options, [key]: value };
    return { ...this.options };
  }

  async listValues(): Promise<Array<{ name: string; field: string; value: string }>> {
    const pairs: Array<{ name: string; field: string; value: string }> = [];
    for (const [name, entry] of this.entries) {
      for (const [field, value] of Object.entries(entry.fields)) {
        pairs.push({ name, field, value });
      }
    }
    return pairs;
  }
}

/** Espia del portapapeles: registra lo recibido y puede fallar a proposito. */
class SpyCopy {
  readonly received: string[] = [];
  fail = false;

  readonly copy = async (text: string): Promise<void> => {
    if (this.fail) {
      throw new VaultError(
        "BOVEDA_NO_INICIALIZADA",
        "No se pudo copiar el valor al portapapeles (Set-Clipboard).",
      );
    }
    this.received.push(text);
  };
}

interface Harness {
  vault: FakeVault;
  clipboard: SpyCopy;
  deps: CommandDeps;
}

function makeHarness(): Harness {
  const vault = new FakeVault();
  const clipboard = new SpyCopy();
  return { vault, clipboard, deps: { vault, copy: clipboard.copy } };
}

/** Captura un VaultError sincrono y lo devuelve. */
function catchVaultError(fn: () => unknown): VaultError {
  try {
    fn();
  } catch (error) {
    assert.ok(error instanceof VaultError, "esperaba VaultError, llego " + String(error));
    return error;
  }
  assert.fail("esperaba VaultError y no se lanzo");
}

// ---------------------------------------------------------------------------
// parse
// ---------------------------------------------------------------------------

test("parse: /vault y /vault help devuelven help", () => {
  assert.deepEqual(parseVaultCommand("/vault"), { sub: "help" });
  assert.deepEqual(parseVaultCommand("/vault help"), { sub: "help" });
  assert.deepEqual(parseVaultCommand("  /vault   "), { sub: "help" });
  assert.deepEqual(parseVaultCommand("/vault\thelp  "), { sub: "help" });
});

test("parse: status, list, rm y get con y sin campo", () => {
  assert.deepEqual(parseVaultCommand("/vault status"), { sub: "status" });
  assert.deepEqual(parseVaultCommand("/vault list"), { sub: "list" });
  assert.deepEqual(parseVaultCommand("/vault rm github"), { sub: "rm", name: "github" });
  assert.deepEqual(parseVaultCommand("/vault get github"), { sub: "get", name: "github" });
  assert.deepEqual(parseVaultCommand("/vault get github value"), {
    sub: "get",
    name: "github",
    field: "value",
  });
});

test("parse: audit con y sin limite", () => {
  assert.deepEqual(parseVaultCommand("/vault audit"), { sub: "audit" });
  assert.deepEqual(parseVaultCommand("/vault audit 20"), { sub: "audit", limit: 20 });
  assert.deepEqual(parseVaultCommand("/vault audit 1"), { sub: "audit", limit: 1 });
  assert.deepEqual(parseVaultCommand("/vault audit 500"), { sub: "audit", limit: 500 });
});

test("parse: audit rechaza limites fuera de 1..500 y no numericos", () => {
  for (const raw of ["0", "501", "-3", "2.5", "abc", "2 3"]) {
    const error = catchVaultError(() => parseVaultCommand("/vault audit " + raw));
    assert.equal(error.code, "CAMPO_INVALIDO", "codigo inesperado para audit " + raw);
    assert.ok(!error.message.includes("SECRETO"), "el mensaje no debe contener valores");
  }
});

test("parse: options en sus variantes", () => {
  assert.deepEqual(parseVaultCommand("/vault options"), { sub: "options" });
  assert.deepEqual(parseVaultCommand("/vault options redaction on"), {
    sub: "options",
    redaction: true,
  });
  assert.deepEqual(parseVaultCommand("/vault options redaction off"), {
    sub: "options",
    redaction: false,
  });
  assert.deepEqual(parseVaultCommand("/vault options min 8"), {
    sub: "options",
    minRedactLength: 8,
  });
  assert.deepEqual(parseVaultCommand("/vault options redaction off min 10"), {
    sub: "options",
    redaction: false,
    minRedactLength: 10,
  });
  assert.deepEqual(parseVaultCommand("/vault options min 10 redaction on"), {
    sub: "options",
    redaction: true,
    minRedactLength: 10,
  });
});

test("parse: options rechaza valores invalidos", () => {
  for (const raw of ["redaction", "redaction maybe", "min", "min x", "min -1", "foo", "min 6 min"]) {
    const error = catchVaultError(() => parseVaultCommand("/vault options " + raw));
    assert.equal(error.code, "CAMPO_INVALIDO", "codigo inesperado para options " + raw);
    assert.ok(!error.message.includes("maybe"), "el mensaje no debe hacer eco de lo tecleado");
  }
});

test("parse: set con campo=valor (card completo)", () => {
  assert.deepEqual(
    parseVaultCommand(
      "/vault set tarjeta card holder=juan number=4111111111111111 cvv=123 expiry=1228",
    ),
    {
      sub: "set",
      name: "tarjeta",
      type: "card",
      fields: {
        holder: "juan",
        number: "4111111111111111",
        cvv: "123",
        expiry: "1228",
      },
    },
  );
});

test("parse: set con atajo de un solo campo", () => {
  assert.deepEqual(parseVaultCommand("/vault set github token " + SECRETO), {
    sub: "set",
    name: "github",
    type: "token",
    fields: { value: SECRETO },
  });
  assert.deepEqual(parseVaultCommand("/vault set router password " + SECRETO), {
    sub: "set",
    name: "router",
    type: "password",
    fields: { password: SECRETO },
  });
  assert.deepEqual(parseVaultCommand("/vault set clave api_key " + SECRETO), {
    sub: "set",
    name: "clave",
    type: "api_key",
    fields: { value: SECRETO },
  });
  assert.deepEqual(parseVaultCommand("/vault set nota note " + SECRETO), {
    sub: "set",
    name: "nota",
    type: "note",
    fields: { text: SECRETO },
  });
  // El atajo tambien admite el campo explicito con `=`.
  assert.deepEqual(parseVaultCommand("/vault set github token value=" + SECRETO), {
    sub: "set",
    name: "github",
    type: "token",
    fields: { value: SECRETO },
  });
});

test("parse: set parte cada token por el PRIMER igual", () => {
  assert.deepEqual(
    parseVaultCommand("/vault set tarjeta card holder=juan=perez number=4111 cvv=1 expiry=1228"),
    {
      sub: "set",
      name: "tarjeta",
      type: "card",
      fields: { holder: "juan=perez", number: "4111", cvv: "1", expiry: "1228" },
    },
  );
  assert.deepEqual(parseVaultCommand("/vault set datos custom api=" + SECRETO + "=v2"), {
    sub: "set",
    name: "datos",
    type: "custom",
    fields: { api: SECRETO + "=v2" },
  });
});

test("parse: texto normal y /vaultx no son comandos", () => {
  assert.equal(parseVaultCommand("hola, explica que es /vault status"), null);
  assert.equal(parseVaultCommand(""), null);
  assert.equal(parseVaultCommand("   "), null);
  assert.equal(parseVaultCommand("/vaultx"), null);
  assert.equal(parseVaultCommand("/vaultx status"), null);
  assert.equal(parseVaultCommand("/vault-status"), null);
  assert.equal(parseVaultCommand("usa /vault"), null);
});

test("parse: formas invalidas lanzan el error tipado fijo", () => {
  for (const raw of [
    "/vault foo",
    "/vault delete github",
    "/vault help extra",
    "/vault status ahora " + SECRETO,
    "/vault rm",
    "/vault get",
    "/vault set",
    "/vault set github",
  ]) {
    const error = catchVaultError(() => parseVaultCommand(raw));
    assert.equal(error.code, "CAMPO_INVALIDO", "codigo inesperado para " + raw);
    assert.equal(error.message, "Sintaxis no valida. Usa /vault help.");
    assert.ok(!error.message.includes(SECRETO), "el mensaje no debe contener valores");
  }
});

test("parse: valores con espacios se rechazan sugiriendo la TUI", () => {
  const error = catchVaultError(() =>
    parseVaultCommand("/vault set nota note hola mundo " + SECRETO),
  );
  assert.equal(error.code, "CAMPO_INVALIDO");
  assert.ok(error.message.includes("TUI"), "el mensaje debe sugerir la TUI");
  for (const fragmento of ["hola", "mundo", SECRETO]) {
    assert.ok(!error.message.includes(fragmento), "el mensaje no debe hacer eco del valor");
  }

  const otro = catchVaultError(() =>
    parseVaultCommand("/vault set tarjeta card holder=juan " + SECRETO),
  );
  assert.equal(otro.code, "CAMPO_INVALIDO");
  assert.ok(otro.message.includes("TUI"), "el mensaje debe sugerir la TUI");
  assert.ok(!otro.message.includes(SECRETO), "el mensaje no debe contener valores");
  assert.ok(!otro.message.includes("juan"), "el mensaje no debe hacer eco de lo tecleado");
});

test("parse: nombre invalido lanza NOMBRE_INVALIDO sin valor", () => {
  for (const raw of [
    "/vault set -malo token value=" + SECRETO,
    "/vault set MAYUS token value=" + SECRETO,
    "/vault rm " + "n".repeat(65),
    "/vault get " + "n".repeat(65),
  ]) {
    const error = catchVaultError(() => parseVaultCommand(raw));
    assert.equal(error.code, "NOMBRE_INVALIDO", "codigo inesperado para " + raw);
    assert.ok(!error.message.includes(SECRETO), "el mensaje no debe contener valores");
    assert.ok(!error.message.includes("MAYUS"), "el mensaje no debe hacer eco de lo tecleado");
  }
});

test("parse: campo invalido lanza CAMPO_INVALIDO sin valor", () => {
  const error = catchVaultError(() =>
    parseVaultCommand("/vault set github token wrong=" + SECRETO),
  );
  assert.equal(error.code, "CAMPO_INVALIDO");
  assert.ok(error.message.includes("value"), "el mensaje debe listar los campos validos");
  assert.ok(!error.message.includes(SECRETO), "el mensaje no debe contener valores");
  assert.ok(!error.message.includes("wrong"), "el mensaje no debe hacer eco de lo tecleado");

  const custom = catchVaultError(() =>
    parseVaultCommand("/vault set datos custom BAD-FIELD=" + SECRETO),
  );
  assert.equal(custom.code, "CAMPO_INVALIDO");
  assert.ok(!custom.message.includes(SECRETO), "el mensaje no debe contener valores");
  assert.ok(!custom.message.includes("BAD-FIELD"), "el mensaje no debe hacer eco de lo tecleado");

  const obligatorio = catchVaultError(() =>
    parseVaultCommand("/vault set tarjeta card holder=juan"),
  );
  assert.equal(obligatorio.code, "CAMPO_INVALIDO");
  assert.ok(obligatorio.message.includes("number"), "debe nombrar el campo obligatorio (estatico)");

  const sinCampos = catchVaultError(() => parseVaultCommand("/vault set datos custom"));
  assert.equal(sinCampos.code, "CAMPO_INVALIDO");

  const campoGet = catchVaultError(() => parseVaultCommand("/vault get github bad.field"));
  assert.equal(campoGet.code, "CAMPO_INVALIDO");
  assert.ok(!campoGet.message.includes("bad.field"), "el mensaje no debe hacer eco de lo tecleado");
});

test("normalizeType: alias espanoles, mayusculas y tildes", () => {
  const casos: Array<[string, VaultEntryType | null]> = [
    ["password", "password"],
    ["PASSWORD", "password"],
    ["contrasena", "password"],
    ["contraseña", "password"],
    ["Contraseña", "password"],
    ["clave", "password"],
    ["card", "card"],
    ["tarjeta", "card"],
    ["TARJETA", "card"],
    ["Tárjeta", "card"],
    ["note", "note"],
    ["nota", "note"],
    ["NOTA", "note"],
    ["login", "login"],
    ["usuario", "login"],
    ["USUARIO", "login"],
    ["api_key", "api_key"],
    ["apikey", "api_key"],
    ["api-key", "api_key"],
    ["api key", "api_key"],
    ["Api-Key", "api_key"],
    ["token", "token"],
    ["TOKEN", "token"],
    ["custom", "custom"],
    ["personalizado", "custom"],
    ["Personalizado", "custom"],
    ["", null],
    ["tarjetas", null],
    ["tipoInvalido", null],
    ["pass word", null],
  ];
  for (const [raw, esperado] of casos) {
    assert.equal(normalizeType(raw), esperado, "tipo inesperado para " + raw);
  }
});

test("parse: set acepta tipos en espanol (alias normalizados)", () => {
  assert.deepEqual(parseVaultCommand("/vault set x contraseña " + SECRETO), {
    sub: "set",
    name: "x",
    type: "password",
    fields: { password: SECRETO },
  });
  assert.deepEqual(parseVaultCommand("/vault set x TÁRJETA number=4111111111111111"), {
    sub: "set",
    name: "x",
    type: "card",
    fields: { number: "4111111111111111" },
  });
  assert.deepEqual(parseVaultCommand("/vault set x nota hola"), {
    sub: "set",
    name: "x",
    type: "note",
    fields: { text: "hola" },
  });
  assert.deepEqual(parseVaultCommand("/vault set x USUARIO username=u password=p url=h"), {
    sub: "set",
    name: "x",
    type: "login",
    fields: { username: "u", password: "p", url: "h" },
  });
  assert.deepEqual(parseVaultCommand("/vault set x Personalizado campo=" + SECRETO), {
    sub: "set",
    name: "x",
    type: "custom",
    fields: { campo: SECRETO },
  });
});

// ---------------------------------------------------------------------------
// run
// ---------------------------------------------------------------------------

test("run: status/list/audit devuelven notices sin valores", async () => {
  const { vault, deps } = makeHarness();
  await vault.set("github", "token", { value: SECRETO });
  await vault.set("tarjeta", "card", {
    holder: "juan",
    number: "4111111111111111",
    cvv: SECRETO_CVV,
    expiry: "1228",
  });

  const status = await runVaultCommand({ sub: "status" }, deps);
  assert.equal(
    status,
    "[opencode-vault] 2 entradas; cifrado DPAPI activo; redaccion on; archivo fake://vault.enc",
  );
  assert.ok(!status.includes(SECRETO), "el notice no debe contener el valor guardado");

  const list = await runVaultCommand({ sub: "list" }, deps);
  assert.equal(
    list,
    "github (token): value\ntarjeta (card): holder, number, cvv, expiry",
  );
  assert.ok(!list.includes(SECRETO), "el notice no debe contener el valor guardado");
  assert.ok(!list.includes(SECRETO_CVV), "el notice no debe contener el valor guardado");

  await vault.appendAudit({ action: "read", name: "github", field: "value", source: "shell" });
  const audit = await runVaultCommand({ sub: "audit", limit: 1 }, deps);
  assert.match(audit, / read github value shell$/);
  assert.ok(!audit.includes(SECRETO), "el notice no debe contener el valor guardado");
});

test("run: set guarda, audita con source prompt y no filtra el valor", async () => {
  const { vault, deps } = makeHarness();
  const notice = await runVaultCommand(
    { sub: "set", name: "github", type: "token", fields: { value: SECRETO } },
    deps,
  );
  assert.equal(notice, "[opencode-vault] guardado github (token)");
  assert.ok(!notice.includes(SECRETO), "el notice no debe contener el valor guardado");
  assert.equal(await vault.getField("github"), SECRETO, "el valor debe quedar guardado");
  assert.deepEqual(
    vault.auditLog.map((event) => ({ action: event.action, name: event.name, source: event.source })),
    [{ action: "set", name: "github", source: "prompt" }],
  );
});

test("run: rm elimina (o avisa) y audita con source prompt", async () => {
  const { vault, deps } = makeHarness();
  await vault.set("github", "token", { value: SECRETO });

  const notice = await runVaultCommand({ sub: "rm", name: "github" }, deps);
  assert.equal(notice, "[opencode-vault] eliminado github");
  assert.ok(!notice.includes(SECRETO), "el notice no debe contener el valor guardado");

  const otra = await runVaultCommand({ sub: "rm", name: "nadie" }, deps);
  assert.equal(otra, "[opencode-vault] nadie no existia");

  assert.deepEqual(
    vault.auditLog.map((event) => ({ action: event.action, name: event.name, source: event.source })),
    [
      { action: "remove", name: "github", source: "prompt" },
      { action: "remove", name: "nadie", source: "prompt" },
    ],
  );
});

test("run: get copia el valor exacto al portapapeles sin mostrarlo", async () => {
  const { vault, clipboard, deps } = makeHarness();
  await vault.set("github", "token", { value: SECRETO });

  const notice = await runVaultCommand({ sub: "get", name: "github" }, deps);
  assert.deepEqual(clipboard.received, [SECRETO], "copy debe recibir el valor exacto");
  assert.equal(
    notice,
    "[opencode-vault] valor de github (value) copiado al portapapeles",
  );
  assert.ok(!notice.includes(SECRETO), "el notice no debe contener el valor");
  assert.deepEqual(
    vault.auditLog.map((event) => ({ action: event.action, name: event.name, source: event.source })),
    [{ action: "get", name: "github", source: "prompt" }],
  );
  assert.equal(vault.auditLog[0].field, "value", "la auditoria debe registrar el campo");
});

test("run: get con campo explicito usa ese campo", async () => {
  const { vault, clipboard, deps } = makeHarness();
  await vault.set("tarjeta", "card", {
    holder: "juan",
    number: "4111111111111111",
    cvv: SECRETO_CVV,
    expiry: "1228",
  });

  const notice = await runVaultCommand({ sub: "get", name: "tarjeta", field: "cvv" }, deps);
  assert.deepEqual(clipboard.received, [SECRETO_CVV], "copy debe recibir el valor del campo");
  assert.ok(notice.includes("(cvv)"), "el notice debe nombrar el campo");
  assert.ok(!notice.includes(SECRETO_CVV), "el notice no debe contener el valor");
});

test("run: get sobre custom sin campo explicito falla", async () => {
  const { vault, clipboard, deps } = makeHarness();
  await vault.set("datos", "custom", { api: SECRETO });

  const error = await runVaultCommand({ sub: "get", name: "datos" }, deps).then(
    () => null,
    (reason: unknown) => reason,
  );
  assert.ok(error instanceof VaultError, "esperaba VaultError");
  assert.equal(error.code, "CAMPO_INVALIDO");
  assert.ok(!error.message.includes(SECRETO), "el error no debe contener el valor");
  assert.deepEqual(clipboard.received, [], "copy no debe recibir nada");
});

test("run: get inexistente lanza NO_ENCONTRADO", async () => {
  const { deps, clipboard } = makeHarness();
  const error = await runVaultCommand({ sub: "get", name: "fantasma" }, deps).then(
    () => null,
    (reason: unknown) => reason,
  );
  assert.ok(error instanceof VaultError, "esperaba VaultError");
  assert.equal(error.code, "NO_ENCONTRADO");
  assert.deepEqual(clipboard.received, [], "copy no debe recibir nada");
});

test("run: options cambia y devuelve el estado; sin args solo lo devuelve", async () => {
  const { vault, deps } = makeHarness();

  const off = await runVaultCommand({ sub: "options", redaction: false }, deps);
  assert.equal(off, "[opencode-vault] redaccion off; minRedactLength 6");
  assert.equal(vault.options.redaction, false, "la opcion debe aplicarse");

  const min = await runVaultCommand({ sub: "options", minRedactLength: 9 }, deps);
  assert.equal(min, "[opencode-vault] redaccion off; minRedactLength 9");

  const estado = await runVaultCommand({ sub: "options" }, deps);
  assert.equal(estado, "[opencode-vault] redaccion off; minRedactLength 9");
});

test("run: help devuelve la ayuda fija sin secretos", async () => {
  const { deps } = makeHarness();
  const help = await runVaultCommand({ sub: "help" }, deps);
  assert.equal(help, formatHelp());
  assert.ok(help.includes("/vault set"), "la ayuda debe documentar set");
  assert.ok(help.includes("/vault get"), "la ayuda debe documentar get");
  assert.ok(!help.includes(SECRETO), "la ayuda no debe contener valores");
});

test("run: el fallo del portapapeles no filtra el valor", async () => {
  const { vault, clipboard, deps } = makeHarness();
  await vault.set("github", "token", { value: SECRETO });
  clipboard.fail = true;

  const error = await runVaultCommand({ sub: "get", name: "github" }, deps).then(
    () => null,
    (reason: unknown) => reason,
  );
  assert.ok(error instanceof VaultError, "esperaba VaultError");
  assert.ok(!error.message.includes(SECRETO), "el error no debe contener el valor");
});

// ---------------------------------------------------------------------------
// parse + run: subcomando ui
// ---------------------------------------------------------------------------

test("parse: ui con y sin opciones", () => {
  assert.deepEqual(parseVaultCommand("/vault ui"), { sub: "ui", open: true });
  assert.deepEqual(parseVaultCommand("/vault ui --no-open"), { sub: "ui", open: false });
  assert.deepEqual(parseVaultCommand("/vault ui --port 8080"), {
    sub: "ui",
    port: 8080,
    open: true,
  });
  assert.deepEqual(parseVaultCommand("/vault ui --port 0"), { sub: "ui", port: 0, open: true });
  assert.deepEqual(parseVaultCommand("/vault ui --port 1234 --no-open"), {
    sub: "ui",
    port: 1234,
    open: false,
  });
  // Ultima opcion repetida gana.
  assert.deepEqual(parseVaultCommand("/vault ui --no-open --port 7"), {
    sub: "ui",
    port: 7,
    open: false,
  });
});

test("parse: ui rechaza opciones invalidas con error tipado fijo", () => {
  for (const raw of [
    "--port",
    "--port x",
    "--port -1",
    "--port 65536",
    "--port 2 3",
    "--open",
    "extra",
    "--no-open extra",
  ]) {
    const error = catchVaultError(() => parseVaultCommand("/vault ui " + raw));
    assert.equal(error.code, "CAMPO_INVALIDO", "codigo inesperado para ui " + raw);
    // El mensaje es uno de los dos textos fijos: jamas eco de lo tecleado.
    assert.ok(
      error.message === "Sintaxis no valida para ui: usa /vault ui [--port N] [--no-open]." ||
        error.message === 'El valor de "--port" debe ser un entero entre 0 y 65535.',
      "mensaje inesperado: " + error.message,
    );
  }
});

test("run: ui sin startUi lanza el error controlado de variante sin UI", async () => {
  const { deps } = makeHarness();
  const error = await runVaultCommand({ sub: "ui", open: true }, deps).then(
    () => null,
    (reason: unknown) => reason,
  );
  assert.ok(error instanceof VaultError, "esperaba VaultError");
  assert.equal(error.code, "BOVEDA_NO_INICIALIZADA");
  assert.equal(error.message, "Esta instalacion no incluye la UI (variante sin UI).");
});

/** Notices fijos de ui segun {opened, copied}: jamas llevan URL ni secreto. */
const UI_NOTICES: Array<[{ opened: boolean; copied: boolean }, string]> = [
  [
    { opened: true, copied: true },
    "[opencode-vault] UI abierta y URL copiada al portapapeles.",
  ],
  [
    { opened: false, copied: true },
    "[opencode-vault] UI en marcha; URL copiada al portapapeles.",
  ],
  [
    { opened: true, copied: false },
    "[opencode-vault] UI abierta en el navegador.",
  ],
  [
    { opened: false, copied: false },
    "[opencode-vault] UI en marcha, pero no se pudo abrir el navegador ni copiar la URL; arrancala a mano.",
  ],
];

test("run: ui compone el notice segun opened/copied (4 casos, sin URL ni token)", async () => {
  for (const [resultado, esperado] of UI_NOTICES) {
    const { deps } = makeHarness();
    const conUi: CommandDeps = { ...deps, startUi: async () => resultado };
    const nota = await runVaultCommand({ sub: "ui", open: true }, conUi);
    assert.equal(nota, esperado, "notice inesperado para " + JSON.stringify(resultado));
    assert.ok(!nota.includes("http://"), "el notice no debe contener la URL");
    assert.ok(!nota.includes("token"), "el notice no debe contener el secreto de sesion");
    assert.ok(!nota.includes(SECRETO), "el notice no debe contener valores");
  }
});

test("run: ui pasa port y open tal cual a startUi", async () => {
  const llamadas: Array<{ port?: number; open: boolean }> = [];
  const { deps } = makeHarness();
  const conUi: CommandDeps = {
    ...deps,
    startUi: async (opts) => {
      llamadas.push(opts);
      return { opened: opts.open, copied: true };
    },
  };

  await runVaultCommand({ sub: "ui", port: 8080, open: false }, conUi);
  await runVaultCommand({ sub: "ui", open: true }, conUi);
  assert.deepEqual(llamadas, [
    { port: 8080, open: false },
    { port: undefined, open: true },
  ]);
});

test("executeVaultText: un fallo de startUi se traduce en notice de error sin URL", async () => {
  const { deps } = makeHarness();
  const falla: CommandDeps = {
    ...deps,
    startUi: async () => {
      throw new VaultError("BOVEDA_NO_INICIALIZADA", "No se pudo arrancar la UI de la boveda.");
    },
  };
  const nota = await executeVaultText("/vault ui", falla);
  assert.equal(nota, "[opencode-vault] error: No se pudo arrancar la UI de la boveda.");
  assert.ok(!nota.includes("token"), "el notice no debe contener el secreto de sesion");
  assert.ok(!nota.includes("http://"), "el notice no debe contener la URL");
});

// ---------------------------------------------------------------------------
// executeVaultText: entrada unica de los adaptadores (nunca lanza)
// ---------------------------------------------------------------------------

test("executeVaultText: texto que no es comando devuelve null", async () => {
  const { deps } = makeHarness();
  assert.equal(await executeVaultText("hola, explica que es /vault status", deps), null);
  assert.equal(await executeVaultText("", deps), null);
  assert.equal(await executeVaultText("   /vaultx status", deps), null);
});

test("executeVaultText: sintaxis invalida devuelve notice de error sin eco del valor", async () => {
  const { deps } = makeHarness();

  const simple = await executeVaultText("/vault foo", deps);
  assert.equal(simple, "[opencode-vault] error: Sintaxis no valida. Usa /vault help.");

  const conValor = await executeVaultText("/vault status ahora " + SECRETO, deps);
  assert.ok(conValor !== null, "debe haber notice");
  assert.ok(conValor.startsWith("[opencode-vault] error: "), "notice de error");
  assert.ok(!conValor.includes(SECRETO), "el notice no debe contener valores");
});

test("executeVaultText: tipo invalido devuelve notice de error (sin excepcion)", async () => {
  const { vault, deps } = makeHarness();
  const nota = await executeVaultText("/vault set x tipoInvalido " + SECRETO, deps);
  assert.ok(nota !== null, "debe haber notice");
  assert.ok(nota.startsWith("[opencode-vault] error: "), "notice de error");
  assert.ok(
    nota.includes("Tipo de entrada no soportado"),
    "el notice debe describir el fallo con datos estaticos",
  );
  assert.ok(nota.includes("alias"), "el mensaje debe mencionar los alias en espanol");
  assert.ok(!nota.includes(SECRETO), "el notice no debe contener valores");
  assert.equal(vault.entries.size, 0, "no debe guardarse nada");
});

test("executeVaultText: comando valido devuelve el notice normal", async () => {
  const { vault, deps } = makeHarness();
  const nota = await executeVaultText("/vault set github token " + SECRETO, deps);
  assert.equal(nota, "[opencode-vault] guardado github (token)");
  assert.equal(await vault.getField("github"), SECRETO, "el valor debe quedar guardado");
});

test("executeVaultText: un fallo de ejecucion se traduce a notice de error", async () => {
  const { vault, clipboard, deps } = makeHarness();
  await vault.set("github", "token", { value: SECRETO });
  clipboard.fail = true;
  const nota = await executeVaultText("/vault get github", deps);
  assert.equal(
    nota,
    "[opencode-vault] error: No se pudo copiar el valor al portapapeles (Set-Clipboard).",
  );
  assert.ok(!nota.includes(SECRETO), "el notice no debe contener el valor");
});

test("executeVaultText: ui sin startUi se traduce en notice de error", async () => {
  const { deps } = makeHarness();
  const nota = await executeVaultText("/vault ui", deps);
  assert.equal(
    nota,
    "[opencode-vault] error: Esta instalacion no incluye la UI (variante sin UI).",
  );
});

test("executeVaultText: NUNCA lanza, ni con boveda y copia rotas", async () => {
  // Boveda cuyos metodos rechazan con un error NO tipado que lleva el valor:
  // el notice de salida debe ser el texto fijo generico, sin eco.
  const roto = new Proxy({} as Vault, {
    get: () => (..._args: unknown[]) => Promise.reject(new Error("fallo interno " + SECRETO)),
  });
  const deps: CommandDeps = {
    vault: roto,
    copy: async () => {
      throw new Error("fallo de copia " + SECRETO);
    },
  };

  await assert.doesNotReject(() => executeVaultText("hola", deps));
  await assert.doesNotReject(() => executeVaultText("/vault foo", deps));
  await assert.doesNotReject(() => executeVaultText("/vault set x tipoInvalido v", deps));
  await assert.doesNotReject(() => executeVaultText("/vault list", deps));
  await assert.doesNotReject(() => executeVaultText("/vault ui", deps));

  const generico = await executeVaultText("/vault list", deps);
  assert.equal(
    generico,
    "[opencode-vault] error: No se pudo ejecutar el comando de la boveda.",
  );
  assert.ok(!generico.includes(SECRETO), "el notice generico no debe arrastrar el error crudo");
});