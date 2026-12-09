/**
 * opencode-vault — comando /vault escrito en el prompt: parser y ejecutor.
 *
 * El comando /vault de la TUI (tui.tsx) solo existe en la terminal; aqui se
 * resuelve la misma superficie para cuando el usuario escribe `/vault ...`
 * como mensaje del prompt. Lo intercepta el hook `prompt` del servidor
 * (index.ts) ANTES de la admision: sus edits son el input canonico persistido
 * (contrato Q3 de .tmp/vault-api-contract.md), asi que el texto del comando
 * —y el valor que lleve— jamas entra en la sesion ni llega al modelo. Ambos
 * adaptadores usan executeVaultText (la unica via de entrada), que absorbe
 * parse y ejecucion y nunca lanza.
 *
 * Este modulo es PURO: no importa nada del host (ni el paquete de plugins de
 * OpenCode ni modulos de Node). Solo tipos y constantes de ./types.ts y la
 * interfaz Vault de ./vault.ts, que el llamador inyecta junto al
 * portapapeles (CommandDeps).
 *
 * Invariante de seguridad: NINGUN mensaje de este modulo (parser, notices ni
 * errores) incluye valores de la boveda. El unico sitio donde viaja un valor
 * es deps.copy (portapapeles), y su contenido jamas se refleja en el texto
 * devuelto. Los mensajes de error tampoco hacen eco de lo tecleado: un token
 * mal formado podria ser un fragmento de valor.
 */

import { DEFAULT_FIELD, FIELDS, VAULT_NAME_RE, VaultError } from "./types.ts";
import type { VaultEntryType } from "./types.ts";
import type { Vault } from "./vault.ts";

/** Forma tipada del comando /vault, una vez parseado. */
export type VaultCommand =
  | { sub: "help" }
  | { sub: "status" }
  | { sub: "list" }
  | { sub: "audit"; limit?: number }
  | { sub: "rm"; name: string }
  | { sub: "options"; redaction?: boolean; minRedactLength?: number }
  | { sub: "set"; name: string; type: VaultEntryType; fields: Record<string, string> }
  | { sub: "get"; name: string; field?: string }
  | { sub: "ui"; port?: number; open: boolean };

/** Resultado real del arranque de la UI: lo unico que el notice puede afirmar. */
export interface UiOutcome {
  /** true solo si el navegador se ha abierto de verdad. */
  opened: boolean;
  /** true solo si la URL ha quedado copiada y verificada en el portapapeles. */
  copied: boolean;
}

/** Dependencias del ejecutor: la boveda abierta y el copiador de portapapeles. */
export interface CommandDeps {
  vault: Vault;
  copy(text: string): Promise<void>;
  /**
   * Arranca la UI local (servidor de ui/server.ts), abre el navegador y
   * copia su URL al portapapeles, y devuelve lo que de verdad ha ocurrido
   * ({opened, copied}) para que el notice nunca mienta. La URL es una
   * credencial de sesion: este contrato NO la devuelve (el notice lleva
   * texto fijo) ni la registra. Ausente en las instalaciones sin UI: el
   * subcomando `ui` responde entonces con un error controlado.
   */
  startUi?: (opts: { port?: number; open: boolean }) => Promise<UiOutcome>;
}

/** Limites del subcomando audit. */
const AUDIT_MIN = 1;
const AUDIT_MAX = 500;

/** Lista estatica de tipos para mensajes de error (sin eco de lo tecleado). */
const TYPE_LIST = (Object.keys(FIELDS) as VaultEntryType[]).join(", ");

/**
 * Espejo del validador de campos custom de lib/vault.ts (alla no se exporta;
 * igual que el espejo de tui.tsx).
 */
const CUSTOM_FIELD_RE = /^[a-z0-9_]{1,32}$/;

/** Mensaje fijo de forma invalida del comando (sin eco de lo tecleado). */
const SYNTAX_MESSAGE = "Sintaxis no valida. Usa /vault help.";

function syntaxError(): VaultError {
  return new VaultError("CAMPO_INVALIDO", SYNTAX_MESSAGE);
}

function nombreInvalido(): VaultError {
  return new VaultError(
    "NOMBRE_INVALIDO",
    "Nombre de entrada invalido (minusculas, digitos, guion o guion bajo; 1-64 caracteres).",
  );
}

/**
 * Token sin `=` donde se esperaba un par campo=valor: o el usuario olvido el
 * `=` o el valor llevaba espacios (el split los trocea). Mensaje que cubre
 * ambos casos y sugiere la TUI, SIN eco del token (podria ser un valor).
 */
function formatoCampo(): VaultError {
  return new VaultError(
    "CAMPO_INVALIDO",
    "Cada campo va como campo=valor y los valores no admiten espacios en este canal; usa la TUI (/vault con dialogos) para valores con espacios.",
  );
}

/**
 * Alias de tipos de entrada, incluidos los espanoles. La clave se busca ya
 * normalizada (minusculas y sin tildes), asi que "contrasena", "contrasena"
 * con enye y "Contrasena" con tilde casan todas en la misma entrada.
 */
const TYPE_ALIASES: Readonly<Record<string, VaultEntryType>> = {
  password: "password",
  contrasena: "password",
  clave: "password",
  card: "card",
  tarjeta: "card",
  note: "note",
  nota: "note",
  login: "login",
  usuario: "login",
  api_key: "api_key",
  apikey: "api_key",
  "api-key": "api_key",
  "api key": "api_key",
  token: "token",
  custom: "custom",
  personalizado: "custom",
};

/**
 * Normaliza un tipo tecleado a su tipo canonico, o null si no se conoce.
 * Sin dependencias: minusculas + strip de diacriticos (NFD) antes de mirar
 * el mapa de alias. No hace eco del texto tecleado en ningun mensaje.
 */
export function normalizeType(raw: string): VaultEntryType | null {
  const key = raw.toLowerCase().normalize("NFD").replace(/\p{Diacritic}/gu, "");
  return Object.prototype.hasOwnProperty.call(TYPE_ALIASES, key) ? TYPE_ALIASES[key] : null;
}

/** Tipos de un unico campo (password, api_key, token, note): admiten atajo. */
function isSingleFieldType(type: VaultEntryType): boolean {
  return FIELDS[type].length === 1;
}

function isValidFieldName(type: VaultEntryType, field: string): boolean {
  if (type === "custom") return CUSTOM_FIELD_RE.test(field);
  return FIELDS[type].includes(field);
}

/** Mensaje de campo invalido: solo datos estaticos del catalogo. */
function fieldError(type: VaultEntryType): string {
  if (type === "custom") {
    return "Nombre de campo custom invalido (minusculas, digitos o guion bajo; 1-32 caracteres).";
  }
  return (
    'Campo no permitido para el tipo "' + type + '" (validos: ' + FIELDS[type].join(", ") + ")."
  );
}

/**
 * Valida el campo por defecto del tipo (DEFAULT_FIELD) con las mismas reglas
 * que lib/vault.ts: obligatorio y no vacio salvo en custom, que exige al
 * menos un campo propio. Devuelve los campos tal cual.
 */
function validateRequired(
  type: VaultEntryType,
  fields: Record<string, string>,
): Record<string, string> {
  const required = DEFAULT_FIELD[type];
  if (required === null) {
    if (Object.keys(fields).length === 0) {
      throw new VaultError("CAMPO_INVALIDO", "Una entrada custom necesita al menos un campo.");
    }
    return fields;
  }
  const value = fields[required];
  if (typeof value !== "string" || value.length === 0) {
    throw new VaultError(
      "CAMPO_INVALIDO",
      'Falta el campo obligatorio "' + required + '" para el tipo "' + type + '".',
    );
  }
  return fields;
}

/**
 * Campos de `set`: tokens `campo=valor` partidos por el PRIMER `=` (el resto
 * del token puede contener `=`). Atajo para tipos de un unico campo
 * (password, api_key, token, note): un solo token sin `=` es el valor.
 */
function parseSetFields(type: VaultEntryType, tokens: string[]): Record<string, string> {
  const fields: Record<string, string> = {};

  if (tokens.length === 1 && !tokens[0].includes("=")) {
    if (isSingleFieldType(type)) {
      fields[FIELDS[type][0]] = tokens[0];
      return validateRequired(type, fields);
    }
    // Token suelto en un tipo multicampo: casi seguro un valor con espacios
    // troceado por el split (o un campo sin `=`). Sin eco del token.
    throw formatoCampo();
  }

  for (const token of tokens) {
    const eq = token.indexOf("=");
    if (eq === -1) throw formatoCampo();
    const field = token.slice(0, eq);
    const value = token.slice(eq + 1);
    if (!isValidFieldName(type, field)) {
      throw new VaultError("CAMPO_INVALIDO", fieldError(type));
    }
    fields[field] = value;
  }
  return validateRequired(type, fields);
}

function parseSet(rest: string[]): VaultCommand {
  if (rest.length < 2) throw syntaxError();
  const name = rest[0];
  if (!VAULT_NAME_RE.test(name)) throw nombreInvalido();
  const type = normalizeType(rest[1]);
  if (type === null) {
    throw new VaultError(
      "CAMPO_INVALIDO",
      "Tipo de entrada no soportado (validos: " +
        TYPE_LIST +
        "; alias: contrasena, clave, usuario, nota, tarjeta, personalizado, apikey).",
    );
  }
  return { sub: "set", name, type, fields: parseSetFields(type, rest.slice(2)) };
}

function parseRm(rest: string[]): VaultCommand {
  if (rest.length !== 1) throw syntaxError();
  const name = rest[0];
  if (!VAULT_NAME_RE.test(name)) throw nombreInvalido();
  return { sub: "rm", name };
}

function parseGet(rest: string[]): VaultCommand {
  if (rest.length < 1 || rest.length > 2) throw syntaxError();
  const name = rest[0];
  if (!VAULT_NAME_RE.test(name)) throw nombreInvalido();
  if (rest.length === 1) return { sub: "get", name };
  const field = rest[1];
  if (!CUSTOM_FIELD_RE.test(field)) {
    throw new VaultError(
      "CAMPO_INVALIDO",
      "Nombre de campo invalido (minusculas, digitos o guion bajo; 1-32 caracteres).",
    );
  }
  return { sub: "get", name, field };
}

function parseAudit(rest: string[]): VaultCommand {
  if (rest.length === 0) return { sub: "audit" };
  if (rest.length > 1) throw syntaxError();
  const raw = rest[0];
  const limit = /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
  if (!Number.isSafeInteger(limit) || limit < AUDIT_MIN || limit > AUDIT_MAX) {
    throw new VaultError(
      "CAMPO_INVALIDO",
      "Limite de auditoria invalido: usa un entero entre " + AUDIT_MIN + " y " + AUDIT_MAX + ".",
    );
  }
  return { sub: "audit", limit };
}

/** `options [redaction on|off] [min <n>]`, en cualquier orden; ultimo gana. */
function parseOptions(rest: string[]): VaultCommand {
  const cmd: { sub: "options"; redaction?: boolean; minRedactLength?: number } = { sub: "options" };
  let i = 0;
  while (i < rest.length) {
    const key = rest[i];
    const raw = rest[i + 1];
    if (key === "redaction") {
      if (raw !== "on" && raw !== "off") {
        throw new VaultError("CAMPO_INVALIDO", 'El valor de "redaction" debe ser on u off.');
      }
      cmd.redaction = raw === "on";
    } else if (key === "min") {
      const value = raw !== undefined && /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
      if (!Number.isSafeInteger(value) || value < 0) {
        throw new VaultError(
          "CAMPO_INVALIDO",
          'El valor de "min" debe ser un entero mayor o igual que 0.',
        );
      }
      cmd.minRedactLength = value;
    } else {
      throw new VaultError(
        "CAMPO_INVALIDO",
        "Sintaxis no valida para options: usa /vault options [redaction on|off] [min <n>].",
      );
    }
    i += 2;
  }
  return cmd;
}

/**
 * `ui [--port N] [--no-open]`: por defecto elige un puerto libre y abre el
 * navegador. Ultima opcion repetida gana; cualquier otro token es error de
 * sintaxis (sin eco de lo tecleado).
 */
function parseUi(rest: string[]): VaultCommand {
  const cmd: { sub: "ui"; port?: number; open: boolean } = { sub: "ui", open: true };
  let i = 0;
  while (i < rest.length) {
    const key = rest[i];
    if (key === "--no-open") {
      cmd.open = false;
      i += 1;
    } else if (key === "--port") {
      const raw = rest[i + 1];
      const value = raw !== undefined && /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
      if (!Number.isSafeInteger(value) || value < 0 || value > 65535) {
        throw new VaultError(
          "CAMPO_INVALIDO",
          'El valor de "--port" debe ser un entero entre 0 y 65535.',
        );
      }
      cmd.port = value;
      i += 2;
    } else {
      throw new VaultError(
        "CAMPO_INVALIDO",
        "Sintaxis no valida para ui: usa /vault ui [--port N] [--no-open].",
      );
    }
  }
  return cmd;
}

/**
 * Parsea un comando /vault escrito en el prompt.
 *
 * Devuelve null si el texto (ya trim) no empieza por `/vault` seguido de
 * espacio o fin: cualquier otro mensaje es prompt normal. Un `/vault` mal
 * formado lanza VaultError con mensaje SIN valores ni eco de lo tecleado.
 */
export function parseVaultCommand(text: string): VaultCommand | null {
  const trimmed = text.trim();
  if (!/^\/vault(?=\s|$)/.test(trimmed)) return null;

  const tokens = trimmed.split(/\s+/).filter((token) => token.length > 0);
  const args = tokens.slice(1); // tokens[0] es "/vault" por el regex anterior.

  if (args.length === 0) return { sub: "help" };
  const sub = args[0];
  const rest = args.slice(1);

  if (sub === "help") {
    if (rest.length === 0) return { sub: "help" };
    throw syntaxError();
  }
  if (sub === "status" || sub === "list") {
    if (rest.length === 0) return { sub };
    throw syntaxError();
  }
  if (sub === "audit") return parseAudit(rest);
  if (sub === "rm") return parseRm(rest);
  if (sub === "get") return parseGet(rest);
  if (sub === "set") return parseSet(rest);
  if (sub === "options") return parseOptions(rest);
  if (sub === "ui") return parseUi(rest);
  throw syntaxError();
}

/** Ayuda fija de /vault (sin secretos): la misma para la TUI y el prompt. */
export function formatHelp(): string {
  return [
    "[opencode-vault] Comandos /vault (escribelos como mensaje):",
    "  /vault                          Esta ayuda",
    "  /vault status                   Entradas, cifrado, redaccion y archivo",
    "  /vault list                     Nombres, tipos y campos (nunca valores)",
    "  /vault audit [n]                Ultimos n eventos de auditoria (1-500)",
    "  /vault set <nombre> <tipo> <campo>=<valor> ...",
    "  /vault set <nombre> <password|api_key|token|note> <valor>",
    "  /vault get <nombre> [campo]     Copia el valor al portapapeles (sin mostrarlo)",
    "  /vault rm <nombre>              Elimina una entrada",
    "  /vault options [redaction on|off] [min <n>]",
    "  /vault ui [--port N] [--no-open]  UI local en el navegador (variante con UI)",
    "Tipos: password (contrasena), api_key, token, login (usuario), note (nota), card (tarjeta), custom.",
    "Los valores no admiten espacios en este canal; para eso usa la TUI (/vault).",
  ].join("\n");
}

async function runStatus(vault: Vault): Promise<string> {
  const state = await vault.status();
  return (
    "[opencode-vault] " +
    state.entries +
    " entradas; cifrado DPAPI activo; redaccion " +
    (state.options.redaction ? "on" : "off") +
    "; archivo " +
    state.file
  );
}

async function runList(vault: Vault): Promise<string> {
  const entries = await vault.list();
  if (entries.length === 0) return "[opencode-vault] sin entradas";
  return entries
    .map((entry) => entry.name + " (" + entry.type + "): " + entry.fields.join(", "))
    .join("\n");
}

async function runAudit(vault: Vault, limit?: number): Promise<string> {
  const events = await vault.audit(limit);
  if (events.length === 0) return "[opencode-vault] sin eventos de auditoria";
  return events
    .map(
      (event) =>
        event.ts + " " + event.action + " " + event.name + " " + (event.field ?? "-") + " " + event.source,
    )
    .join("\n");
}

async function runSet(
  vault: Vault,
  cmd: { name: string; type: VaultEntryType; fields: Record<string, string> },
): Promise<string> {
  await vault.set(cmd.name, cmd.type, cmd.fields);
  await vault.appendAudit({ action: "set", name: cmd.name, source: "prompt" });
  return "[opencode-vault] guardado " + cmd.name + " (" + cmd.type + ")";
}

async function runRm(vault: Vault, name: string): Promise<string> {
  const removed = await vault.remove(name);
  await vault.appendAudit({ action: "remove", name, source: "prompt" });
  return removed
    ? "[opencode-vault] eliminado " + name
    : "[opencode-vault] " + name + " no existia";
}

async function runGet(deps: CommandDeps, name: string, field?: string): Promise<string> {
  const entry = await deps.vault.get(name);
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
  const value = await deps.vault.getField(name, target);
  // La lectura se audita SIEMPRE (aunque el portapapeles falle despues).
  await deps.vault.appendAudit({ action: "get", name, field: target, source: "prompt" });
  await deps.copy(value);
  return "[opencode-vault] valor de " + name + " (" + target + ") copiado al portapapeles";
}

async function runOptions(
  vault: Vault,
  cmd: { redaction?: boolean; minRedactLength?: number },
): Promise<string> {
  if (cmd.redaction !== undefined) await vault.setOption("redaction", cmd.redaction);
  if (cmd.minRedactLength !== undefined) {
    await vault.setOption("minRedactLength", cmd.minRedactLength);
  }
  const options = await vault.getOptions();
  return (
    "[opencode-vault] redaccion " +
    (options.redaction ? "on" : "off") +
    "; minRedactLength " +
    options.minRedactLength
  );
}

/**
 * Notices fijos de ui segun el resultado {opened, copied}. Son texto fijo:
 * la URL con su secreto de sesion es una credencial y jamas entra en el
 * prompt persistido ni llega al modelo.
 */
const UI_NOTICE_AMBOS = "[opencode-vault] UI abierta y URL copiada al portapapeles.";
const UI_NOTICE_COPIADA = "[opencode-vault] UI en marcha; URL copiada al portapapeles.";
const UI_NOTICE_ABIERTA = "[opencode-vault] UI abierta en el navegador.";
const UI_NOTICE_NINGUNO =
  "[opencode-vault] UI en marcha, pero no se pudo abrir el navegador ni copiar la URL; arrancala a mano.";

/**
 * Arranca la UI local (solo en instalaciones con UI) y compone un notice
 * HONESTO segun lo que de verdad ha ocurrido: si el navegador se abrio y si
 * la URL quedo copiada y verificada en el portapapeles. Sin deps.startUi
 * lanza el error controlado de variante sin UI; si startUi falla, devuelve
 * el notice de error controlado (tambien sin URL). La URL viaja solo al
 * navegador y al portapapeles (lo gestiona el startUi del llamador), jamas
 * al prompt persistido ni al modelo.
 */
async function runUi(
  deps: CommandDeps,
  cmd: { port?: number; open: boolean },
): Promise<string> {
  if (deps.startUi === undefined) {
    throw new VaultError(
      "BOVEDA_NO_INICIALIZADA",
      "Esta instalacion no incluye la UI (variante sin UI).",
    );
  }
  let outcome: UiOutcome;
  try {
    outcome = await deps.startUi({ port: cmd.port, open: cmd.open });
  } catch (error) {
    return "[opencode-vault] error: " + mensajeSeguro(error);
  }
  if (outcome.opened && outcome.copied) return UI_NOTICE_AMBOS;
  if (outcome.copied) return UI_NOTICE_COPIADA;
  if (outcome.opened) return UI_NOTICE_ABIERTA;
  return UI_NOTICE_NINGUNO;
}

/**
 * Ejecuta un comando parseado y devuelve el notice para el prompt.
 *
 * Los notices jamas contienen valores: el unico valor que sale de la boveda
 * va a deps.copy (portapapeles) en `get` y no se refleja en el texto. Los
 * errores (VaultError, siempre sin valores) se propagan al llamador.
 */
export async function runVaultCommand(cmd: VaultCommand, deps: CommandDeps): Promise<string> {
  switch (cmd.sub) {
    case "help":
      return formatHelp();
    case "status":
      return runStatus(deps.vault);
    case "list":
      return runList(deps.vault);
    case "audit":
      return runAudit(deps.vault, cmd.limit);
    case "set":
      return runSet(deps.vault, cmd);
    case "rm":
      return runRm(deps.vault, cmd.name);
    case "get":
      return runGet(deps, cmd.name, cmd.field);
    case "options":
      return runOptions(deps.vault, cmd);
    case "ui":
      return runUi(deps, cmd);
  }
}

/**
 * Mensaje seguro para el notice de error de un comando /vault fallido: solo
 * pasan mensajes de VaultError (disenados sin valores ni eco de lo tecleado);
 * cualquier otro error se resume en texto fijo para que nada pueda colarse
 * en el prompt persistido.
 */
function mensajeSeguro(error: unknown): string {
  if (error instanceof VaultError) return error.message;
  return "No se pudo ejecutar el comando de la boveda.";
}

/**
 * Punto UNICO de entrada de los adaptadores (hook prompt y comando del
 * servidor de index.ts): parsea y ejecuta un `/vault ...` escrito como texto
 * y devuelve el notice listo para sustituir el texto original.
 *
 * - Texto que no es un comando /vault -> null (el llamador lo trata como
 *   prompt normal).
 * - Cualquier fallo (sintaxis o ejecucion) -> "[opencode-vault] error: " +
 *   mensajeSeguro(error).
 * - NUNCA lanza: parse y ejecucion van tras su propio try/catch, asi que ni
 *   un VaultError de sintaxis puede escapar hacia el host (regresion del 500
 *   en /api/session/:id/command) ni un fallo de la boveda rompe el prompt.
 */
export async function executeVaultText(
  text: string,
  deps: CommandDeps,
): Promise<string | null> {
  let cmd: VaultCommand | null;
  try {
    cmd = parseVaultCommand(text);
  } catch (error) {
    return "[opencode-vault] error: " + mensajeSeguro(error);
  }
  if (cmd === null) return null;
  try {
    return await runVaultCommand(cmd, deps);
  } catch (error) {
    return "[opencode-vault] error: " + mensajeSeguro(error);
  }
}