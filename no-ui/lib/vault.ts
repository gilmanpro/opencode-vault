/**
 * opencode-vault â€” almacenamiento cifrado, CRUD, auditoria y cache en memoria.
 *
 * El archivo vault.enc contiene la base64 de UN unico blob cifrado cuyo
 * contenido en claro es un VaultFile en JSON UTF-8. Todo lo que entra o sale
 * de disco pasa por VaultCryptoLike, de modo que este modulo no depende del
 * harness ni de DPAPI (inyectable y testeable con un cifrado falso).
 *
 * Invariantes:
 * - Los valores jamas aparecen en errores, auditoria ni listados.
 * - La escritura es atomica: temporal + rename encima.
 * - El descifrado ocurre una sola vez por version de archivo (mtime + size).
 */

import { promises as fs } from "node:fs";
import { randomBytes } from "node:crypto";
import { join, resolve } from "node:path";
import {
  DEFAULT_FIELD,
  DEFAULT_OPTIONS,
  FIELDS,
  VAULT_NAME_RE,
  VaultError,
} from "./types.ts";
import type {
  AuditEvent,
  VaultEntry,
  VaultEntryType,
  VaultFile,
  VaultOptions,
} from "./types.ts";

/** Cifrado inyectable: DPAPI en produccion, un falso en los tests. */
export interface VaultCryptoLike {
  protect(data: Buffer): Promise<string>;
  unprotect(b64: string): Promise<Buffer>;
  readonly kind: string;
}

/** Entrada tal como la ve un listado: jamas incluye valores. */
export interface VaultListedEntry {
  name: string;
  type: VaultEntryType;
  fields: readonly string[];
}

/** Estado resumido de la boveda. */
export interface VaultStatus {
  entries: number;
  encrypted: true;
  file: string;
  options: VaultOptions;
}

/** API publica del almacen. */
export interface Vault {
  get(name: string): Promise<VaultEntry>;
  getField(name: string, field?: string): Promise<string>;
  set(
    name: string,
    type: VaultEntryType,
    fields: Record<string, string>,
    meta?: Record<string, string>,
  ): Promise<VaultEntry>;
  remove(name: string): Promise<boolean>;
  list(): Promise<VaultListedEntry[]>;
  status(): Promise<VaultStatus>;
  audit(limit?: number): Promise<AuditEvent[]>;
  appendAudit(event: Omit<AuditEvent, "ts">): Promise<void>;
  getOptions(): Promise<VaultOptions>;
  setOption<K extends keyof VaultOptions>(key: K, value: VaultOptions[K]): Promise<VaultOptions>;
  listValues(): Promise<Array<{ name: string; field: string; value: string }>>;
}

const VAULT_FILE = "vault.enc";
const OPTIONS_FILE = "options.json";
const GITIGNORE_FILE = ".gitignore";
/** Contenido exacto del .gitignore del directorio de datos. */
const GITIGNORE_CONTENT = "*\n!.gitignore\n";
/** Prefijo de los temporales de writeAtomic para vault.enc. */
const TEMP_MARKER = VAULT_FILE + ".tmp-";
const AUDIT_FILE = "audit.jsonl";
const AUDIT_MAX_BYTES = 1024 * 1024;
const CUSTOM_FIELD_RE = /^[a-z0-9_]{1,32}$/;
const TYPE_LIST = (Object.keys(FIELDS) as VaultEntryType[]).join(", ");
const ACTIONS: readonly AuditEvent["action"][] = ["set", "get", "remove", "read", "status"];

function isEntryType(value: string): value is VaultEntryType {
  return Object.prototype.hasOwnProperty.call(FIELDS, value);
}

function isVaultFile(value: unknown): value is VaultFile {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as { version?: unknown; entries?: unknown };
  return (
    candidate.version === 1 &&
    typeof candidate.entries === "object" &&
    candidate.entries !== null &&
    !Array.isArray(candidate.entries)
  );
}

function isAuditEvent(value: unknown): value is AuditEvent {
  if (typeof value !== "object" || value === null) return false;
  const event = value as Record<string, unknown>;
  return (
    typeof event.ts === "string" &&
    typeof event.name === "string" &&
    typeof event.source === "string" &&
    typeof event.action === "string" &&
    ACTIONS.includes(event.action as AuditEvent["action"]) &&
    (event.field === undefined || typeof event.field === "string")
  );
}

/** Copia profunda de una entrada para que el llamador no mute la cache. */
function copyEntry(entry: VaultEntry): VaultEntry {
  const copy: VaultEntry = {
    type: entry.type,
    fields: { ...entry.fields },
    created: entry.created,
    updated: entry.updated,
  };
  if (entry.meta !== undefined) copy.meta = { ...entry.meta };
  return copy;
}

/** Nombres de campo en orden canonico del tipo; extras al final y ordenados. */
function fieldNames(entry: VaultEntry): string[] {
  const present = Object.keys(entry.fields);
  const canonical = FIELDS[entry.type] ?? [];
  const ordered: string[] = [];
  for (const field of canonical) {
    if (present.includes(field)) ordered.push(field);
  }
  for (const field of present.slice().sort()) {
    if (!ordered.includes(field)) ordered.push(field);
  }
  return ordered;
}

function sanitizeOptions(value: unknown): VaultOptions {
  const options: VaultOptions = { ...DEFAULT_OPTIONS };
  if (typeof value === "object" && value !== null) {
    const raw = value as { redaction?: unknown; minRedactLength?: unknown };
    if (typeof raw.redaction === "boolean") options.redaction = raw.redaction;
    if (
      typeof raw.minRedactLength === "number" &&
      Number.isFinite(raw.minRedactLength) &&
      raw.minRedactLength >= 0
    ) {
      options.minRedactLength = Math.floor(raw.minRedactLength);
    }
  }
  return options;
}

function isEnoent(error: unknown): boolean {
  return (error as NodeJS.ErrnoException | undefined)?.code === "ENOENT";
}

/**
 * Abre (o estrena) la boveda de un directorio. No toca disco hasta la primera
 * operacion; entonces el directorio se crea recursivamente si falta, se
 * protege con .gitignore (si no habia uno) y se limpian temporales huerfanos.
 */
export function openVault(input: { dir: string; crypto: VaultCryptoLike }): Vault {
  const dir = resolve(input.dir);
  const crypto = input.crypto;
  const vaultPath = join(dir, VAULT_FILE);
  const optionsPath = join(dir, OPTIONS_FILE);
  const auditPath = join(dir, AUDIT_FILE);

  let cache: { file: VaultFile; mtimeMs: number; size: number } | null = null;
  let dirReady: Promise<void> | null = null;
  let tail: Promise<unknown> = Promise.resolve();

  /**
   * Escribe dir/.gitignore (ignora todo salvo el propio archivo) si todavia no
   * existe. Usa flag "wx": nunca sobrescribe uno del usuario y soporta carreras
   * entre procesos. Best-effort: un fallo al crearlo no impide usar la boveda.
   */
  async function ensureGitignore(): Promise<void> {
    try {
      await fs.writeFile(join(dir, GITIGNORE_FILE), GITIGNORE_CONTENT, {
        encoding: "utf8",
        flag: "wx",
      });
    } catch {
      // EEXIST (ya existe) u otro fallo: se respeta el archivo actual.
    }
  }

  /**
   * Borra residuos vault.enc.tmp-* de escrituras atomicas interrumpidas.
   * Solo ese patron, best-effort: cualquier fallo se ignora.
   */
  async function cleanupTemporaries(): Promise<void> {
    let names: string[];
    try {
      names = await fs.readdir(dir);
    } catch {
      return;
    }
    for (const name of names) {
      if (!name.startsWith(TEMP_MARKER)) continue;
      try {
        await fs.rm(join(dir, name), { force: true });
      } catch {
        // Un residuo imborrable no debe impedir abrir la boveda.
      }
    }
  }

  function ensureDir(): Promise<void> {
    if (dirReady === null) {
      dirReady = fs
        .mkdir(dir, { recursive: true })
        .then(() => ensureGitignore())
        .then(() => cleanupTemporaries())
        .catch((error: unknown) => {
          dirReady = null;
          throw error;
        });
    }
    return dirReady;
  }

  /** Serializa mutaciones para que dos set concurrentes no se pisen. */
  function serialize<T>(operation: () => Promise<T>): Promise<T> {
    const run = tail.then(operation, operation);
    tail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  async function decryptBlob(b64: string): Promise<VaultFile> {
    if (b64.length === 0) {
      throw new VaultError("ERROR_CIFRADO", "vault.enc esta vacio.");
    }
    let plain: Buffer;
    try {
      plain = await crypto.unprotect(b64);
    } catch {
      throw new VaultError("ERROR_CIFRADO", "No se pudo descifrar vault.enc con el cifrado disponible.");
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(plain.toString("utf8"));
    } catch {
      throw new VaultError("ERROR_CIFRADO", "El contenido descifrado de vault.enc no es JSON valido.");
    }
    if (!isVaultFile(parsed)) {
      throw new VaultError("ERROR_CIFRADO", "El contenido descifrado de vault.enc no tiene el formato esperado.");
    }
    return parsed;
  }

  /** Carga la boveda respetando la cache por mtime/size. */
  async function loadFile(): Promise<VaultFile> {
    let stat;
    try {
      stat = await fs.stat(vaultPath);
    } catch (error) {
      if (isEnoent(error)) {
        cache = null;
        return { version: 1, entries: {} };
      }
      throw error;
    }
    if (cache !== null && cache.mtimeMs === stat.mtimeMs && cache.size === stat.size) {
      return cache.file;
    }
    const raw = await fs.readFile(vaultPath, "utf8");
    const file = await decryptBlob(raw.trim());
    cache = { file, mtimeMs: stat.mtimeMs, size: stat.size };
    return file;
  }

  async function writeAtomic(target: string, content: string): Promise<void> {
    await ensureDir();
    const tmp = target + ".tmp-" + process.pid + "-" + randomBytes(6).toString("hex");
    await fs.writeFile(tmp, content, "utf8");
    try {
      await fs.rename(tmp, target);
    } catch (error) {
      await fs.rm(tmp, { force: true }).catch(() => undefined);
      throw error;
    }
  }

  async function saveFile(file: VaultFile): Promise<void> {
    let b64: string;
    try {
      const protectedBlob = await crypto.protect(Buffer.from(JSON.stringify(file), "utf8"));
      b64 = protectedBlob.trim();
    } catch {
      throw new VaultError("ERROR_CIFRADO", "No se pudo cifrar la boveda.");
    }
    if (b64.length === 0) {
      throw new VaultError("ERROR_CIFRADO", "El cifrado devolvio un blob vacio.");
    }
    await writeAtomic(vaultPath, b64);
    try {
      const stat = await fs.stat(vaultPath);
      cache = { file, mtimeMs: stat.mtimeMs, size: stat.size };
    } catch {
      cache = null;
    }
  }

  function validateType(type: string): VaultEntryType {
    if (!isEntryType(type)) {
      throw new VaultError(
        "CAMPO_INVALIDO",
        "Tipo de entrada no soportado (validos: " + TYPE_LIST + ").",
      );
    }
    return type;
  }

  function validateFields(type: VaultEntryType, fields: Record<string, string>): void {
    if (typeof fields !== "object" || fields === null || Array.isArray(fields)) {
      throw new VaultError("CAMPO_INVALIDO", "Los campos deben ser un objeto de pares nombre/valor.");
    }
    const names = Object.keys(fields);
    if (type === "custom") {
      if (names.length === 0) {
        throw new VaultError("CAMPO_INVALIDO", "Una entrada custom necesita al menos un campo.");
      }
      for (const name of names) {
        if (!CUSTOM_FIELD_RE.test(name)) {
          throw new VaultError(
            "CAMPO_INVALIDO",
            "Nombre de campo custom invalido (minusculas, digitos o guion bajo; 1-32 caracteres).",
          );
        }
      }
    } else {
      const allowed = FIELDS[type];
      for (const name of names) {
        if (!allowed.includes(name)) {
          throw new VaultError(
            "CAMPO_INVALIDO",
            'Campo "' + name + '" no permitido para el tipo "' + type + '" (validos: ' + allowed.join(", ") + ").",
          );
        }
      }
    }
    for (const name of names) {
      if (typeof fields[name] !== "string") {
        throw new VaultError("CAMPO_INVALIDO", 'El valor del campo "' + name + '" debe ser texto.');
      }
    }
    const required = DEFAULT_FIELD[type];
    if (required !== null) {
      const value = fields[required];
      if (typeof value !== "string" || value.length === 0) {
        throw new VaultError(
          "CAMPO_INVALIDO",
          'Falta el campo obligatorio "' + required + '" para el tipo "' + type + '".',
        );
      }
    }
  }

  async function getOptions(): Promise<VaultOptions> {
    await ensureDir();
    try {
      const raw = await fs.readFile(optionsPath, "utf8");
      return sanitizeOptions(JSON.parse(raw));
    } catch (error) {
      if (isEnoent(error) || error instanceof SyntaxError) return { ...DEFAULT_OPTIONS };
      throw error;
    }
  }

  async function rotateAuditIfNeeded(): Promise<void> {
    let stat;
    try {
      stat = await fs.stat(auditPath);
    } catch (error) {
      if (isEnoent(error)) return;
      throw error;
    }
    if (stat.size <= AUDIT_MAX_BYTES) return;
    await fs.rename(auditPath, auditPath + ".1");
  }

  async function get(name: string): Promise<VaultEntry> {
    await ensureDir();
    const file = await loadFile();
    const entry = file.entries[name];
    if (entry === undefined) {
      throw new VaultError("NO_ENCONTRADO", 'No existe la entrada "' + name + '" en la boveda.');
    }
    return copyEntry(entry);
  }

  async function getField(name: string, field?: string): Promise<string> {
    const entry = await get(name);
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
    if (!Object.prototype.hasOwnProperty.call(entry.fields, target)) {
      throw new VaultError(
        "CAMPO_INVALIDO",
        'La entrada "' + name + '" no tiene el campo "' + target + '".',
      );
    }
    const value = entry.fields[target];
    if (typeof value !== "string") {
      throw new VaultError("CAMPO_INVALIDO", 'El campo "' + target + '" de la entrada no es texto.');
    }
    return value;
  }

  async function set(
    name: string,
    type: VaultEntryType,
    fields: Record<string, string>,
    meta?: Record<string, string>,
  ): Promise<VaultEntry> {
    if (!VAULT_NAME_RE.test(name)) {
      throw new VaultError(
        "NOMBRE_INVALIDO",
        "Nombre de entrada invalido (minusculas, digitos, guion o guion bajo; 1-64 caracteres).",
      );
    }
    const entryType = validateType(type);
    validateFields(entryType, fields);

    return serialize(async () => {
      await ensureDir();
      const file = await loadFile();
      const previous = file.entries[name];
      const now = new Date().toISOString();
      const entry: VaultEntry = {
        type: entryType,
        fields: { ...fields },
        created: previous !== undefined ? previous.created : now,
        updated: now,
      };
      const nextMeta = meta === undefined ? previous?.meta : meta;
      if (nextMeta !== undefined) entry.meta = { ...nextMeta };
      const next: VaultFile = { version: 1, entries: { ...file.entries, [name]: entry } };
      await saveFile(next);
      return copyEntry(entry);
    });
  }

  async function remove(name: string): Promise<boolean> {
    return serialize(async () => {
      await ensureDir();
      const file = await loadFile();
      if (!Object.prototype.hasOwnProperty.call(file.entries, name)) return false;
      const entries = { ...file.entries };
      delete entries[name];
      await saveFile({ version: 1, entries });
      return true;
    });
  }

  async function list(): Promise<VaultListedEntry[]> {
    await ensureDir();
    const file = await loadFile();
    const listed: VaultListedEntry[] = [];
    for (const name of Object.keys(file.entries).sort()) {
      const entry = file.entries[name];
      if (entry === undefined) continue;
      listed.push({ name, type: entry.type, fields: fieldNames(entry) });
    }
    return listed;
  }

  async function status(): Promise<VaultStatus> {
    await ensureDir();
    const file = await loadFile();
    return {
      entries: Object.keys(file.entries).length,
      encrypted: true,
      file: vaultPath,
      options: await getOptions(),
    };
  }

  async function audit(limit = 50): Promise<AuditEvent[]> {
    await ensureDir();
    let raw: string;
    try {
      raw = await fs.readFile(auditPath, "utf8");
    } catch (error) {
      if (isEnoent(error)) return [];
      throw error;
    }
    const lines = raw.split(/\r?\n/).filter((line) => line.trim().length > 0);
    const max = Number.isFinite(limit) ? Math.max(0, Math.floor(limit)) : 50;
    if (max === 0) return [];
    const events: AuditEvent[] = [];
    for (const line of lines.slice(-max)) {
      try {
        const parsed = JSON.parse(line) as unknown;
        if (isAuditEvent(parsed)) events.push(parsed);
      } catch {
        // Linea corrupta: se ignora sin abortar el resto del registro.
      }
    }
    return events;
  }

  async function appendAudit(event: Omit<AuditEvent, "ts">): Promise<void> {
    return serialize(async () => {
      await ensureDir();
      await rotateAuditIfNeeded();
      const record: AuditEvent = {
        ts: new Date().toISOString(),
        action: event.action,
        name: event.name,
        source: event.source,
      };
      if (event.field !== undefined) record.field = event.field;
      await fs.appendFile(auditPath, JSON.stringify(record) + "\n", "utf8");
    });
  }

  async function setOption<K extends keyof VaultOptions>(
    key: K,
    value: VaultOptions[K],
  ): Promise<VaultOptions> {
    if (key !== "redaction" && key !== "minRedactLength") {
      throw new VaultError("CAMPO_INVALIDO", "Opcion desconocida (validas: redaction, minRedactLength).");
    }
    if (key === "redaction" && typeof value !== "boolean") {
      throw new VaultError("CAMPO_INVALIDO", 'La opcion "redaction" espera un booleano.');
    }
    if (
      key === "minRedactLength" &&
      (typeof value !== "number" || !Number.isFinite(value) || value < 0)
    ) {
      throw new VaultError(
        "CAMPO_INVALIDO",
        'La opcion "minRedactLength" espera un numero mayor o igual que 0.',
      );
    }
    return serialize(async () => {
      const current = await getOptions();
      const next: VaultOptions = { ...current };
      if (key === "redaction") {
        next.redaction = value as boolean;
      } else {
        next.minRedactLength = Math.floor(value as number);
      }
      await writeAtomic(optionsPath, JSON.stringify(next, null, 2) + "\n");
      return next;
    });
  }

  async function listValues(): Promise<Array<{ name: string; field: string; value: string }>> {
    await ensureDir();
    const file = await loadFile();
    const pairs: Array<{ name: string; field: string; value: string }> = [];
    for (const name of Object.keys(file.entries).sort()) {
      const entry = file.entries[name];
      if (entry === undefined) continue;
      for (const field of fieldNames(entry)) {
        const value = entry.fields[field];
        if (typeof value === "string") pairs.push({ name, field, value });
      }
    }
    return pairs;
  }

  return {
    get,
    getField,
    set,
    remove,
    list,
    status,
    audit,
    appendAudit,
    getOptions,
    setOption,
    listValues,
  };
}
