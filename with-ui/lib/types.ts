/**
 * opencode-vault â€” tipos y constantes compartidas.
 *
 * Este modulo NO importa nada del paquete de plugins de OpenCode ni de Node:
 * solo tipos, constantes y el error tipado del plugin. Asi puede importarse
 * desde el servidor (index), la TUI (tui.tsx), el RPC y los tests sin
 * arrastrar dependencias del arnes.
 *
 * Invariante de seguridad: AuditEvent jamas transporta valores de la boveda.
 */

/** Nombre valido de entrada: minusculas, digitos, guion y guion bajo; 1..64 chars. */
export const VAULT_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

/**
 * Marcador usado en comandos: {{vault:nombre}} o {{vault:nombre.campo}}.
 * Global para poder sustituir todas las apariciones; el plugin debe reiniciar
 * lastIndex (o usar matchAll) antes de cada pasada.
 */
export const MARKER_RE = /\{\{vault:([a-z0-9][a-z0-9_-]{0,63})(?:\.([a-z0-9_]+))?\}\}/g;

/** Tipos de entrada soportados. */
export type VaultEntryType =
  | "password"
  | "api_key"
  | "token"
  | "login"
  | "note"
  | "card"
  | "custom";

/** Campos permitidos por tipo de entrada (orden canonico de presentacion). */
export const FIELDS: Record<VaultEntryType, readonly string[]> = {
  password: ["password"],
  api_key: ["value"],
  token: ["value"],
  login: ["username", "password", "url"],
  note: ["text"],
  card: ["holder", "number", "cvv", "expiry"],
  custom: [],
};

/**
 * Campo que se resuelve cuando el marcador no lleva sufijo.
 * null = el tipo exige campo explicito (custom).
 */
export const DEFAULT_FIELD: Record<VaultEntryType, string | null> = {
  password: "password",
  api_key: "value",
  token: "value",
  login: "password",
  note: "text",
  card: "number",
  custom: null,
};

/** Una entrada de la boveda. Las fechas son ISO 8601. */
export interface VaultEntry {
  type: VaultEntryType;
  fields: Record<string, string>;
  meta?: Record<string, string>;
  created: string;
  updated: string;
}

/** Contenido en claro del archivo de boveda (version 1). */
export interface VaultFile {
  version: 1;
  entries: Record<string, VaultEntry>;
}

/**
 * Evento del registro de auditoria. NUNCA lleva valores: solo nombre, campo
 * y origen de la operacion.
 */
export interface AuditEvent {
  ts: string;
  action: "set" | "get" | "remove" | "read" | "status";
  name: string;
  field?: string;
  source: string;
}

/** Opciones de comportamiento de la redaccion automatica. */
export interface VaultOptions {
  redaction: boolean;
  minRedactLength: number;
}

export const DEFAULT_OPTIONS: VaultOptions = { redaction: true, minRedactLength: 6 };

/** Codigos de error estables del plugin. */
export type VaultErrorCode =
  | "NO_ENCONTRADO"
  | "NOMBRE_INVALIDO"
  | "CAMPO_INVALIDO"
  | "BOVEDA_NO_INICIALIZADA"
  | "ERROR_CIFRADO";

/**
 * Error del plugin. El mensaje describe la operacion fallida pero no debe
 * incluir valores de la boveda.
 */
export class VaultError extends Error {
  code: VaultErrorCode;

  constructor(code: VaultErrorCode, message: string) {
    super(message);
    this.name = "VaultError";
    this.code = code;
  }
}

/** Referencia resuelta a un campo concreto de una entrada. */
export interface ResolvedRead {
  name: string;
  field: string;
}

/** Resultado de resolver los marcadores de un comando. */
export interface ResolveResult {
  command: string;
  env: Record<string, string>;
  reads: ResolvedRead[];
}
