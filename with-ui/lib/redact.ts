/**
 * opencode-vault â€” resolucion de marcadores y redaccion de secretos.
 *
 * Dos direcciones:
 *  - resolveMarkers: {{vault:nombre}} / {{vault:nombre.campo}} -> valor real,
 *    para ejecutar comandos con secretos inyectados.
 *  - buildRedactor / redactText: valor real -> marcador, para que un secreto
 *    no escape hacia la transcripcion, los logs o el modelo.
 *
 * No importa nada del paquete de plugins de OpenCode ni toca disco: solo
 * depende de los tipos compartidos, asi que se puede usar desde el servidor,
 * el RPC y los tests.
 */

import { DEFAULT_FIELD, MARKER_RE, VaultError } from "./types.ts";
import type { ResolvedRead, ResolveResult, VaultEntryType } from "./types.ts";

/** Fuente de secretos que consume este modulo (implementada por el store). */
export interface VaultSource {
  /** valor de (name, field?) aplicando DEFAULT_FIELD del tipo; lanza VaultError(NO_ENCONTRADO/CAMPO_INVALIDO) */
  getField(name: string, field?: string): string;
  /** tipo de entrada, para resolver el campo por defecto */
  typeOf(name: string): VaultEntryType;
  /**
   * Catalogo completo (nombre, campo, valor) para la redaccion automatica.
   * Opcional: sin el, buildRedactor devuelve la identidad.
   */
  listValues?(): ReadonlyArray<{ name: string; field: string; value: string }>;
}

/** Error al resolver un marcador concreto. Nunca transporta valores. */
export class VaultRefError extends Error {
  readonly marker: string;

  constructor(marker: string, message?: string) {
    super(message ?? `No se pudo resolver el marcador ${marker}`);
    this.name = "VaultRefError";
    this.marker = marker;
  }
}

/** Par placeholder/valor para la redaccion. */
interface RedactionPair {
  placeholder: string;
  value: string;
}

/** Marcador ya resuelto, pendiente de sustituir en el comando. */
interface PendingRead extends ResolvedRead {
  marker: string;
  index: number;
  value: string;
}

/**
 * Copia "sticky" de MARKER_RE. Recorre desde una posicion concreta sin tocar
 * el lastIndex del regex compartido.
 */
const STICKY_MARKER_RE = new RegExp(MARKER_RE.source, "y");

/** Convierte un fallo del store en VaultRefError nombrando marcador y codigo. */
function toRefError(marker: string, error: VaultError): VaultRefError {
  return new VaultRefError(marker, `No se pudo resolver el marcador ${marker} (${error.code})`);
}

/** Campo por defecto del tipo de la entrada; null si el tipo exige campo explicito. */
function defaultFieldFor(vault: VaultSource, name: string): string | null {
  return DEFAULT_FIELD[vault.typeOf(name)] ?? null;
}

/**
 * Sustituye en el comando todas las apariciones de {{vault:...}} por sus
 * valores reales.
 *
 * Estrategia en dos fases: primero se resuelven (y validan) TODAS las
 * referencias contra la boveda; solo si todas existen se reconstruye el
 * comando. Asi un fallo nunca deja el comando a medio sustituir.
 *
 * "reads" contiene una entrada por referencia resuelta (en orden, con
 * repeticiones si el mismo marcador aparece varias veces). "env" contiene una
 * variable por nombre de entrada distinto, con el valor de su campo por
 * defecto.
 */
export function resolveMarkers(command: string, vault: VaultSource): ResolveResult {
  // MARKER_RE es global: reiniciar antes de recorrer y usar matchAll (que no
  // muta el lastIndex original).
  MARKER_RE.lastIndex = 0;
  const matches = Array.from(command.matchAll(MARKER_RE));

  const pending: PendingRead[] = [];
  const reads: ResolvedRead[] = [];
  const env: Record<string, string> = {};
  const seen = new Set<string>();

  for (const match of matches) {
    const marker = match[0];
    const name = match[1];
    const explicitField = match[2];

    try {
      const field = explicitField ?? defaultFieldFor(vault, name);
      if (field === null) {
        throw new VaultError(
          "CAMPO_INVALIDO",
          `El tipo de "${name}" exige un campo explicito`,
        );
      }

      const value = vault.getField(name, explicitField);

      if (!seen.has(name)) {
        seen.add(name);
        const envField = DEFAULT_FIELD[vault.typeOf(name)] ?? null;
        // Si el campo por defecto es justo el que se acaba de leer, reusar el
        // valor; si no, pedirlo. Los tipos sin campo por defecto (custom) usan
        // el valor explicito leido como unica opcion disponible.
        const envValue = envField === null || envField === field
          ? value
          : vault.getField(name);
        env[envName(name)] = envValue;
      }

      reads.push({ name, field });
      pending.push({
        marker,
        index: match.index ?? 0,
        name,
        field,
        value,
      });
    } catch (error) {
      if (error instanceof VaultError) {
        throw toRefError(marker, error);
      }
      throw error;
    }
  }

  // Fase de sustitucion: solo operaciones de string, sin acceso a la boveda.
  let resolved = "";
  let cursor = 0;
  for (const item of pending) {
    resolved += command.slice(cursor, item.index) + item.value;
    cursor = item.index + item.marker.length;
  }
  resolved += command.slice(cursor);

  return { command: resolved, env, reads };
}

/** Nombre de variable de entorno: OPENCODE_VAULT_<NAME en MAYUS, [^A-Z0-9] -> _>. */
export function envName(name: string): string {
  return `OPENCODE_VAULT_${name.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`;
}

/**
 * Crea el redactor automatico. Sin "listValues" no hay catalogo de secretos y
 * devuelve la identidad.
 *
 * El catalogo se toma una sola vez, al construir el redactor. Los valores por
 * debajo de "minLength" (por defecto 6) se ignoran para no destrozar texto
 * comun (por ejemplo el CVV de una tarjeta).
 */
export function buildRedactor(
  vault: VaultSource,
  opts: { minLength?: number } = {},
): (text: string) => string {
  if (typeof vault.listValues !== "function") {
    return (text: string) => text;
  }

  const minLength = opts.minLength ?? 6;
  const pairs: RedactionPair[] = vault.listValues().map((entry) => ({
    placeholder: `{{vault:${entry.name}.${entry.field}}}`,
    value: entry.value,
  }));

  return (text: string) => redactText(text, pairs, minLength);
}

/**
 * Reemplaza valores literales por sus marcadores en una sola pasada.
 *
 * - Los pares se ordenan por longitud de valor DESCENDENTE, para que un valor
 *   que contiene a otro gane el mas largo.
 * - Los marcadores ya presentes se copian intactos: asi la redaccion es
 *   idempotente incluso si un valor fuese prefijo de la sintaxis del marcador.
 */
export function redactText(
  text: string,
  pairs: ReadonlyArray<{ placeholder: string; value: string }>,
  minLength = 6,
): string {
  const usable = pairs
    .filter((pair) => pair.value.length >= minLength && pair.value.length > 0)
    .slice()
    .sort((a, b) => b.value.length - a.value.length);

  if (usable.length === 0 || text.length === 0) {
    return text;
  }

  let out = "";
  let i = 0;
  while (i < text.length) {
    // Un marcador existente no se vuelve a tocar (idempotencia).
    STICKY_MARKER_RE.lastIndex = i;
    const existing = STICKY_MARKER_RE.exec(text);
    if (existing) {
      out += existing[0];
      i += existing[0].length;
      continue;
    }

    let hit: RedactionPair | null = null;
    for (const pair of usable) {
      if (text.startsWith(pair.value, i)) {
        hit = pair;
        break;
      }
    }

    if (hit) {
      out += hit.placeholder;
      i += hit.value.length;
    } else {
      out += text[i];
      i += 1;
    }
  }

  return out;
}