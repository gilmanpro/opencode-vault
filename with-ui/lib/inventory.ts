/**
 * opencode-vault â€” inventario textual de la boveda para el contexto del modelo.
 *
 * Modulo puro (sin imports del host): construye el bloque de sistema que los
 * hooks "context" y "generate" inyectan en cada peticion al modelo para que
 * el agente sepa que entradas existen y como usarlas, sin que el usuario se
 * lo explique.
 *
 * Invariante de seguridad: el inventario SOLO lleva nombres de entradas,
 * tipos y nombres de campos â€” jamas valores. El tipo de entrada
 * (VaultListedEntry) ni siquiera los transporta: no hay camino posible de un
 * valor al texto devuelto.
 */

import type { VaultListedEntry } from "./vault.ts";

/**
 * Cabecera fija del inventario. El prefijo "Boveda local opencode-vault" es
 * la marca que index.ts busca al inicio de las partes de system[] para no
 * duplicar el inventario entre reenvios del hook; no lo cambies sin tocar
 * tambien esa marca (los tests de inventario y de contrato la fijan).
 */
const HEADER =
  "Boveda local opencode-vault (valores NO visibles; nunca los pidas ni los escribas):";

/** Pie fijo: sintaxis de uso en una sola linea. */
const FOOTER =
  "Uso: {{vault:nombre}} = campo por defecto; {{vault:nombre.campo}} = campo concreto;" +
  " en shell tambien OPENCODE_VAULT_<NOMBRE> (mayusculas, - -> _)." +
  " Para crear/editar: /vault help.";

/** Aviso con el que se senala cualquier truncado (por cuenta o por tamano). */
const TRUNCATED = "... (inventario truncado)";

/** Maximo de entradas listadas por defecto. */
const DEFAULT_MAX_ENTRIES = 50;

/** Maximo de caracteres del texto por defecto. */
const DEFAULT_MAX_CHARS = 1800;

/** Normaliza un limite: entero >= 1; cualquier otro valor usa el defecto. */
function normalizeLimit(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback;
  const limit = Math.floor(value);
  return limit >= 1 ? limit : fallback;
}

/**
 * Construye el inventario de la boveda como texto compacto en espanol.
 *
 * Devuelve null si no hay entradas (nada que inyectar). El texto va ordenado
 * por nombre, con una linea por entrada ("- nombre (tipo): campo, campo") y
 * un pie con la sintaxis de uso. Nunca contiene valores.
 *
 * Limites (opts): maxEntries (defecto 50) y maxChars (defecto 1800). Si se
 * supera cualquiera de los dos, el resultado se trunca y termina con el
 * aviso "... (inventario truncado)"; la cabecera y el pie se conservan
 * siempre (el uso es lo esencial) y las lineas de entrada se sueltan por el
 * final. Como ultimo recurso (un maxChars tan pequeno que ni cabecera, pie y
 * aviso caben) se hace un corte duro, pero el aviso se conserva igualmente.
 */
export function buildInventory(
  entries: readonly VaultListedEntry[],
  opts?: { maxEntries?: number; maxChars?: number },
): string | null {
  if (entries.length === 0) return null;

  const maxEntries = normalizeLimit(opts?.maxEntries, DEFAULT_MAX_ENTRIES);
  const maxChars = normalizeLimit(opts?.maxChars, DEFAULT_MAX_CHARS);

  // Orden alfabetico por nombre, estable y sin depender del locale.
  const sorted = entries.slice().sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const visible = sorted.slice(0, maxEntries);
  const entryLines = visible.map(
    (entry) => "- " + entry.name + " (" + entry.type + "): " + entry.fields.join(", "),
  );
  const truncated = visible.length < sorted.length;

  const full = [HEADER, ...entryLines, FOOTER].join("\n");
  if (!truncated && full.length <= maxChars) return full;

  // Truncado (por cuenta o por tamano) con aviso. Se conservan cabecera y pie
  // y se sueltan lineas de entrada por el final hasta que quepa todo.
  const kept = entryLines.slice();
  let text = "";
  for (;;) {
    text = [HEADER, ...kept, FOOTER, TRUNCATED].join("\n");
    if (text.length <= maxChars || kept.length === 0) break;
    kept.pop();
  }
  if (text.length <= maxChars) return text;

  // Degenerado: corte duro, pero el aviso de truncado se conserva igualmente.
  return text.slice(0, Math.max(0, maxChars - TRUNCATED.length)) + TRUNCATED;
}
