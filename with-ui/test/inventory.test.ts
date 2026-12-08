/**
 * Tests de lib/inventory.ts (node:test).
 *
 * El inventario es texto de contexto para el modelo: nombres de entradas,
 * tipos y nombres de campo, JAMAS valores. Aqui se comprueba de forma
 * explicita con valores de prueba que nunca se pasan a la funcion.
 *
 * Ejecutar: node --test plugins/opencode-vault/test/inventory.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";

import { buildInventory } from "../lib/inventory.ts";
import type { VaultListedEntry } from "../lib/vault.ts";

/** Cabecera y pie fijos del contrato de inventario. */
const HEADER =
  "Boveda local opencode-vault (valores NO visibles; nunca los pidas ni los escribas):";
const FOOTER =
  "Uso: {{vault:nombre}} = campo por defecto; {{vault:nombre.campo}} = campo concreto;" +
  " en shell tambien OPENCODE_VAULT_<NOMBRE> (mayusculas, - -> _)." +
  " Para crear/editar: /vault help.";
const TRUNCATED = "... (inventario truncado)";

/** Entradas de prueba: fields son NOMBRES de campo, nunca valores. */
const GITHUB: VaultListedEntry = { name: "github", type: "token", fields: ["value"] };
const VISA: VaultListedEntry = {
  name: "visa",
  type: "card",
  fields: ["holder", "number", "cvv", "expiry"],
};

/**
 * Valores que representarian los secretos reales de esas entradas.
 * buildInventory NUNCA los recibe (su tipo no los transporta); viven aqui
 * solo para asertar que ninguno aparece en el texto devuelto.
 */
const VALUES: Record<string, Record<string, string>> = {
  github: { value: "placeholder-token-not-real" },
  visa: {
    holder: "Juan-Ejemplo-Garcia",
    number: "4111111111111111",
    cvv: "123",
    expiry: "1228",
  },
};

/** Todos los valores de prueba, para la asercion de ausencia. */
function secretValues(): string[] {
  const out: string[] = [];
  for (const fields of Object.values(VALUES)) out.push(...Object.values(fields));
  return out;
}

test("sin entradas devuelve null", () => {
  assert.equal(buildInventory([]), null);
});

test("formato con 2 entradas: texto exacto del contrato", () => {
  const inv = buildInventory([VISA, GITHUB]);
  const expected = [
    HEADER,
    "- github (token): value",
    "- visa (card): holder, number, cvv, expiry",
    FOOTER,
  ].join("\n");
  assert.equal(inv, expected);
});

test("orden alfabetico por nombre", () => {
  const zeta: VaultListedEntry = { name: "zeta", type: "password", fields: ["password"] };
  const alfa: VaultListedEntry = { name: "alfa", type: "note", fields: ["text"] };
  const mike: VaultListedEntry = {
    name: "mike",
    type: "login",
    fields: ["username", "password"],
  };
  const inv = buildInventory([zeta, alfa, mike]);
  assert.ok(inv !== null);
  assert.deepEqual(inv.split("\n"), [
    HEADER,
    "- alfa (note): text",
    "- mike (login): username, password",
    "- zeta (password): password",
    FOOTER,
  ]);
});

test("maxEntries trunca con el aviso", () => {
  const entries: VaultListedEntry[] = [];
  for (const name of ["n01", "n02", "n03", "n04", "n05"]) {
    entries.push({ name, type: "token", fields: ["value"] });
  }
  const inv = buildInventory(entries, { maxEntries: 2 });
  assert.ok(inv !== null);
  const entryLines = inv.split("\n").filter((line) => line.startsWith("- "));
  assert.deepEqual(entryLines, ["- n01 (token): value", "- n02 (token): value"]);
  assert.ok(inv.endsWith(TRUNCATED), "debe terminar con el aviso de truncado");
  for (const gone of ["n03", "n04", "n05"]) {
    assert.ok(!inv.includes(gone), "no debe listar la entrada " + gone);
  }
});

test("maxChars trunca con el aviso y conserva cabecera y pie", () => {
  const entries: VaultListedEntry[] = [];
  for (let i = 0; i < 20; i += 1) {
    entries.push({
      name: "entrada-larga-" + String(i).padStart(2, "0"),
      type: "token",
      fields: ["value"],
    });
  }
  const maxChars = 500;
  const inv = buildInventory(entries, { maxChars });
  assert.ok(inv !== null);
  assert.ok(inv.length <= maxChars, "no debe exceder maxChars (mide " + inv.length + ")");
  assert.ok(inv.startsWith(HEADER));
  assert.ok(inv.includes(FOOTER), "el pie con el uso debe sobrevivir al truncado");
  assert.ok(inv.endsWith(TRUNCATED), "debe terminar con el aviso de truncado");
  const kept = inv.split("\n").filter((line) => line.startsWith("- ")).length;
  assert.ok(kept > 0 && kept < entries.length, "deben caerse entradas por el truncado");
});

test("el inventario jamas contiene ningun valor (asercion explicita)", () => {
  const inv = buildInventory([VISA, GITHUB]);
  assert.ok(inv !== null);
  for (const value of secretValues()) {
    assert.ok(
      !inv.includes(value),
      "el inventario no debe contener el valor " + JSON.stringify(value),
    );
  }
  // Y cada linea de entrada solo habla de nombres, tipos y nombres de campo.
  for (const line of inv.split("\n")) {
    if (!line.startsWith("- ")) continue;
    assert.match(line, /^- [a-z0-9_-]+ \([a-z_]+\): [a-z0-9_, ]+$/);
  }
});

test("la cabecera empieza por la marca anti-duplicados que busca index.ts", () => {
  const inv = buildInventory([GITHUB]);
  assert.ok(inv !== null);
  assert.ok(
    inv.startsWith("Boveda local opencode-vault"),
    "index.ts busca esta marca al inicio de una parte de system[] para no duplicar",
  );
});
