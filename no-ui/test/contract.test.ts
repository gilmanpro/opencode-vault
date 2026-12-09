/**
 * Test de contrato estatico de opencode-vault (node:test).
 *
 * Aserciones ESTATICAS sobre los fuentes: no importa index.ts (que requiere
 * @opencode/plugin, resuelto solo por el host en runtime) ni ejercita la
 * boveda. Comprueba que la superficie del plugin esta completa (hooks + 7
 * metodos RPC) y que se respetan las invariantes revisables en texto.
 *
 * Ejecutar: node --test plugins/opencode-vault/test/contract.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const indexSrc = readFileSync(path.join(root, "index.ts"), "utf8");
const rpcSrc = readFileSync(path.join(root, "rpc.ts"), "utf8");
const tuiSrc = readFileSync(path.join(root, "tui.tsx"), "utf8");

/** Los 7 metodos declarados en rpc.ts. */
const RPC_METHODS = ["status", "list", "get", "set", "rm", "audit", "setOption"] as const;

/** Los 5 hooks de sesion que cubren todas las vias hacia el modelo. */
const SESSION_HOOKS = ["prompt", "context", "generate", "compaction", "title"] as const;

test("index.ts registra los hooks de shell, tool y el registro RPC", () => {
  assert.ok(
    indexSrc.includes('ctx.shell.hook("create.before"'),
    'falta ctx.shell.hook("create.before") en index.ts',
  );
  assert.ok(
    indexSrc.includes('ctx.tool.hook("execute.after"'),
    'falta ctx.tool.hook("execute.after") en index.ts',
  );
  assert.ok(
    indexSrc.includes("ctx.rpc.register(VaultRpc"),
    "falta ctx.rpc.register(VaultRpc, ...) en index.ts",
  );
});

test("index.ts registra los 5 hooks de sesion", () => {
  for (const name of SESSION_HOOKS) {
    assert.ok(
      indexSrc.includes('ctx.session.hook("' + name + '"'),
      'falta ctx.session.hook("' + name + '") en index.ts',
    );
  }
});

test("index.ts cablea la interceptacion de /vault via executeVaultText", () => {
  // Regresion (500 en /api/session/:id/command): el parseo corria FUERA del
  // try del execute y un VaultError de sintaxis escapaba al host. Ahora la
  // unica via es executeVaultText (lib/command.ts), que absorbe parse y
  // ejecucion y NUNCA lanza; index.ts no debe volver a llamar al parser ni
  // al ejecutor directamente.
  assert.ok(
    /\bexecuteVaultText\(\s*[A-Za-z]/.test(indexSrc),
    "index.ts debe llamar a executeVaultText(texto, ...) en el hook prompt",
  );
  assert.ok(
    !indexSrc.includes("parseVaultCommand("),
    "index.ts no debe llamar a parseVaultCommand(...) directamente",
  );
  assert.ok(
    !indexSrc.includes("runVaultCommand("),
    "index.ts no debe llamar a runVaultCommand(...) directamente",
  );
  assert.ok(
    /prompt\.text = notice/.test(indexSrc),
    "el notice de executeVaultText debe sustituir prompt.text antes de persistir",
  );
});

test("index.ts no expone la URL de la UI ni su secreto de sesion", () => {
  // La URL de la UI es una credencial (lleva el secreto de sesion en la
  // query): el aviso del comando lleva TEXTO FIJO (lib/command.ts) y aqui la
  // URL solo se captura para copiarla al portapapeles. Ni el notice ni
  // ningun log la interpolan (mismo contrato estatico que el grep de
  // verificacion: "UI en " y el literal de par clave/valor, prohibidos).
  assert.ok(
    !/"\[opencode-vault\] UI/.test(indexSrc),
    "index.ts no debe construir el notice de la UI",
  );
  assert.ok(!indexSrc.includes("UI en "), "index.ts no debe interpolar la URL en un aviso");
  assert.ok(!indexSrc.includes("token="), "index.ts no debe escribir el literal de la URL");
});

test("index.ts no interpola la URL de la UI en el texto del notice", () => {
  // Regresion (el aviso de /vault ui mentia): el notice de la UI lo compone
  // runUi en lib/command.ts como texto fijo segun {opened, copied}; aqui la
  // URL capturada solo viaja al navegador (variable de entorno del hijo) y al
  // portapapeles, nunca al texto de ningun aviso ni log.
  assert.ok(
    !indexSrc.includes("${url}"),
    "index.ts no debe interpolar la URL en ningun texto",
  );
  assert.ok(
    !/url\s*\+|\+\s*url\b/.test(indexSrc),
    "index.ts no debe concatenar la URL en ningun texto",
  );
  assert.ok(
    !/"\[opencode-vault\]/.test(indexSrc),
    "index.ts no debe componer notices [opencode-vault] (eso vive en lib/command.ts)",
  );
});

test("los 7 metodos RPC aparecen en rpc.ts y en index.ts", () => {
  for (const method of RPC_METHODS) {
    const declared = new RegExp("\\b" + method + "\\s*:\\s*\\{").test(rpcSrc);
    assert.ok(declared, "falta el metodo " + method + " en rpc.ts");
    const handled = new RegExp("\\b" + method + "\\s*:").test(indexSrc);
    assert.ok(handled, "falta el handler " + method + " en index.ts");
  }
});

test("index.ts no usa guardas globales y usa OPENCODE_VAULT_DIR", () => {
  // Regresion: el host instancia el plugin varias veces (una por ubicacion)
  // en el mismo proceso; una guarda global hizo que solo la primera
  // instancia registrara y las instancias que atienden sesiones se quedaron
  // sin hooks ni comando. Prohibidas por completo.
  assert.ok(!indexSrc.includes("globalThis"), "index.ts no debe usar globalThis");
  assert.ok(!indexSrc.includes("loadedPlugins"), "index.ts no debe usar loadedPlugins");
  assert.ok(indexSrc.includes("OPENCODE_VAULT_DIR"), "falta OPENCODE_VAULT_DIR");
});

test("setup registra hooks, RPC y el comando del servidor", () => {
  assert.ok(
    indexSrc.includes('ctx.shell.hook("create.before"'),
    "falta el hook de shell en setup",
  );
  assert.ok(
    indexSrc.includes('ctx.tool.hook("execute.after"'),
    "falta el hook de tools en setup",
  );
  assert.ok(indexSrc.includes("ctx.rpc.register(VaultRpc"), "falta el registro RPC en setup");
  assert.ok(indexSrc.includes("ctx.command.transform"), "falta el comando del servidor en setup");
});

test("index.ts registra el comando del servidor /vault (sin session.prompt)", () => {
  // Regresion: el hook de sesion de prompt no corre en todos los envios de
  // los clientes; el comando del servidor es la via fiable y su ejecutor
  // publica el notice con un mensaje sintetico, nunca reenviando el texto.
  assert.ok(
    indexSrc.includes("ctx.command.transform"),
    "falta ctx.command.transform (registro del comando /vault)",
  );
  assert.ok(indexSrc.includes('name: "vault"'), 'falta name: "vault" en el comando');
  assert.ok(
    indexSrc.includes("ctx.session.synthetic"),
    "falta ctx.session.synthetic (notice sin valores)",
  );
  assert.ok(
    !indexSrc.includes("session.prompt("),
    "el comando jamas debe llamar session.prompt(",
  );
});

test("index.ts no filtra valores por consola ni termina el proceso", () => {
  // Sin console.* no hay interpolacion posible de valores de la boveda.
  assert.ok(!indexSrc.includes("console."), "index.ts no debe usar console.*");
  assert.ok(!indexSrc.includes("process.exit"), "index.ts no debe llamar a process.exit");
});

test("tui.tsx no invoca session.prompt", () => {
  assert.ok(!/session\s*\.\s*prompt/.test(tuiSrc), "tui.tsx no debe usar session.prompt");
});

test("index.ts inyecta el inventario en los hooks context y generate (y solo ahi)", () => {
  // Regresion: el inventario (sin valores) debe llegar al modelo en las
  // peticiones del agent loop; en compaction/title no, para no hinchar
  // resumenes ni titulo. Exactamente 2 llamadas al constructor del
  // inventario, una por hook, y siempre DESPUES de redactar.
  const marks = [...indexSrc.matchAll(/ctx\.session\.hook\("([a-z]+)"/g)].map((match) => ({
    name: match[1],
    index: match.index ?? 0,
  }));
  assert.equal(marks.length, 5, "deben existir los 5 hooks de sesion");

  // Cuerpo de cada hook = el tramo hasta el siguiente hook (el ultimo, hasta
  // el registro RPC, que cierra la superficie de sesion).
  const rpcAt = indexSrc.indexOf("ctx.rpc.register", marks[marks.length - 1].index);
  const fileEnd = rpcAt === -1 ? indexSrc.length : rpcAt;
  const hookBodies = new Map<string, string>();
  for (let i = 0; i < marks.length; i += 1) {
    const end = i + 1 < marks.length ? marks[i + 1].index : fileEnd;
    hookBodies.set(marks[i].name, indexSrc.slice(marks[i].index, end));
  }

  const calls = indexSrc.match(/buildInventory\(/g) ?? [];
  assert.equal(calls.length, 2, "debe haber exactamente 2 llamadas al constructor del inventario");

  for (const name of ["context", "generate"]) {
    const body = hookBodies.get(name) ?? "";
    const count = body.match(/buildInventory\(/g)?.length ?? 0;
    assert.equal(count, 1, 'el hook "' + name + '" debe llamar 1 vez al constructor del inventario');
    assert.ok(
      body.indexOf("redactEvent(event)") < body.indexOf("buildInventory("),
      'en "' + name + '" el inventario debe inyectarse DESPUES de redactar',
    );
  }
  for (const name of ["prompt", "compaction", "title"]) {
    const body = hookBodies.get(name) ?? "";
    assert.ok(
      !body.includes("buildInventory("),
      'el hook "' + name + '" no debe inyectar el inventario',
    );
  }
});

test("lib/ no importa @opencode/plugin", () => {
  const libDir = path.join(root, "lib");
  for (const entry of readdirSync(libDir)) {
    if (!entry.endsWith(".ts")) continue;
    const src = readFileSync(path.join(libDir, entry), "utf8");
    assert.ok(
      !src.includes("@opencode/plugin"),
      "lib/" + entry + " no debe importar @opencode/plugin",
    );
  }
});
