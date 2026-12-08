/**
 * Test de descubrimiento y empaquetado de opencode-vault (node:test).
 *
 * Cubre la decision de registro del plugin: se carga por AUTODESCUBRIMIENTO
 * GLOBAL (~/.config/opencode/plugins/) y NO se declara en opencode.jsonc
 * (declararlo ademas lo cargaria dos veces). Comprueba el paquete, los
 * entrypoints, los modulos internos, el id del plugin (regla Q4), la ausencia
 * de la clave "plugins" en la configuracion y la superficie de hooks.
 *
 * Todo se resuelve desde la ubicacion de ESTE archivo, nunca desde cwd.
 * Sin dependencias externas: solo node:fs, node:path, node:url.
 *
 * Ejecutar: node --test plugins/opencode-vault/test/discovery.test.ts
 */

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** test/ -> raiz del plugin. */
const testDir = path.dirname(fileURLToPath(import.meta.url));
const pluginRoot = path.resolve(testDir, "..");
/** plugins/opencode-vault -> raiz de la configuracion global de OpenCode. */
const configRoot = path.resolve(pluginRoot, "..", "..");

const packagePath = path.join(pluginRoot, "package.json");
const configPath = path.join(configRoot, "opencode.jsonc");

const pkg = JSON.parse(readFileSync(packagePath, "utf8")) as {
  name: string;
  private: boolean;
  type: string;
  exports: Record<string, string>;
};

const indexSrc = readFileSync(path.join(pluginRoot, "index.ts"), "utf8");
const tuiSrc = readFileSync(path.join(pluginRoot, "tui.tsx"), "utf8");

/** Los 5 hooks de sesion que cubren todas las vias hacia el modelo. */
const SESSION_HOOKS = ["prompt", "context", "generate", "compaction", "title"] as const;

/**
 * Elimina comentarios de linea y de bloque de un JSONC respetando las cadenas.
 * Imprescindible: la configuracion contiene URLs ("https://..."), asi que un
 * regex ingenuo romperia el JSON.
 */
function stripJsonc(source: string): string {
  let out = "";
  let i = 0;
  const n = source.length;
  let inString = false;

  while (i < n) {
    const ch = source[i];

    if (inString) {
      out += ch;
      if (ch === "\\") {
        out += source[i + 1] ?? "";
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === "/" && source[i + 1] === "/") {
      while (i < n && source[i] !== "\n") i += 1;
      continue;
    }

    if (ch === "/" && source[i + 1] === "*") {
      i += 2;
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

/** Parsea JSONC: quita comentarios y, si hace falta, comas finales. */
function parseJsonc(source: string): unknown {
  const stripped = stripJsonc(source);
  try {
    return JSON.parse(stripped);
  } catch {
    return JSON.parse(stripped.replace(/,\s*([}\]])/g, "$1"));
  }
}

test("package.json declara el empaquetado del plugin", () => {
  assert.ok(existsSync(packagePath), "falta " + packagePath);
  assert.equal(pkg.name, "opencode-vault", "name inesperado en package.json");
  assert.equal(pkg.private, true, "package.json debe ser private:true");
  assert.equal(pkg.type, "module", "package.json debe ser type:module");

  assert.ok(pkg.exports !== null && typeof pkg.exports === "object", "package.json sin exports");
  assert.deepEqual(
    Object.keys(pkg.exports).sort(),
    [".", "./rpc", "./tui"],
    "exports debe tener exactamente las claves ., ./tui y ./rpc",
  );
  assert.equal(pkg.exports["."], "./index.ts", "export . debe apuntar a ./index.ts");
  assert.equal(pkg.exports["./tui"], "./tui.tsx", "export ./tui debe apuntar a ./tui.tsx");
  assert.equal(pkg.exports["./rpc"], "./rpc.ts", "export ./rpc debe apuntar a ./rpc.ts");
});

test("existen los tres entrypoints y los modulos internos", () => {
  const entries = ["index.ts", "tui.tsx", "rpc.ts"];
  for (const name of entries) {
    assert.ok(existsSync(path.join(pluginRoot, name)), "falta el entrypoint " + name);
  }

  const libs = ["lib/types.ts", "lib/vault.ts", "lib/redact.ts", "lib/dpapi.ts"];
  for (const name of libs) {
    assert.ok(existsSync(path.join(pluginRoot, name)), "falta el modulo " + name);
  }
});

test("Plugin.define usa el id de namespace y no el nombre del paquete (Q4)", () => {
  const match = /Plugin\.define\(\s*\{[\s\S]*?\bid:\s*"([^"]+)"/.exec(indexSrc);
  assert.ok(match !== null, "no se encontro id en Plugin.define de index.ts");

  const id = match[1];
  assert.equal(id, "opencode.vault", 'el id de Plugin.define debe ser "opencode.vault"');
  assert.notEqual(id, pkg.name, "el id del plugin no debe coincidir con el name del package.json");
});

test("opencode.jsonc no declara el plugin (se carga por autodescubrimiento)", (t) => {
  if (!existsSync(configPath)) {
    // En el repo publico no hay ~/.config/opencode/opencode.jsonc que auditar;
    // en una instalacion real si existe y este test la cubre.
    t.skip("sin opencode.jsonc (arbol sin configuracion global)");
    return;
  }

  const config = parseJsonc(readFileSync(configPath, "utf8")) as Record<string, unknown>;
  assert.equal(typeof config, "object", "opencode.jsonc no es un objeto JSON");

  const hasPluginsKey = Object.prototype.hasOwnProperty.call(config, "plugins");
  if (hasPluginsKey) {
    assert.ok(Array.isArray(config.plugins), "la clave plugins debe ser un array");
    for (const entry of config.plugins as unknown[]) {
      assert.ok(
        !(typeof entry === "string" && entry.includes("opencode-vault")),
        'opencode.jsonc declara "' + String(entry) + '" en plugins; el plugin ya se autodescubre',
      );
    }
  }
  assert.equal(
    hasPluginsKey,
    false,
    "opencode.jsonc no debe tener clave plugins: el plugin se autodescubre y se cargaria dos veces",
  );
});

test(".vault/.gitignore ignora todo salvo el propio .gitignore", (t) => {
  const gitignorePath = path.join(configRoot, ".vault", ".gitignore");
  if (!existsSync(gitignorePath)) {
    t.skip(".vault no inicializado en este arbol");
    return;
  }

  const lines = readFileSync(gitignorePath, "utf8")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));

  assert.ok(lines.includes("*"), '.vault/.gitignore debe ignorar todo con "*"');
  assert.ok(lines.includes("!.gitignore"), '.vault/.gitignore debe conservarse con "!.gitignore"');
});

test("index.ts registra los 3 ganchos de dominio y los 5 de sesion", () => {
  assert.ok(
    indexSrc.includes('ctx.shell.hook("create.before"'),
    'falta el hook de dominio ctx.shell.hook("create.before")',
  );
  assert.ok(
    indexSrc.includes('ctx.tool.hook("execute.after"'),
    'falta el hook de dominio ctx.tool.hook("execute.after")',
  );
  assert.ok(
    indexSrc.includes("ctx.rpc.register(VaultRpc"),
    "falta el registro RPC ctx.rpc.register(VaultRpc, ...)",
  );

  for (const name of SESSION_HOOKS) {
    assert.ok(
      indexSrc.includes('ctx.session.hook("' + name + '"'),
      'falta el hook de sesion ctx.session.hook("' + name + '")',
    );
  }

  const sessionCount = indexSrc.match(/ctx\.session\.hook\(/g)?.length ?? 0;
  assert.equal(sessionCount, SESSION_HOOKS.length, "deben registrarse exactamente 5 hooks de sesion");
});

test("tui.tsx no usa session.prompt (la TUI nunca escribe en la sesion)", () => {
  assert.ok(!/session\.prompt/.test(tuiSrc), "tui.tsx no debe contener session.prompt");
});
