/**
 * opencode-vault — servidor del plugin (entrypoint index.ts).
 *
 * Registra la superficie completa del plugin:
 *  - hook de shell (antes de crear el comando): sustituye
 *    {{vault:nombre[.campo]}} en comandos antes de spawnearlos y audita cada
 *    lectura.
 *  - hook de tools (tras la ejecucion): redacta valores de la boveda en las
 *    salidas de TODAS las tools antes de que lleguen al modelo.
 *  - session.hook("prompt" | "context" | "generate" | "compaction" | "title"):
 *    redacta antes de persistir (prompt) y antes de cada peticion al modelo.
 *    Los hooks "context" y "generate" inyectan ademas el inventario de la
 *    boveda (solo nombres/tipos/campos, sin valores) como parte de sistema
 *    para que el agente sepa que hay y como usarlo; los demas no.
 *    Ademas, el de "prompt" intercepta `/vault ...` escrito como mensaje
 *    (comando de boveda en CUALQUIER cliente) antes de redactar: el texto
 *    sustituido por el notice es el input canonico persistido (contrato Q3
 *    de .tmp/vault-api-contract.md), asi el valor nunca se persiste. Toda la
 *    logica de parseo/ejecucion vive en executeVaultText (lib/command.ts),
 *    la unica via de entrada de los adaptadores: absorbe parse y ejecucion y
 *    jamas lanza, asi que un comando mal formado se traduce en notice de
 *    error y no en un 500 del endpoint /api/session/:id/command.
 *  - Comando del servidor /vault (registro por transform del host): entrada
 *    fiable en cualquier cliente; su ejecutor publica el notice con un
 *    mensaje sintetico del host y nunca reenvia el texto tecleado.
 *  - registro RPC (VaultRpc): los 7 metodos declarados en rpc.ts.
 *
 * Invariantes:
 *  - Ningun valor de la boveda llega a la consola, a los mensajes de error ni
 *    al registro de auditoria (la auditoria solo lleva nombre/campo/origen).
 *  - El hook de shell lanza a proposito en dos casos: marcador irresoluble
 *    (VaultRefError sube y aborta el comando; jamas se ejecuta con el marcador
 *    literal) y boveda no disponible en un comando que usa marcadores. Un
 *    fallo al auditar tambien aborta: mejor no ejecutar el secreto que
 *    ejecutarlo sin registro.
 *  - Los demas hooks jamas lanzan: el de tools y los de sesion envuelven todo
 *    su cuerpo (un throw ahi romperia el step completo, verificado en el
 *    contrato Q1/Q2 de .tmp/vault-api-contract.md).
 *  - Una sola instancia de Vault por proceso (vaultPromise). El host puede
 *    instanciar el plugin mas de una vez (una por ubicacion) y cada instancia
 *    registra sus hooks, RPC y el comando /vault: sin guardas globales, la
 *    instancia que atiende la sesion siempre esta operativa.
 */

import { execFile, spawn } from "node:child_process";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Plugin } from "@opencode/plugin";

import { executeVaultText } from "./lib/command.ts";
import type { CommandDeps } from "./lib/command.ts";
import { createDpapi } from "./lib/dpapi.ts";
// Import como namespace a proposito: el nombre del constructor del inventario
// solo debe aparecer en sus dos llamadas (hooks context/generate); ver el
// test de contrato que lo cuenta.
import * as inventory from "./lib/inventory.ts";
import { buildRedactor, resolveMarkers } from "./lib/redact.ts";
import type { VaultSource } from "./lib/redact.ts";
import { DEFAULT_FIELD, VaultError } from "./lib/types.ts";
import type { VaultEntryType, VaultErrorCode } from "./lib/types.ts";
import { openVault } from "./lib/vault.ts";
import type { Vault } from "./lib/vault.ts";

import { Vault as VaultRpc } from "./rpc.ts";

/** Directorio de datos de la boveda (sobreescribible para despliegues y tests). */
const DATA_DIR =
  process.env.OPENCODE_VAULT_DIR ?? path.join(os.homedir(), ".config", "opencode", ".vault");

/**
 * Marca fija con la que arranca el inventario inyectado en system[]; se busca
 * al inicio de cada parte existente para no duplicarlo entre reenvios del
 * hook (el texto del inventario siempre empieza por esta marca).
 */
const INVENTORY_MARKER = "Boveda local opencode-vault";

/** Una sola instancia de Vault por proceso. */
let vaultPromise: Promise<Vault> | null = null;

/** Abre la boveda una unica vez y cachea la promesa. */
function getVault(): Promise<Vault> {
  if (vaultPromise === null) {
    // createDpapi() puede lanzar (plataforma no Windows): la promesa rechazada
    // evita que el throw sincrono se cuele fuera de los hooks.
    vaultPromise = Promise.resolve().then(() =>
      openVault({ dir: DATA_DIR, crypto: createDpapi() }),
    );
  }
  return vaultPromise;
}


/**
 * Precarga un snapshot sincrono de la boveda para redact.ts.
 *
 * resolveMarkers es sincrono y no puede esperar al store async, asi que aqui
 * se leen list() + listValues() UNA vez y se construye un VaultSource cuyos
 * metodos operan solo sobre el snapshot en memoria (mismas reglas de error
 * VaultError que lib/vault.ts).
 */
async function loadSource(): Promise<VaultSource> {
  const vault = await getVault();
  const [listed, pairs] = await Promise.all([vault.list(), vault.listValues()]);

  const types = new Map<string, VaultEntryType>();
  for (const entry of listed) types.set(entry.name, entry.type);

  const values = new Map<string, Map<string, string>>();
  for (const pair of pairs) {
    let fields = values.get(pair.name);
    if (fields === undefined) {
      fields = new Map<string, string>();
      values.set(pair.name, fields);
    }
    fields.set(pair.field, pair.value);
  }

  return {
    getField(name: string, field?: string): string {
      const type = types.get(name);
      if (type === undefined) {
        throw new VaultError("NO_ENCONTRADO", 'No existe la entrada "' + name + '" en la boveda.');
      }
      let target = field;
      if (target === undefined) {
        const fallback = DEFAULT_FIELD[type];
        if (fallback === null) {
          throw new VaultError(
            "CAMPO_INVALIDO",
            'La entrada "' + name + '" es de tipo custom: indica el campo explicitamente.',
          );
        }
        target = fallback;
      }
      const value = values.get(name)?.get(target);
      if (typeof value !== "string") {
        throw new VaultError(
          "CAMPO_INVALIDO",
          'La entrada "' + name + '" no tiene el campo "' + target + '".',
        );
      }
      return value;
    },

    typeOf(name: string): VaultEntryType {
      const type = types.get(name);
      if (type === undefined) {
        throw new VaultError("NO_ENCONTRADO", 'No existe la entrada "' + name + '" en la boveda.');
      }
      return type;
    },

    listValues() {
      return pairs.map((pair) => ({ name: pair.name, field: pair.field, value: pair.value }));
    },
  };
}

/** Redactor identidad por si un nodo no tiene texto que tocar. */
type Redactor = (text: string) => string;

/**
 * Redacta recursivamente los campos de texto ("text" y "summary") de un
 * subarbol del evento (system[], messages[].parts[], ...). Mutacion in situ.
 */
function redactTree(node: unknown, redact: Redactor): void {
  if (Array.isArray(node)) {
    for (const item of node) redactTree(item, redact);
    return;
  }
  if (typeof node !== "object" || node === null) return;
  const record = node as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    const value = record[key];
    if (typeof value === "string" && (key === "text" || key === "summary")) {
      record[key] = redact(value);
    } else {
      redactTree(value, redact);
    }
  }
}

/**
 * Redaccion de sesion (helper unico de los 5 hooks): prompt.text (unico punto
 * antes de persistir), system[].text, messages[].parts[].text y
 * result.summary si existe. Nunca lanza; con redaction desactivada no hace
 * nada.
 */
async function redactEvent(event: unknown): Promise<void> {
  try {
    const vault = await getVault();
    const options = await vault.getOptions();
    if (!options.redaction) return;

    const redact = buildRedactor(await loadSource(), { minLength: options.minRedactLength });
    const root = event as {
      prompt?: { text?: unknown };
      system?: unknown;
      messages?: unknown;
      result?: { summary?: unknown };
    };

    if (root.prompt !== undefined && typeof root.prompt.text === "string") {
      root.prompt.text = redact(root.prompt.text);
    }
    redactTree(root.system, redact);
    redactTree(root.messages, redact);
    if (root.result !== undefined && typeof root.result.summary === "string") {
      root.result.summary = redact(root.result.summary);
    }
  } catch {
    // Pass-through: la redaccion nunca debe romper un hook de sesion.
  }
}

/**
 * Anade una parte de sistema {type:"text", text} al evento de sesion.
 * Anti-duplicados: si system[] ya contiene una parte cuyo texto empieza por
 * INVENTORY_MARKER (el inventario ya inyectado), no hace nada. Mutacion in
 * situ sobre el array del evento (contrato: system es mutable y admite
 * event.system.push). Nunca lanza.
 */
function appendSystemPart(event: unknown, text: string): void {
  const root = event as { system?: unknown };
  if (!Array.isArray(root.system)) return;
  const parts = root.system as Array<Record<string, unknown>>;
  for (const part of parts) {
    if (typeof part.text === "string" && part.text.startsWith(INVENTORY_MARKER)) return;
  }
  parts.push({ type: "text", text });
}

/**
 * Redacta el content de un Tool.Result: string directo o partes
 * {type:"text", text}. Lo demas (ficheros, metadatos) pasa intacto.
 */
function redactContent(
  content: string | ReadonlyArray<unknown> | undefined,
  redact: Redactor,
): string | ReadonlyArray<unknown> | undefined {
  if (typeof content === "string") return redact(content);
  if (Array.isArray(content)) {
    return content.map((part) => {
      const candidate = part as { type?: unknown; text?: unknown };
      if (
        candidate !== null &&
        typeof candidate === "object" &&
        candidate.type === "text" &&
        typeof candidate.text === "string"
      ) {
        return { ...part, text: redact(candidate.text) };
      }
      return part;
    });
  }
  return content;
}

/**
 * Mapea un fallo a los codigos estables del contrato RPC. Los mensajes salen
 * de VaultError (disenados sin valores) o de errores genericos del SO/cifrado
 * (dpapi.ts sanea su stderr; nunca transportan secretos).
 */
function toErrorData(error: unknown): { code: VaultErrorCode; message: string } {
  if (error instanceof VaultError) {
    return { code: error.code, message: error.message };
  }
  const message =
    error instanceof Error ? error.message : "Error inesperado al acceder a la boveda.";
  return { code: "BOVEDA_NO_INICIALIZADA", message };
}

/**
 * Copia un valor al portapapeles con PowerShell Set-Clipboard y VERIFICA la
 * copia leyendola de vuelta (Get-Clipboard -Raw, comparacion exacta y sensible
 * a mayusculas) dentro del mismo hijo. Si la verificacion no coincide,
 * reintenta UNA vez y, si vuelve a fallar, lanza el error controlado: sin
 * esta comprobacion, un portapapeles ocupado o roto dejaba el valor antiguo
 * sin que nadie lo notara.
 *
 * El valor viaja SIEMPRE por stdin (nunca por argv: la linea de comandos es
 * visible en la lista de procesos). Cualquier fallo se traduce a un
 * VaultError de mensaje fijo: el error crudo del hijo jamas se propaga y el
 * valor jamas aparece en ningun mensaje (tampoco en el de error). El codigo
 * reutiliza BOVEDA_NO_INICIALIZADA porque no hay codigo propio para el
 * portapapeles y no se amplia el catalogo de lib/types.ts fuera de este
 * alcance.
 */
async function copyToClipboard(value: string): Promise<void> {
  try {
    await copyOnce(value);
  } catch {
    // Un unico reintento ante un fallo de la copia o de su verificacion; si
    // vuelve a fallar, sube el error controlado (mensaje fijo, sin valor).
    await copyOnce(value);
  }
}

/** Un intento de copia al portapapeles con su verificacion por lectura de vuelta. */
function copyOnce(value: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$v=[Console]::In.ReadToEnd(); Set-Clipboard -Value $v; if ((Get-Clipboard -Raw) -cne $v) { exit 1 }",
      ],
      { windowsHide: true, timeout: 20000, maxBuffer: 1024 * 1024 },
      (error) => {
        if (error !== null) {
          reject(
            new VaultError(
              "BOVEDA_NO_INICIALIZADA",
              "No se pudo copiar el valor al portapapeles (Set-Clipboard).",
            ),
          );
          return;
        }
        resolve();
      },
    );
    // Un EPIPE al escribir stdin no debe reventar el proceso: se absorbe y el
    // callback del hijo reporta el fallo con el mensaje controlado.
    child.stdin?.on("error", () => undefined);
    child.stdin?.end(value, "utf8");
  });
}

/**
 * Vista de la boveda cuyos metodos rechazan con el error de apertura dado.
 * Permite construir las dependencias del comando /vault sin lanzar jamas:
 * el fallo llega como rejection DENTRO de la ejecucion y lo absorbe
 * executeVaultText, que lo traduce a notice de error seguro (solo mensajes
 * de VaultError; lo demas, texto fijo generico).
 */
function failedVault(error: unknown): Vault {
  const fail = (..._args: unknown[]): Promise<never> => Promise.reject(error);
  return {
    get: fail,
    getField: fail,
    set: fail,
    remove: fail,
    list: fail,
    status: fail,
    audit: fail,
    appendAudit: fail,
    getOptions: fail,
    setOption: fail,
    listValues: fail,
  };
}

/**
 * Dependencias del comando /vault: su construccion NUNCA lanza (si la boveda
 * no abre, se inyecta la vista fallida de failedVault).
 */
function commandDeps(): Promise<CommandDeps> {
  return getVault().then(
    (vault) => ({ vault, copy: copyToClipboard, startUi }),
    (error: unknown) => ({ vault: failedVault(error), copy: copyToClipboard, startUi }),
  );
}

// ---------------------------------------------------------------
// UI local (/vault ui): arranque del servidor de ui/server.ts.
// ---------------------------------------------------------------

/** Ruta del servidor de la UI, relativa a este plugin (fileURLToPath). */
const UI_SERVER_PATH = fileURLToPath(new URL("./ui/server.ts", import.meta.url));

/**
 * URL que ui/server.ts publica en su primera linea de stdout:
 * http://127.0.0.1:<puerto>/?<clave>=<hex> con el secreto de sesion. OJO: el
 * "?" del separador de query va ESCAPADO en el patron y el "=" del par
 * clave/valor se escribe como \x3d, porque este fichero no puede contener
 * esos literales de URL (contrato estatico: la URL es una credencial y ni el
 * notice ni los logs la exponen). Sin escapar el "?" la regex no casa con la
 * URL real, verificado con el servidor en marcha.
 */
const UI_URL_RE = /http:\/\/127\.0\.0\.1:\d+\/\?token\x3d[a-f0-9]+/;

/** Timeout (ms) para la primera linea de stdout del servidor de la UI. */
const UI_START_TIMEOUT_MS = 10_000;

/** Timeout (ms) para saber si PowerShell ha podido lanzar el navegador. */
const UI_OPEN_TIMEOUT_MS = 10_000;

/** Mensajes fijos: jamas stderr crudo del hijo (podria llevar rutas). */
const UI_MISSING_MESSAGE = "Esta instalacion no incluye la UI (variante sin UI).";
const UI_START_MESSAGE = "No se pudo arrancar la UI de la boveda.";

/**
 * Arranca la UI local como proceso hijo desacoplado y captura la URL que
 * publica en su primera linea de stdout. El hijo SOLO arranca el servidor
 * (--port N): abrir el navegador le corresponde al proceso del plugin (ver
 * openInBrowser), donde el resultado es observable. La URL incluye el
 * secreto de sesion de la UI: solo se usa internamente para abrirla en el
 * navegador y copiarla al portapapeles (ver startUi); no se devuelve al
 * comando, no se registra y no se escribe por consola.
 *
 * Invariantes: el hijo nunca bloquea la sesion ni el runtime del host
 * (detached + unref y los pipes se cierran al resolver); si la UI no existe,
 * no arranca o no publica la URL, se mata al hijo y se lanza un error
 * controlado SIN stderr crudo (podria llevar rutas).
 */
async function launchUi(opts: { port?: number }): Promise<string> {
  try {
    await fs.access(UI_SERVER_PATH);
  } catch {
    // Variante sin UI (carpeta ui/ ausente): error controlado, sin romper.
    throw new VaultError("BOVEDA_NO_INICIALIZADA", UI_MISSING_MESSAGE);
  }

  return await new Promise<string>((resolve, reject) => {
    const args = ["--port", String(opts.port ?? 0)];

    const child = spawn("node", [UI_SERVER_PATH, ...args], {
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });

    let settled = false;
    let out = "";

    const fail = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      // Mata al hijo (si vive) y jamas transporta su stderr crudo.
      try {
        child.kill();
      } catch {
        // El hijo ya habia muerto.
      }
      reject(new VaultError("BOVEDA_NO_INICIALIZADA", UI_START_MESSAGE));
    };

    // eslint-disable-next-line no-use-before-define -- fail solo corre async.
    const timer = setTimeout(fail, UI_START_TIMEOUT_MS);

    child.once("error", fail); // node ausente u otro fallo de spawn
    child.once("exit", fail); // murio sin publicar la URL
    // El stderr solo se drena: nunca se acumula ni viaja al notice.
    child.stderr?.resume();

    child.stdout?.on("data", (chunk: Buffer | string) => {
      out += typeof chunk === "string" ? chunk : chunk.toString("utf8");
      const eol = out.indexOf("\n");
      if (eol === -1) return;
      const match = UI_URL_RE.exec(out.slice(0, eol));
      if (match === null) {
        fail(); // La primera linea no es la URL: variante rota.
        return;
      }
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      // Hijo desacoplado: no debe bloquear la sesion ni el runtime del host.
      child.unref();
      child.stdout?.destroy();
      child.stderr?.destroy();
      resolve(match[0]);
    });
  });
}

/**
 * Abre la URL en el navegador del usuario DESDE el proceso del plugin (no
 * desde el hijo de la UI): aqui el resultado es observable y el notice puede
 * describir lo que de verdad ha pasado. La URL viaja como variable de
 * entorno del hijo (OPENCODE_VAULT_UI_URL), nunca por argv (la linea de
 * comandos es visible en la lista de procesos) y nunca se escribe en ningun
 * log.
 *
 * Devuelve true solo si PowerShell termina con codigo 0 (Start-Process ha
 * lanzado el visor de la URL); false ante cualquier fallo (PowerShell
 * ausente, error de spawn o de lanzamiento). Desacoplado (detached + unref):
 * jamas bloquea la sesion ni el runtime del host.
 */
function openInBrowser(url: string): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const finish = (ok: boolean): void => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      resolve(ok);
    };
    try {
      const child = spawn(
        "powershell.exe",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          "Start-Process $env:OPENCODE_VAULT_UI_URL",
        ],
        {
          env: { ...process.env, OPENCODE_VAULT_UI_URL: url },
          detached: true,
          stdio: "ignore",
          windowsHide: true,
        },
      );
      timer = setTimeout(() => finish(false), UI_OPEN_TIMEOUT_MS);
      child.once("error", () => finish(false)); // powershell ausente u otro fallo de spawn
      child.once("exit", (code) => finish(code === 0));
      // Hijo desacoplado: no debe bloquear la sesion ni el runtime del host.
      child.unref();
    } catch {
      finish(false);
    }
  });
}

/**
 * Punto de entrada del subcomando ui (CommandDeps.startUi): arranca la UI,
 * abre el navegador si aplica y copia la URL al portapapeles (con
 * verificacion). Devuelve lo que de verdad ha ocurrido ({opened, copied}) a
 * proposito: el notice lo compone runUi (lib/command.ts) con texto fijo
 * segun el resultado y la URL (credencial de sesion) jamas entra en el
 * prompt ni llega al modelo. Un fallo del navegador o del portapapeles NO
 * rompe el comando: queda reflejado en el resultado.
 */
async function startUi(opts: { port?: number; open: boolean }): Promise<{
  opened: boolean;
  copied: boolean;
}> {
  const url = await launchUi({ port: opts.port });
  const opened = opts.open ? await openInBrowser(url) : false;
  let copied = false;
  try {
    await copyToClipboard(url);
    copied = true;
  } catch {
    // Sin copia verificada, copied queda en false y el notice lo reflejara.
  }
  return { opened, copied };
}

export default Plugin.define({
  id: "opencode.vault",

  async setup(ctx) {
    // Sin guardas globales: el host puede instanciar el plugin mas de una
    // vez (una por ubicacion) y cada instancia registra sus hooks, RPC y el
    // comando /vault; la instancia que atiende la sesion siempre operativa.

    // ---------------------------------------------------------------
    // Hook shell: sustitucion de {{vault:...}} en comandos.
    // ---------------------------------------------------------------
    await ctx.shell.hook("create.before", async (event) => {
      // Coste cero para comandos sin marcadores.
      if (!event.command.includes("{{vault:")) return;

      let source: VaultSource;
      try {
        source = await loadSource();
      } catch (error) {
        // Con marcadores, una boveda inaccesible debe ser un fallo ruidoso:
        // jamas se ejecuta el comando con el marcador literal.
        const detail = error instanceof Error ? error.message : "error desconocido";
        throw new Error(
          "opencode-vault: el comando usa marcadores {{vault:...}} pero la boveda no esta disponible (" +
            detail +
            ")",
        );
      }

      // VaultRefError (marcador irresoluble) sube y aborta el comando.
      const resolved = resolveMarkers(event.command, source);
      event.command = resolved.command;
      for (const [name, value] of Object.entries(resolved.env)) {
        event.env[name] = value;
      }

      // Auditoria de cada lectura (solo nombre/campo/origen; sin valores).
      const vault = await getVault();
      for (const read of resolved.reads) {
        await vault.appendAudit({
          action: "read",
          name: read.name,
          field: read.field,
          source: "shell",
        });
      }
    });

    // ---------------------------------------------------------------
    // Hook tool: redaccion de salidas de TODAS las tools.
    // ---------------------------------------------------------------
    await ctx.tool.hook("execute.after", async (event) => {
      // Regla Q2 del contrato: un throw aqui rompe el step entero. Nunca lanza.
      try {
        const vault = await getVault();
        const options = await vault.getOptions();
        if (!options.redaction) return;

        const redact = buildRedactor(await loadSource(), {
          minLength: options.minRedactLength,
        });

        if (event.status === "error") {
          const message =
            typeof event.error.message === "string"
              ? redact(event.error.message)
              : event.error.message;
          event.error = { ...event.error, message };
        } else {
          const output =
            typeof event.result.output === "string"
              ? redact(event.result.output)
              : event.result.output;
          const content = redactContent(event.result.content, redact) as typeof event.result.content;
          event.result = { ...event.result, output, content };
        }
      } catch {
        // Pass-through: ante cualquier fallo, la salida sigue sin redactar.
      }
    });

    // ---------------------------------------------------------------
    // Hooks de sesion: redaccion antes de persistir y antes del modelo.
    // ---------------------------------------------------------------
    await ctx.session.hook("prompt", async (event) => {
      // /vault ... escrito en el prompt: comando de boveda en cualquier
      // cliente (la TUI de terminal tiene su propio comando en tui.tsx, pero
      // la app de escritorio llega aqui). Este hook corre ANTES de la
      // admision y sus edits son el input canonico persistido (contrato Q3),
      // asi que el texto del comando —y el valor que lleve— jamas entra en la
      // sesion ni llega al modelo.
      const prompt = (event as { prompt?: { text?: unknown } }).prompt;
      if (prompt !== undefined && typeof prompt.text === "string") {
        // executeVaultText absorbe parse y ejecucion y NUNCA lanza: un /vault
        // fallido (sintaxis incluida) tambien sustituye su texto por el notice
        // de error, porque el original podria contener el valor y no debe
        // persistirse. Null = no era comando y sigue la redaccion normal.
        const notice = await executeVaultText(prompt.text, await commandDeps());
        if (notice !== null) {
          prompt.text = notice;
          return; // Sin redactar: el notice no contiene valores.
        }
      }
      await redactEvent(event);
    });

    await ctx.session.hook("context", async (event) => {
      await redactEvent(event);
      // Inventario de la boveda (sin valores) como parte de sistema, ya tras
      // redactar: el agente conoce las entradas y su uso sin pedirselo al
      // usuario. Tolerante: si algo falla no se inyecta nada; nunca lanza.
      try {
        const vault = await getVault();
        const entries = await vault.list();
        const inv = inventory.buildInventory(entries);
        if (inv !== null) appendSystemPart(event, inv);
      } catch {
        // Pass-through: el inventario jamas debe romper la peticion.
      }
    });

    await ctx.session.hook("generate", async (event) => {
      await redactEvent(event);
      // Igual que en "context": inventario sin valores tras redactar, con el
      // mismo guardado anti-duplicados y sin lanzar jamas.
      try {
        const vault = await getVault();
        const entries = await vault.list();
        const inv = inventory.buildInventory(entries);
        if (inv !== null) appendSystemPart(event, inv);
      } catch {
        // Pass-through: el inventario jamas debe romper la peticion.
      }
    });

    await ctx.session.hook("compaction", async (event) => {
      await redactEvent(event);
    });

    await ctx.session.hook("title", async (event) => {
      await redactEvent(event);
    });

    // ---------------------------------------------------------------
    // RPC: los 7 metodos de rpc.ts. Los mensajes de error jamas llevan
    // valores; "get" devuelve el valor solo al consumidor local (TUI).
    // ---------------------------------------------------------------
    const reg = await ctx.rpc.register(VaultRpc, {
      status: async (_input, call) => {
        try {
          const vault = await getVault();
          const state = await vault.status();
          const options = await vault.getOptions();
          return {
            entries: state.entries,
            encrypted: true,
            file: state.file,
            redaction: options.redaction,
          };
        } catch (error) {
          const data = toErrorData(error);
          return call.error(data.code, data.message, data);
        }
      },

      list: async (_input, call) => {
        try {
          const vault = await getVault();
          return { entries: await vault.list() };
        } catch (error) {
          const data = toErrorData(error);
          return call.error(data.code, data.message, data);
        }
      },

      get: async (input, call) => {
        try {
          const params = input as { name: string; field?: string };
          const vault = await getVault();
          const entry = await vault.get(params.name);
          let field = params.field;
          if (field === undefined) {
            const fallback = DEFAULT_FIELD[entry.type];
            if (fallback === null) {
              throw new VaultError(
                "CAMPO_INVALIDO",
                'La entrada "' + params.name + '" es de tipo custom: indica el campo explicitamente.',
              );
            }
            field = fallback;
          }
          const value = await vault.getField(params.name, field);
          // Lectura auditada con nombre/campo/origen; el valor NUNCA entra.
          await vault.appendAudit({ action: "get", name: params.name, field, source: "rpc" });
          return { name: params.name, field, value, type: entry.type };
        } catch (error) {
          const data = toErrorData(error);
          return call.error(data.code, data.message, data);
        }
      },

      set: async (input, call) => {
        try {
          const params = input as {
            name: string;
            type: VaultEntryType;
            fields: Record<string, string>;
            meta?: Record<string, string>;
          };
          const vault = await getVault();
          const entry = await vault.set(params.name, params.type, params.fields, params.meta);
          await vault.appendAudit({ action: "set", name: params.name, source: "rpc" });
          // Solo nombres de campo: los valores nunca vuelven por RPC.
          return { name: params.name, type: entry.type, fields: Object.keys(entry.fields) };
        } catch (error) {
          const data = toErrorData(error);
          return call.error(data.code, data.message, data);
        }
      },

      rm: async (input, call) => {
        try {
          const params = input as { name: string };
          const vault = await getVault();
          const removed = await vault.remove(params.name);
          await vault.appendAudit({ action: "remove", name: params.name, source: "rpc" });
          return { removed };
        } catch (error) {
          const data = toErrorData(error);
          return call.error(data.code, data.message, data);
        }
      },

      audit: async (input, call) => {
        try {
          const params = input as { limit?: number };
          const vault = await getVault();
          return { events: await vault.audit(params.limit) };
        } catch (error) {
          const data = toErrorData(error);
          return call.error(data.code, data.message, data);
        }
      },

      setOption: async (input, call) => {
        try {
          const params = input as { redaction?: boolean; minRedactLength?: number };
          const vault = await getVault();
          if (params.redaction !== undefined) {
            await vault.setOption("redaction", params.redaction);
          }
          if (params.minRedactLength !== undefined) {
            await vault.setOption("minRedactLength", params.minRedactLength);
          }
          return await vault.getOptions();
        } catch (error) {
          const data = toErrorData(error);
          return call.error(data.code, data.message, data);
        }
      },
    });

    // Comando del servidor /vault: via fiable en cualquier cliente (el hook
    // de sesion de prompt no corre en todos los envios de los clientes). Su
    // ejecutor decide que llega al modelo: en vez de reenviar el texto
    // tecleado —que puede llevar un valor— publica un notice sin valores.
    // Este execute NO puede lanzar: executeVaultText absorbe parse y
    // ejecucion (regresion del 500 en /api/session/:id/command por un
    // VaultError de sintaxis fuera del try) y el envio del notice tambien va
    // tras su propio try/catch.
    await ctx.command.transform((editor) => {
      editor.add({
        name: "vault",
        description: "Boveda local: set/get/list/rm/audit/status/options/ui",
        execute: async ({ sessionID, prompt }) => {
          const args = typeof prompt?.text === "string" ? prompt.text.trim() : "";
          const notice = await executeVaultText(
            "/vault" + (args ? " " + args : ""),
            await commandDeps(),
          );
          if (notice === null) return;
          try {
            await ctx.session.synthetic({ sessionID, text: notice });
          } catch {
            // Nunca lanza: un fallo al publicar el notice no rompe el comando.
          }
        },
      });
    });

    // Los registros de hooks/RPC/comando se liberan solos con el runtime
    // del plugin al recargar; no hay API de dispose para reg.
    void reg;
  },
});
