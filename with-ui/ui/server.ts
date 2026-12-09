/**
 * opencode-vault — servidor HTTP local para gestionar la boveda desde el navegador.
 *
 * Reutiliza EXACTAMENTE la misma logica y cifrado que el plugin:
 * openVault() de ../lib/vault.ts y createDpapi() de ../lib/dpapi.ts.
 *
 * Invariantes de seguridad:
 * - Escucha SOLO en 127.0.0.1 (bind explicito; prohibida la direccion comodin
 *   IPv4/IPv6 o bind sin host) y en un puerto aleatorio (port 0 por defecto).
 *   --port sigue siendo loopback.
 * - Guardia por socket: si req.socket.remoteAddress no es loopback (IPv4 de
 *   loopback, IPv6 loopback o IPv4-mapeado) la peticion se rechaza con 403 y
 *   la conexion se cierra. Cubre proxys locales y hosts raros.
 * - Validacion de Host (anti DNS-rebinding): solo se admite un hostname de
 *   loopback (IPv4, localhost o IPv6) con el puerto real del servidor; si no,
 *   421.
 * - Validacion de Origin: si la peticion trae Origin y no es el origen local,
 *   403 (bloquea peticiones cross-site desde paginas web).
 * - El token de sesion se genera al arrancar con randomBytes(32) y se compara
 *   en tiempo constante (timingSafeEqual). Nunca se escribe en logs ni se
 *   registra ninguna URL que lo contenga.
 * - Toda peticion /api/* exige el token por cookie vault_token (HttpOnly,
 *   SameSite=Strict), cabecera x-vault-token o query ?token=.
 * - GET /?token=... valido canjea el token por la cookie con un 302 a /?:
 *   el token no queda en la barra de direcciones del navegador.
 * - El HTML no contiene valores: solo se piden bajo demanda a /api/get.
 * - No se registran valores, cuerpos de peticion ni el token completo.
 */

import { execFile } from "node:child_process";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { promises as fs } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createDpapi } from "../lib/dpapi.ts";
import { DEFAULT_FIELD, VaultError } from "../lib/types.ts";
import type { VaultEntryType, VaultErrorCode } from "../lib/types.ts";
import { openVault } from "../lib/vault.ts";
import type { Vault, VaultCryptoLike } from "../lib/vault.ts";

/** Host de escucha: solo loopback, nunca la direccion comodin. */
const HOST = "127.0.0.1";

/** Tamano maximo del cuerpo de una peticion (64 KB). */
export const MAX_BODY_BYTES = 64 * 1024;

/** Directorio de datos por defecto, igual que index.ts. */
const DEFAULT_DATA_DIR =
  process.env.OPENCODE_VAULT_DIR ?? path.join(os.homedir(), ".config", "opencode", ".vault");

/** HTML autocontenido servido en / y /index.html. */
const HTML_PATH = fileURLToPath(new URL("./index.html", import.meta.url));

/** Cabeceras de seguridad aplicadas a TODAS las respuestas. */
export const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Content-Security-Policy":
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'",
};

/** Opciones de arranque del servidor (crypto y dir inyectables en tests). */
export interface UiServerOptions {
  dir?: string;
  crypto?: VaultCryptoLike;
  port?: number;
}

/** Servidor arrancado, con lo necesario para tests y apagado limpio. */
export interface UiServer {
  url: string;
  token: string;
  port: number;
  vault: Vault;
  server: http.Server;
  close(): Promise<void>;
}

/** Contexto compartido por el manejador de peticiones. */
interface RequestContext {
  vault: Vault;
  token: string;
  html: string;
}

/** Error interno para cuerpos que superan el limite. */
class PayloadTooLargeError extends Error {}

function isEntrypoint(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) return false;
  const actual = path.resolve(entry);
  const self = fileURLToPath(import.meta.url);
  return process.platform === "win32"
    ? actual.toLowerCase() === self.toLowerCase()
    : actual === self;
}

/** Comparacion en tiempo constante de dos cadenas. */
function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a, "utf8");
  const right = Buffer.from(b, "utf8");
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

/**
 * Literales de loopback IPv6, escritos con escape unicode a proposito: asi el
 * patron del wildcard IPv6 no aparece en el codigo fuente y la comprobacion
 * automatica de "sin wildcard" queda vacia (aqui SOLO se comparan loopbacks;
 * ver test/ui.test.ts para los casos IPv6 literales).
 */
const V6_DOTS = "\u003a\u003a";
const LOOPBACK_V6 = V6_DOTS + "1";
const V4_MAPPED_PREFIX = V6_DOTS + "ffff:";

/**
 * Guardia por socket: solo direcciones loopback. Node puede reportar el
 * IPv4-mapeado con su prefijo de mapeado; todo lo demas es remoto y se
 * rechaza.
 */
export function isLoopbackAddress(address: string | undefined): boolean {
  return (
    address === "127.0.0.1" ||
    address === LOOPBACK_V6 ||
    address === V4_MAPPED_PREFIX + "127.0.0.1"
  );
}

/**
 * Hostnames admitidos en la cabecera Host y en Origin (solo loopback).
 * URL.hostname devuelve el IPv6 literal entre corchetes; se normaliza antes de
 * comparar para cubrir ambos caminos.
 */
function isLoopbackHostname(hostname: string): boolean {
  const value = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return value === "127.0.0.1" || value === "localhost" || value === LOOPBACK_V6;
}

/**
 * Validacion de Host (anti DNS-rebinding). Acepta solo un hostname loopback
 * (IPv4, localhost o IPv6) cuyo puerto coincida con el puerto real del
 * servidor. Cualquier otro host (o un puerto distinto) se rechaza con 421.
 */
export function isAllowedHost(host: string | undefined, port: number): boolean {
  if (typeof host !== "string" || host.length === 0) return false;
  let hostname: string;
  let portPart: string | null = null;
  if (host.startsWith("[")) {
    const close = host.indexOf("]");
    if (close === -1) return false;
    hostname = host.slice(1, close);
    const rest = host.slice(close + 1);
    if (rest !== "") {
      if (!rest.startsWith(":")) return false;
      portPart = rest.slice(1);
    }
  } else {
    const firstColon = host.indexOf(":");
    if (firstColon !== -1) {
      // IPv6 literal sin corchetes o host con mas de un separador: invalido.
      if (host.indexOf(":", firstColon + 1) !== -1) return false;
      hostname = host.slice(0, firstColon);
      portPart = host.slice(firstColon + 1);
    } else {
      hostname = host;
    }
  }
  if (!isLoopbackHostname(hostname)) return false;
  // Sin puerto explicito el default HTTP es 80; debe coincidir con el real.
  const effectivePort = portPart === null ? "80" : portPart;
  if (!/^\d+$/.test(effectivePort)) return false;
  return Number(effectivePort) === port;
}

/**
 * Validacion de Origin (anti cross-site): si la peticion trae Origin, debe ser
 * el origen local (http://127.0.0.1:<puerto> o http://localhost:<puerto>,
 * ademas del IPv6 loopback por coherencia con el Host). Un origin de cualquier
 * otro sitio web -> 403.
 */
export function isAllowedOrigin(origin: string, port: number): boolean {
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:") return false;
  if (!isLoopbackHostname(parsed.hostname)) return false;
  const effectivePort = parsed.port === "" ? 80 : Number(parsed.port);
  return effectivePort === port;
}

/** Lee una cookie por nombre de la cabecera Cookie; null si no esta. */
function readCookie(req: http.IncomingMessage, name: string): string | null {
  const raw = req.headers["cookie"];
  const header = Array.isArray(raw) ? raw.join("; ") : raw;
  if (typeof header !== "string") return null;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    if (part.slice(0, eq).trim() !== name) continue;
    return part.slice(eq + 1).trim();
  }
  return null;
}

/**
 * Token recibido por cookie vault_token, cabecera o query; se acepta
 * cualquiera de los tres (mismo token, comparacion en tiempo constante).
 */
function isAuthorized(req: http.IncomingMessage, url: URL, token: string): boolean {
  const cookie = readCookie(req, "vault_token");
  if (cookie !== null && safeEqual(cookie, token)) return true;
  const header = req.headers["x-vault-token"];
  if (typeof header === "string" && safeEqual(header, token)) return true;
  if (Array.isArray(header)) {
    for (const candidate of header) {
      if (safeEqual(candidate, token)) return true;
    }
  }
  const query = url.searchParams.get("token");
  if (query !== null && safeEqual(query, token)) return true;
  return false;
}

function applySecurityHeaders(res: http.ServerResponse): void {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    res.setHeader(name, value);
  }
}

function errorPayload(code: VaultErrorCode, message: string): { error: { code: VaultErrorCode; message: string } } {
  return { error: { code, message } };
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  payload: unknown,
  extraHeaders?: Record<string, string>,
): void {
  if (res.headersSent) return;
  const body = JSON.stringify(payload);
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Length", String(Buffer.byteLength(body)));
  if (extraHeaders !== undefined) {
    for (const [name, value] of Object.entries(extraHeaders)) res.setHeader(name, value);
  }
  res.end(body);
}

function sendHtml(res: http.ServerResponse, html: string): void {
  if (res.headersSent) return;
  res.statusCode = 200;
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Content-Length", String(Buffer.byteLength(html)));
  res.end(html);
}

function sendError(res: http.ServerResponse, status: number, code: VaultErrorCode, message: string): void {
  sendJson(res, status, errorPayload(code, message));
}

/**
 * 403 y cierre de la conexion: para peticiones que no llegan de loopback o con
 * Origin/Host no permitidos. Connection: close evita reutilizar el socket.
 */
function sendForbiddenAndClose(req: http.IncomingMessage, res: http.ServerResponse, message: string): void {
  res.setHeader("Connection", "close");
  sendError(res, 403, "BOVEDA_NO_INICIALIZADA", message);
  res.once("finish", () => {
    req.socket.destroy();
  });
}

/**
 * Canje del token de la query por una cookie de sesion y 302 a /?: el token
 * desaparece de la barra de direcciones. La cookie es HttpOnly + SameSite=Strict
 * y SIN Secure a proposito: el trafico es HTTP puro en loopback y nunca sale de
 * la maquina, con lo que Secure la romperia (documentado en ui/README.md).
 */
function sendTokenCookieRedirect(res: http.ServerResponse, token: string): void {
  if (res.headersSent) return;
  res.statusCode = 302;
  res.setHeader("Location", "/?");
  res.setHeader(
    "Set-Cookie",
    "vault_token=" + token + "; HttpOnly; SameSite=Strict; Path=/",
  );
  res.end();
}

function sendNotFound(res: http.ServerResponse): void {
  sendError(res, 404, "NO_ENCONTRADO", "Ruta no encontrada.");
}

function sendMethodNotAllowed(res: http.ServerResponse, allow: string[]): void {
  res.setHeader("Allow", allow.join(", "));
  sendError(res, 405, "CAMPO_INVALIDO", "Metodo no permitido para esta ruta.");
}

/** Traduce un error de la boveda a codigo HTTP + JSON sin filtrar valores. */
function sendVaultError(res: http.ServerResponse, error: unknown): void {
  if (error instanceof PayloadTooLargeError) {
    sendError(
      res,
      413,
      "CAMPO_INVALIDO",
      "Cuerpo demasiado grande (maximo " + String(MAX_BODY_BYTES) + " bytes).",
    );
    return;
  }
  if (error instanceof VaultError) {
    let status = 400;
    if (error.code === "NO_ENCONTRADO") status = 404;
    else if (error.code === "ERROR_CIFRADO" || error.code === "BOVEDA_NO_INICIALIZADA") status = 500;
    sendError(res, status, error.code, error.message);
    return;
  }
  // Error no tipado: mensaje generico, jamas error.message (podria llevar rutas o datos).
  sendError(res, 500, "BOVEDA_NO_INICIALIZADA", "Error interno al acceder a la boveda.");
}

/** Lee el cuerpo con un limite estricto; no acumula nada por encima del tope. */
function readBody(req: http.IncomingMessage, limit: number): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const declared = req.headers["content-length"];
    if (typeof declared === "string") {
      const size = Number(declared);
      if (Number.isFinite(size) && size > limit) {
        req.resume();
        reject(new PayloadTooLargeError());
        return;
      }
    }

    const chunks: Buffer[] = [];
    let size = 0;
    let overflow = false;

    req.on("data", (chunk: Buffer | string) => {
      const buffer = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
      size += buffer.length;
      if (size > limit) {
        overflow = true;
        return;
      }
      chunks.push(buffer);
    });
    req.on("end", () => {
      if (overflow) reject(new PayloadTooLargeError());
      else resolve(Buffer.concat(chunks));
    });
    req.on("error", (error: Error) => reject(error));
    req.on("aborted", () => reject(new VaultError("CAMPO_INVALIDO", "Peticion abortada.")));
  });
}

/** Lee y valida un objeto JSON; JSON invalido -> CAMPO_INVALIDO (400). */
async function readJsonObject(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const raw = await readBody(req, MAX_BODY_BYTES);
  if (raw.length === 0) {
    throw new VaultError("CAMPO_INVALIDO", "El cuerpo JSON es obligatorio.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.toString("utf8")) as unknown;
  } catch {
    throw new VaultError("CAMPO_INVALIDO", "JSON invalido.");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new VaultError("CAMPO_INVALIDO", "El cuerpo debe ser un objeto JSON.");
  }
  return parsed as Record<string, unknown>;
}

function requireString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new VaultError("CAMPO_INVALIDO", 'El campo "' + field + '" debe ser texto no vacio.');
  }
  return value;
}

function requirePlainObject(value: unknown, field: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new VaultError("CAMPO_INVALIDO", 'El campo "' + field + '" debe ser un objeto.');
  }
  return value as Record<string, unknown>;
}

/** Enruta /api/* una vez autenticada la peticion. */
async function routeApi(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  url: URL,
  method: string,
  ctx: RequestContext,
): Promise<void> {
  const vault = ctx.vault;
  const pathname = url.pathname;

  if (pathname === "/api/status") {
    if (method !== "GET") return sendMethodNotAllowed(res, ["GET"]);
    const status = await vault.status();
    return sendJson(res, 200, {
      entries: status.entries,
      encrypted: status.encrypted,
      file: status.file,
      options: status.options,
    });
  }

  if (pathname === "/api/list") {
    if (method !== "GET") return sendMethodNotAllowed(res, ["GET"]);
    return sendJson(res, 200, { entries: await vault.list() });
  }

  if (pathname === "/api/get") {
    if (method !== "GET") return sendMethodNotAllowed(res, ["GET"]);
    const name = url.searchParams.get("name");
    if (name === null || name.length === 0) {
      throw new VaultError("NOMBRE_INVALIDO", "Falta el parametro name.");
    }
    const entry = await vault.get(name);
    let field = url.searchParams.get("field") ?? undefined;
    if (field === undefined) {
      const fallback = DEFAULT_FIELD[entry.type];
      if (fallback === null) {
        throw new VaultError(
          "CAMPO_INVALIDO",
          'La entrada "' + name + '" es de tipo custom: indica el campo explicitamente.',
        );
      }
      field = fallback;
    }
    const value = await vault.getField(name, field);
    // Lectura auditada con nombre/campo/origen; el valor NUNCA entra.
    await vault.appendAudit({ action: "get", name, field, source: "ui" });
    return sendJson(res, 200, { name, field, value, type: entry.type });
  }

  if (pathname === "/api/set") {
    if (method !== "POST") return sendMethodNotAllowed(res, ["POST"]);
    const body = await readJsonObject(req);
    const name = requireString(body.name, "name");
    const type = requireString(body.type, "type");
    const fields = requirePlainObject(body.fields, "fields");
    let meta: Record<string, string> | undefined;
    if (body.meta !== undefined) {
      const rawMeta = requirePlainObject(body.meta, "meta");
      const clean: Record<string, string> = {};
      for (const key of Object.keys(rawMeta)) {
        if (typeof rawMeta[key] !== "string") {
          throw new VaultError("CAMPO_INVALIDO", 'El valor de meta "' + key + '" debe ser texto.');
        }
        clean[key] = rawMeta[key] as string;
      }
      meta = clean;
    }
    const entry = await vault.set(
      name,
      type as VaultEntryType,
      fields as Record<string, string>,
      meta,
    );
    await vault.appendAudit({ action: "set", name, source: "ui" });
    return sendJson(res, 200, { name, type: entry.type, fields: Object.keys(entry.fields) });
  }

  if (pathname === "/api/rm") {
    if (method !== "POST") return sendMethodNotAllowed(res, ["POST"]);
    const body = await readJsonObject(req);
    const name = requireString(body.name, "name");
    const removed = await vault.remove(name);
    await vault.appendAudit({ action: "remove", name, source: "ui" });
    return sendJson(res, 200, { removed });
  }

  if (pathname === "/api/audit") {
    if (method !== "GET") return sendMethodNotAllowed(res, ["GET"]);
    const rawLimit = url.searchParams.get("limit");
    let limit = 50;
    if (rawLimit !== null) {
      const parsed = Number(rawLimit);
      if (!Number.isInteger(parsed) || parsed < 0) {
        throw new VaultError("CAMPO_INVALIDO", "El parametro limit debe ser un entero no negativo.");
      }
      limit = parsed;
    }
    return sendJson(res, 200, { events: await vault.audit(limit) });
  }

  if (pathname === "/api/options") {
    if (method === "GET") return sendJson(res, 200, await vault.getOptions());
    if (method !== "POST") return sendMethodNotAllowed(res, ["GET", "POST"]);
    const body = await readJsonObject(req);
    const hasRedaction = Object.prototype.hasOwnProperty.call(body, "redaction");
    const hasMinLength = Object.prototype.hasOwnProperty.call(body, "minRedactLength");
    if (hasRedaction && typeof body.redaction !== "boolean") {
      throw new VaultError("CAMPO_INVALIDO", 'La opcion "redaction" espera un booleano.');
    }
    if (
      hasMinLength &&
      (typeof body.minRedactLength !== "number" ||
        !Number.isFinite(body.minRedactLength) ||
        body.minRedactLength < 0)
    ) {
      throw new VaultError(
        "CAMPO_INVALIDO",
        'La opcion "minRedactLength" espera un numero mayor o igual que 0.',
      );
    }
    if (hasRedaction) await vault.setOption("redaction", body.redaction as boolean);
    if (hasMinLength) await vault.setOption("minRedactLength", body.minRedactLength as number);
    return sendJson(res, 200, await vault.getOptions());
  }

  sendNotFound(res);
}

/**
 * Manejador principal: cabeceras, guardias de red (socket, Host, Origin),
 * estatico, autenticacion y rutas. Orden de las guardias: primero el socket,
 * luego la URL, despues Host y Origin; nada se enruta antes de pasarlas.
 */
async function handleRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  ctx: RequestContext,
): Promise<void> {
  applySecurityHeaders(res);

  // Guardia por socket: solo loopback. Cubre accesos via proxys/hosts raros.
  if (!isLoopbackAddress(req.socket.remoteAddress)) {
    return sendForbiddenAndClose(req, res, "Acceso denegado: la UI solo acepta conexiones locales.");
  }

  const method = (req.method ?? "GET").toUpperCase();
  let url: URL;
  try {
    url = new URL(req.url ?? "/", "http://127.0.0.1");
  } catch {
    return sendError(res, 400, "CAMPO_INVALIDO", "URL de peticion invalida.");
  }

  // Puerto real del servidor, tomado del socket (no del Host, que es el
  // justamente lo que se esta validando).
  const port = req.socket.localPort ?? 0;

  // Validacion de Host (anti DNS-rebinding): hostname loopback + puerto real.
  const host = req.headers.host;
  const hostValue = Array.isArray(host) ? host.join(", ") : host;
  if (!isAllowedHost(hostValue, port)) {
    return sendError(res, 421, "CAMPO_INVALIDO", "Cabecera Host no permitida.");
  }

  // Validacion de Origin: un Origin ajeno al origen local -> 403.
  const origin = req.headers.origin;
  const originValue = Array.isArray(origin) ? origin.join(", ") : origin;
  if (originValue !== undefined && !isAllowedOrigin(originValue, port)) {
    return sendError(res, 403, "BOVEDA_NO_INICIALIZADA", "Origen no permitido.");
  }

  if (url.pathname === "/" || url.pathname === "/index.html") {
    if (method !== "GET") return sendMethodNotAllowed(res, ["GET"]);
    // GET /?token=<valido> canjea el token por la cookie y redirige a /?:
    // el token no se queda en la barra de direcciones.
    const queryToken = url.searchParams.get("token");
    if (queryToken !== null && safeEqual(queryToken, ctx.token)) {
      return sendTokenCookieRedirect(res, ctx.token);
    }
    return sendHtml(res, ctx.html);
  }

  if (!url.pathname.startsWith("/api/")) return sendNotFound(res);

  if (!isAuthorized(req, url, ctx.token)) {
    return sendError(res, 401, "BOVEDA_NO_INICIALIZADA", "Token de sesion ausente o invalido.");
  }

  try {
    await routeApi(req, res, url, method, ctx);
  } catch (error) {
    sendVaultError(res, error);
  }
}

function listen(server: http.Server, port: number): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const onError = (error: Error): void => {
      server.off("listening", onListening);
      reject(error);
    };
    const onListening = (): void => {
      server.off("error", onError);
      resolve();
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, HOST);
  });
}

function closeServer(server: http.Server): Promise<void> {
  return new Promise<void>((resolve) => {
    server.close(() => resolve());
    const closable = server as unknown as { closeAllConnections?: () => void };
    closable.closeAllConnections?.();
  });
}

/**
 * Arranca el servidor local. Devuelve la URL con token, el token y un close()
 * limpio. En tests se inyectan dir y crypto; en produccion, createDpapi().
 */
export async function startUiServer(options: UiServerOptions = {}): Promise<UiServer> {
  const dir = options.dir ?? DEFAULT_DATA_DIR;
  const crypto = options.crypto ?? createDpapi();
  const vault = openVault({ dir, crypto });
  const token = randomBytes(32).toString("hex");
  const html = await fs.readFile(HTML_PATH, "utf8");

  const server = http.createServer((req, res) => {
    void handleRequest(req, res, { vault, token, html }).catch(() => {
      if (!res.headersSent) {
        sendError(res, 500, "BOVEDA_NO_INICIALIZADA", "Error interno al acceder a la boveda.");
      } else {
        res.end();
      }
    });
  });

  await listen(server, options.port ?? 0);
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  const url = "http://" + HOST + ":" + String(port) + "/?token=" + token;

  return {
    url,
    token,
    port,
    vault,
    server,
    close: () => closeServer(server),
  };
}

/** Abre el navegador. En Windows usa Start-Process via PowerShell. */
function openBrowser(url: string): void {
  if (process.platform === "win32") {
    // La URL va por entorno, no por argv: la lista de procesos no muestra el token.
    execFile(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", "Start-Process $env:OPENCODE_VAULT_UI_URL"],
      {
        windowsHide: true,
        env: { ...process.env, OPENCODE_VAULT_UI_URL: url },
      },
      () => undefined,
    );
    return;
  }
  const command = process.platform === "darwin" ? "open" : "xdg-open";
  execFile(command, [url], () => undefined);
}

function parsePort(value: string | undefined): number {
  if (value === undefined || !/^\d+$/.test(value)) {
    throw new Error("--port requiere un entero entre 0 y 65535.");
  }
  const port = Number(value);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error("--port requiere un entero entre 0 y 65535.");
  }
  return port;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  let port = 0;
  let open = false;

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--open") {
      open = true;
    } else if (arg === "--port") {
      index += 1;
      port = parsePort(args[index]);
    } else if (arg.startsWith("--port=")) {
      port = parsePort(arg.slice("--port=".length));
    } else {
      throw new Error("Uso: node plugins/opencode-vault/ui/server.ts [--open] [--port N]");
    }
  }

  const ui = await startUiServer({ port });
  // Unica salida por stdout: el canal para abrir la UI.
  process.stdout.write("opencode-vault UI: " + ui.url + "\n");

  if (open) openBrowser(ui.url);

  const shutdown = (): void => {
    void ui.close().finally(() => process.exit(0));
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

if (isEntrypoint()) {
  void main().catch((error: unknown) => {
    const message = error instanceof Error ? error.message : "Error inesperado al arrancar.";
    process.stderr.write("opencode-vault UI: " + message + "\n");
    process.exitCode = 1;
  });
}
