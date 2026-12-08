/**
 * opencode-vault -- backend de cifrado DPAPI (Windows, ambito CurrentUser).
 *
 * Modulo autocontenido: no importa nada de los demas modulos del plugin
 * (otras fases pueden estar escribiendo en paralelo en lib/). El contrato
 * local VaultCrypto es el que consumira el resto de fases.
 *
 * Invariante de seguridad: el dato en claro viaja SOLO por stdin del proceso
 * PowerShell y el resultado SOLO por stdout (base64). Nunca por argv (visible
 * en el process list) ni por archivos de disco. Los mensajes de error jamas
 * incluyen el contenido secreto ni el stderr crudo del hijo (que podria
 * ecoar datos).
 *
 * Invocacion: powershell.exe -NoProfile -NonInteractive -Command <script>,
 * via child_process.execFile con timeout 20 s, maxBuffer 16 MiB y windowsHide.
 */

import { execFile } from "node:child_process";

/** Contrato de cifrado/descifrado de la boveda. */
export interface VaultCrypto {
  protect(data: Buffer): Promise<string>;
  unprotect(b64: string): Promise<Buffer>;
  readonly kind: string;
}

/** Limite de tiempo por invocacion de PowerShell (ms). */
const TIMEOUT_MS = 20_000;

/** Limite de stdout/stderr acumulado por invocacion (bytes). */
const MAX_BUFFER = 16 * 1024 * 1024;

/** Interprete usado por defecto en Windows. */
const POWERSHELL = "powershell.exe";

/**
 * Script PowerShell (PROTECT): lee el stdin binario completo con
 * [Console]::OpenStandardInput(), aplica DPAPI CurrentUser y escribe SOLO el
 * base64 del blob por [Console]::Out.Write(...). Una sola linea para minimizar
 * riesgos de quoting en argv. Cualquier fallo -> exit 1 (el detalle nunca
 * viaja por stdout).
 */
const PS_PROTECT = [
  "$ErrorActionPreference='Stop'",
  "try{",
  "Add-Type -AssemblyName System.Security",
  "$in=[Console]::OpenStandardInput()",
  "$ms=New-Object IO.MemoryStream",
  "$in.CopyTo($ms)",
  "$bytes=$ms.ToArray()",
  "$p=[System.Security.Cryptography.ProtectedData]::Protect($bytes,$null,'CurrentUser')",
  "[Console]::Out.Write([Convert]::ToBase64String($p))",
  "}catch{exit 1}",
].join(";");

/**
 * Script PowerShell (UNPROTECT): mismo canal, sentido inverso. Recibe por
 * stdin el base64 del blob DPAPI y escribe por stdout el base64 del claro.
 */
const PS_UNPROTECT = [
  "$ErrorActionPreference='Stop'",
  "try{",
  "Add-Type -AssemblyName System.Security",
  "$in=[Console]::OpenStandardInput()",
  "$ms=New-Object IO.MemoryStream",
  "$in.CopyTo($ms)",
  "$txt=[Text.Encoding]::ASCII.GetString($ms.ToArray()).Trim()",
  "$blob=[Convert]::FromBase64String($txt)",
  "$p=[System.Security.Cryptography.ProtectedData]::Unprotect($blob,$null,'CurrentUser')",
  "[Console]::Out.Write([Convert]::ToBase64String($p))",
  "}catch{exit 1}",
].join(";");

/**
 * Valida base64 estricto: alfabeto canonico, relleno de 0 a 2 '=', longitud
 * multiplo de 4 y sin caracteres ajenos (Node es laxo al decodificar, asi que
 * la comprobacion la hacemos aqui antes de aceptar cualquier entrada o salida).
 */
function isBase64(s: string): boolean {
  return s.length % 4 === 0 && /^[A-Za-z0-9+/]*={0,2}$/.test(s);
}

/**
 * Ejecuta un script estatico de PowerShell pasando los datos SOLO por stdin y
 * devolviendo stdout como string base64 (sin espacios). Controla los fallos
 * previstos: PowerShell ausente (ENOENT), salida excesiva, timeout, exit code
 * distinto de cero, stdout vacio y base64 invalido. El error resultante
 * describe la operacion pero nunca contiene el secreto (ni el stdin enviado,
 * ni el stdout devuelto, ni el stderr del hijo).
 */
function runPowerShell(script: string, input: Buffer, op: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      POWERSHELL,
      ["-NoProfile", "-NonInteractive", "-Command", script],
      { timeout: TIMEOUT_MS, maxBuffer: MAX_BUFFER, windowsHide: true },
      (err, stdout) => {
        if (err) {
          const e = err as NodeJS.ErrnoException & {
            code?: string | number;
            killed?: boolean;
            signal?: string | null;
          };
          if (e.code === "ENOENT") {
            reject(new Error("dpapi." + op + ": " + POWERSHELL + " no disponible en este sistema"));
          } else if (e.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER") {
            reject(new Error("dpapi." + op + ": la salida de PowerShell excede el tamano maximo permitido"));
          } else if (e.killed || e.signal) {
            reject(new Error("dpapi." + op + ": PowerShell excedio el tiempo limite de " + TIMEOUT_MS + " ms"));
          } else if (typeof e.code === "number") {
            reject(new Error("dpapi." + op + ": PowerShell termino con codigo de salida " + e.code));
          } else {
            reject(new Error("dpapi." + op + ": fallo al ejecutar PowerShell (" + String(e.code ?? "sin codigo") + ")"));
          }
          return;
        }
        const out = (typeof stdout === "string" ? stdout : String(stdout)).trim();
        if (!out) {
          reject(new Error("dpapi." + op + ": PowerShell devolvio una salida vacia"));
          return;
        }
        if (!isBase64(out)) {
          reject(new Error("dpapi." + op + ": la salida de PowerShell no es base64 valido"));
          return;
        }
        resolve(out);
      },
    );

    // El dato SOLO entra por stdin (nunca por argv ni por archivos).
    child.stdin?.on("error", () => {
      /* EPIPE si el hijo muere antes de leer: lo gestiona el callback */
    });
    child.stdin?.end(input);
  });
}

/**
 * Backend DPAPI real (Windows, ambito CurrentUser). protect() devuelve el
 * base64 del blob DPAPI y unprotect() recupera el claro byte a byte. Todos los
 * fallos del SO llegan como errores controlados; nunca se cuelga (timeout 20 s)
 * ni filtra contenido en los mensajes.
 */
export function createDpapi(): VaultCrypto {
  return {
    kind: "dpapi",

    async protect(data: Buffer): Promise<string> {
      if (!Buffer.isBuffer(data)) {
        throw new Error("dpapi.protect: se espera un Buffer");
      }
      return runPowerShell(PS_PROTECT, data, "protect");
    },

    async unprotect(b64: string): Promise<Buffer> {
      if (typeof b64 !== "string") {
        throw new Error("dpapi.unprotect: se espera un string base64");
      }
      const s = b64.trim();
      if (s.length === 0) {
        throw new Error("dpapi.unprotect: entrada vacia");
      }
      if (!isBase64(s)) {
        throw new Error("dpapi.unprotect: base64 invalido");
      }
      const out = await runPowerShell(PS_UNPROTECT, Buffer.from(s, "ascii"), "unprotect");
      return Buffer.from(out, "base64");
    },
  };
}

/**
 * Backend de prueba reversible (NO cifra nada): prefijo "FAKE:" + base64 del
 * claro. Mismo contrato VaultCrypto, sin tocar el SO; util para tests y
 * desarrollo donde DPAPI no esta disponible.
 */
export function createFakeCrypto(): VaultCrypto {
  return {
    kind: "fake",

    async protect(data: Buffer): Promise<string> {
      if (!Buffer.isBuffer(data)) {
        throw new Error("fake.protect: se espera un Buffer");
      }
      return "FAKE:" + data.toString("base64");
    },

    async unprotect(b64: string): Promise<Buffer> {
      if (typeof b64 !== "string" || !b64.startsWith("FAKE:")) {
        throw new Error('fake.unprotect: se esperaba un blob con prefijo "FAKE:"');
      }
      const payload = b64.slice("FAKE:".length);
      if (!isBase64(payload)) {
        throw new Error("fake.unprotect: base64 invalido");
      }
      return Buffer.from(payload, "base64");
    },
  };
}