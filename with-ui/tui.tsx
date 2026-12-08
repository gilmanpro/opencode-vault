/**
 * opencode-vault — parte TUI: comando /vault y dialogos locales.
 *
 * SEGURIDAD — ENTRADA SIN MASCARA:
 * La API `context.ui.dialog.prompt` de OpenCode V2 no ofrece entrada oculta:
 * ni DialogPromptOptions ni el <input> de OpenTUI exponen mascara/password.
 * Por tanto, al usar /vault set el valor SE VE EN PANTALLA mientras se teclea.
 * La garantia que mantiene este plugin es otra y sigue intacta: el valor viaja
 * solo por RPC local al servidor del plugin (que lo cifra) y NUNCA se escribe
 * en la conversacion ni en la sesion del agente: este modulo no usa el prompt
 * del agente ni el cliente de sesiones, y no debe hacerlo.
 *
 * VERIFICACION: Node no ejecuta .tsx; la comprobacion de este archivo es
 * estatica (grep de imports/patrones prohibidos y presencia de `slash`).
 *
 * Cancelar cualquier dialogo (prompt/select/confirm devuelven undefined) aborta
 * la operacion en silencio. Los errores se muestran por toast con nombre y
 * campo, jamas con valores.
 */
import { Plugin } from "@opencode/plugin/tui";

import { DEFAULT_FIELD, FIELDS, VAULT_NAME_RE } from "./lib/types.ts";
import type { VaultEntryType } from "./lib/types.ts";
import { Vault } from "./rpc.ts";

/** Respuestas del servidor (JSON Schema => unknown; se estrechan aqui). */
interface VaultStatusResult {
  entries: number;
  encrypted: boolean;
  file: string;
  redaction: boolean;
}

interface VaultListResult {
  entries: Array<{ name: string; type: string; fields: string[] }>;
}

interface VaultGetResult {
  name: string;
  field: string;
  value: string;
  type: string;
}

interface VaultSetResult {
  name: string;
  type: string;
  fields: string[];
}

interface VaultAuditResult {
  events: Array<{
    ts: string;
    action: string;
    name: string;
    field?: string;
    source: string;
  }>;
}

interface VaultOptionsResult {
  redaction: boolean;
  minRedactLength: number;
}

/** Campos cuyo valor se considera sensible en el titulo del dialogo get. */
const SENSITIVE_FIELDS = new Set(["password", "number", "cvv", "value"]);

/** Espejo del validador de lib/vault.ts (no se exporta desde alli). */
const CUSTOM_FIELD_RE = /^[a-z0-9_]{1,32}$/;

/** Tipos ofrecidos por /vault set. */
const TYPE_OPTIONS = [
  { title: "Contrasena", value: "password" },
  { title: "API key", value: "api_key" },
  { title: "Token", value: "token" },
  { title: "Login (usuario y contrasena)", value: "login" },
  { title: "Nota", value: "note" },
  { title: "Tarjeta", value: "card" },
  { title: "Personalizado (campo propio)", value: "custom" },
] as const;

/** Subcomandos de /vault sin argumento. */
const SUBCOMMANDS = [
  { title: "set", value: "set", description: "Crear o reemplazar una entrada" },
  { title: "get", value: "get", description: "Ver un campo en local" },
  { title: "list", value: "list", description: "Listar nombres, tipos y campos" },
  { title: "rm", value: "rm", description: "Eliminar una entrada" },
  { title: "audit", value: "audit", description: "Ver el registro de acceso" },
  { title: "status", value: "status", description: "Estado de la boveda" },
  { title: "options", value: "options", description: "Alternar la redaccion automatica" },
] as const;

/**
 * Extrae un mensaje seguro del fallo RPC. El cliente rechaza con
 * { type, message, data }; tambien se acepta un Error normal.
 */
function describeError(error: unknown): string {
  if (typeof error === "object" && error !== null) {
    const failure = error as { type?: unknown; message?: unknown };
    if (typeof failure.message === "string" && failure.message.trim().length > 0) {
      return failure.message.trim();
    }
    if (typeof failure.type === "string" && failure.type.length > 0) {
      return failure.type;
    }
  }
  if (error instanceof Error && error.message.length > 0) {
    return error.message;
  }
  return "error desconocido";
}

/** `limit`: undefined = usar el defecto del servidor; null = argumento invalido. */
function parseLimit(raw: string | undefined): number | undefined | null {
  if (raw === undefined || raw.length === 0) return undefined;
  if (!/^\d+$/.test(raw)) return null;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 0) return null;
  return value;
}

export default Plugin.define({
  id: "vault.tui",
  setup(context) {
    /** El cliente se lee en cada llamada: cambia si el servidor se reinicia. */
    const rpc = () => context.client.rpc(Vault);

    function toastError(message: string): void {
      context.ui.toast.show({ title: "Boveda", message, variant: "error" });
    }

    function toastOk(message: string): void {
      context.ui.toast.show({ title: "Boveda", message, variant: "success" });
    }

    async function askName(): Promise<string | undefined> {
      return context.ui.dialog.prompt({
        title: "Nombre de la entrada",
        description: "Minusculas, digitos, guion o guion bajo (1-64 caracteres).",
        placeholder: "github",
      });
    }

    async function askType(): Promise<VaultEntryType | undefined> {
      return context.ui.dialog.select({
        title: "Tipo de entrada",
        placeholder: "Elige el tipo",
        options: TYPE_OPTIONS,
      });
    }

    /** set <nombre>: tipo + un dialogo por campo; cancelar no guarda nada. */
    async function commandSet(nameArg?: string): Promise<void> {
      const name = nameArg ?? (await askName());
      if (name === undefined) return;
      if (!VAULT_NAME_RE.test(name)) {
        toastError("Nombre invalido: minusculas, digitos, guion o guion bajo (1-64).");
        return;
      }

      const type = await askType();
      if (type === undefined) return;

      let names: readonly string[];
      let required: string | null;
      if (type === "custom") {
        const field = await context.ui.dialog.prompt({
          title: "Nombre del campo",
          description: "Minusculas, digitos o guion bajo (1-32 caracteres).",
          placeholder: "pin",
        });
        if (field === undefined) return;
        if (!CUSTOM_FIELD_RE.test(field)) {
          toastError("Nombre de campo invalido: minusculas, digitos o guion bajo (1-32).");
          return;
        }
        names = [field];
        required = field;
      } else {
        names = FIELDS[type];
        required = DEFAULT_FIELD[type];
      }

      const fields: Record<string, string> = {};
      for (const field of names) {
        const value = await context.ui.dialog.prompt({
          title: 'Valor de "' + field + '" (' + type + ")",
          description:
            "Entrada local sin mascara (la API no permite ocultarla): el texto se ve al teclearlo.",
        });
        if (value === undefined) return;
        if (value.length === 0 && field !== required) continue;
        fields[field] = value;
      }

      if (required !== null && (fields[required] ?? "").length === 0) {
        toastError('El campo obligatorio "' + required + '" no puede estar vacio.');
        return;
      }

      try {
        const result = (await rpc().set({ name, type, fields })) as VaultSetResult;
        toastOk(
          'Entrada "' + result.name + '" (' + result.type + ") guardada. Campos: " +
            (result.fields.length > 0 ? result.fields.join(", ") : "ninguno") +
            ".",
        );
      } catch (error) {
        toastError('No se pudo guardar "' + name + '": ' + describeError(error));
      }
    }

    /** get <nombre> [campo]: muestra el valor en un dialogo local. */
    async function commandGet(nameArg?: string, fieldArg?: string): Promise<void> {
      const name = nameArg ?? (await askName());
      if (name === undefined) return;

      try {
        const input = fieldArg === undefined ? { name } : { name, field: fieldArg };
        const result = (await rpc().get(input)) as VaultGetResult;
        const sensitive = SENSITIVE_FIELDS.has(result.field);
        await context.ui.dialog.alert({
          title: sensitive
            ? 'Cuidado: valor sensible de "' + result.name + "." + result.field + '"'
            : 'Valor de "' + result.name + "." + result.field + '"',
          message:
            result.name + "." + result.field + " (" + result.type + ")\n\n" + result.value,
        });
      } catch (error) {
        toastError(
          'No se pudo leer "' + name + '"' +
            (fieldArg === undefined ? "" : ' campo "' + fieldArg + '"') +
            ": " + describeError(error),
        );
      }
    }

    /** list: nombres, tipos y campos; nunca valores. */
    async function commandList(): Promise<void> {
      try {
        const result = (await rpc().list({})) as VaultListResult;
        const lines = result.entries.map((entry) => {
          const fields = entry.fields.length > 0 ? entry.fields.join(", ") : "sin campos";
          return entry.name + " (" + entry.type + "): " + fields;
        });
        await context.ui.dialog.alert({
          title: "Boveda: " + result.entries.length + " entrada(s)",
          message: lines.length > 0 ? lines.join("\n") : "La boveda esta vacia.",
        });
      } catch (error) {
        toastError("No se pudo listar la boveda: " + describeError(error));
      }
    }

    /** rm <nombre>: confirmacion y borrado. */
    async function commandRm(nameArg?: string): Promise<void> {
      const name = nameArg ?? (await askName());
      if (name === undefined) return;

      const confirmed = await context.ui.dialog.confirm({
        title: "Eliminar entrada",
        message: 'Se eliminara "' + name + '" de la boveda. Esta accion no se puede deshacer.',
        label: { confirm: "Eliminar", cancel: "Cancelar" },
      });
      if (confirmed !== true) return;

      try {
        const result = (await rpc().rm({ name })) as { removed: boolean };
        if (result.removed) {
          toastOk('Entrada "' + name + '" eliminada.');
        } else {
          toastError('No existe la entrada "' + name + '".');
        }
      } catch (error) {
        toastError('No se pudo eliminar "' + name + '": ' + describeError(error));
      }
    }

    /** audit [n]: ultimos eventos, sin valores. */
    async function commandAudit(limitArg?: string): Promise<void> {
      const limit = parseLimit(limitArg);
      if (limit === null) {
        toastError("Limite invalido: usa un entero mayor o igual que 0.");
        return;
      }

      try {
        const result = (await rpc().audit(
          limit === undefined ? {} : { limit },
        )) as VaultAuditResult;
        const lines = result.events.map((event) => {
          const target = event.field === undefined ? event.name : event.name + "." + event.field;
          return event.ts + " " + event.action + " " + target + " [" + event.source + "]";
        });
        await context.ui.dialog.alert({
          title: "Auditoria: " + result.events.length + " evento(s)",
          message: lines.length > 0 ? lines.join("\n") : "Sin eventos de auditoria.",
        });
      } catch (error) {
        toastError("No se pudo leer la auditoria: " + describeError(error));
      }
    }

    /** status: cifrado, entradas, archivo y redaccion. */
    async function commandStatus(): Promise<void> {
      try {
        const result = (await rpc().status({})) as VaultStatusResult;
        await context.ui.dialog.alert({
          title: "Estado de la boveda",
          message: [
            "Entradas: " + result.entries,
            "Cifrado: " + (result.encrypted ? "activo" : "inactivo"),
            "Redaccion automatica: " + (result.redaction ? "activada" : "desactivada"),
            "Archivo: " + result.file,
          ].join("\n"),
        });
      } catch (error) {
        toastError("No se pudo leer el estado: " + describeError(error));
      }
    }

    /** options: alterna la redaccion automatica tras confirmacion. */
    async function commandOptions(): Promise<void> {
      try {
        const current = (await rpc().status({})) as VaultStatusResult;
        const enable = !current.redaction;
        const confirmed = await context.ui.dialog.confirm({
          title: "Redaccion automatica",
          message:
            "Ahora esta " + (current.redaction ? "ACTIVADA" : "DESACTIVADA") + ".\n\n" +
            (enable ? "Activarla" : "Desactivarla") + "?",
          label: { confirm: enable ? "Activar" : "Desactivar", cancel: "Cancelar" },
        });
        if (confirmed !== true) return;

        const result = (await rpc().setOption({ redaction: enable })) as VaultOptionsResult;
        await context.ui.dialog.alert({
          title: "Opciones actualizadas",
          message:
            "Redaccion automatica: " + (result.redaction ? "activada" : "desactivada") +
            "\nLongitud minima para redactar: " + result.minRedactLength,
        });
      } catch (error) {
        toastError("No se pudieron cambiar las opciones: " + describeError(error));
      }
    }

    /** Enruta el subcomando; sin subcomando abre el selector. */
    async function dispatch(sub: string | undefined, rest: string[]): Promise<void> {
      if (sub === undefined) {
        const choice = await context.ui.dialog.select({
          title: "Boveda",
          placeholder: "Elige un subcomando",
          options: SUBCOMMANDS,
        });
        if (choice === undefined) return;
        await dispatch(choice, []);
        return;
      }

      switch (sub) {
        case "set":
          return commandSet(rest[0]);
        case "get":
          return commandGet(rest[0], rest[1]);
        case "list":
          return commandList();
        case "rm":
          return commandRm(rest[0]);
        case "audit":
          return commandAudit(rest[0]);
        case "status":
          return commandStatus();
        case "options":
          return commandOptions();
        default:
          toastError(
            'Subcomando no reconocido: "' + sub + '". Usa set, get, list, rm, audit, status u options.',
          );
      }
    }

    async function runCommand(raw: string): Promise<void> {
      const parts = raw
        .trim()
        .split(/\s+/)
        .filter((part) => part.length > 0);
      try {
        await dispatch(parts[0], parts.slice(1));
      } catch (error) {
        toastError("Error inesperado en /vault: " + describeError(error));
      }
    }

    context.keymap.layer(() => ({
      mode: "global",
      priority: 10,
      commands: [
        {
          id: "vault.cmd",
          title: "Boveda local",
          group: "Vault",
          palette: true,
          slash: { name: "vault", arguments: true },
          run: async (input) => {
            await runCommand(input ?? "");
          },
        },
      ],
      bindings: ["vault.cmd"],
    }));
  },
});
