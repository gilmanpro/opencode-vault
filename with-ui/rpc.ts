/**
 * opencode-vault â€” contrato RPC (F1-3).
 *
 * Solo declara la forma de los 7 metodos; la implementacion vive en index.ts
 * (fuera de este entregable). Los esquemas son JSON Schema en linea, tal como
 * exige `Rpc.define` en OpenCode V2: input/output son objetos y `events` es
 * obligatorio (aqui vacio: el plugin no emite eventos).
 *
 * Codigos de error estables (lib/types.ts): NO_ENCONTRADO, NOMBRE_INVALIDO,
 * CAMPO_INVALIDO, BOVEDA_NO_INICIALIZADA y ERROR_CIFRADO. Cada entrada del mapa
 * `errors` describe el DATO del error con forma { code, message }; la clave es
 * el `type` que recibe el llamador.
 *
 * AVISO: `get` devuelve el valor en claro. El contrato no puede expresar
 * "solo para la TUI local"; esa garantia la impone la implementacion y el
 * consumidor (la TUI nunca reenvia el valor a la conversacion).
 */
import { Rpc } from "@opencode/plugin/rpc";

import { VAULT_NAME_RE } from "./lib/types.ts";
import type { VaultErrorCode } from "./lib/types.ts";

/** Tipos validos, en el mismo orden que FIELDS de lib/types.ts. */
const ENTRY_TYPES = [
  "password",
  "api_key",
  "token",
  "login",
  "note",
  "card",
  "custom",
] as const;

/** Acciones del registro de auditoria (lib/types.ts). */
const AUDIT_ACTIONS = ["set", "get", "remove", "read", "status"] as const;

/**
 * JSON Schema del dato de un error declarado: { code, message }.
 * El codigo viaja tambien como `const` para que el llamador pueda discriminarlo.
 */
function errorSchema(code: VaultErrorCode) {
  return {
    type: "object",
    properties: {
      code: { type: "string", const: code },
      message: { type: "string" },
    },
    required: ["code", "message"],
    additionalProperties: false,
  } as const;
}

/** Esquema de una entrada sin argumentos. */
function emptyInput() {
  return {
    type: "object",
    properties: {},
    required: [],
    additionalProperties: false,
  } as const;
}

/** Errores comunes a toda lectura del almacen cifrado. */
const READ_ERRORS = {
  BOVEDA_NO_INICIALIZADA: errorSchema("BOVEDA_NO_INICIALIZADA"),
  ERROR_CIFRADO: errorSchema("ERROR_CIFRADO"),
} as const;

/** Errores comunes a toda mutacion del almacen cifrado. */
const WRITE_ERRORS = {
  BOVEDA_NO_INICIALIZADA: errorSchema("BOVEDA_NO_INICIALIZADA"),
  ERROR_CIFRADO: errorSchema("ERROR_CIFRADO"),
} as const;

export const Vault = Rpc.define({
  id: "vault",
  methods: {
    /** Estado resumido: numero de entradas, cifrado, archivo y redaccion. */
    status: {
      input: emptyInput(),
      output: {
        type: "object",
        properties: {
          entries: { type: "integer", minimum: 0 },
          encrypted: { type: "boolean" },
          file: { type: "string" },
          redaction: { type: "boolean" },
        },
        required: ["entries", "encrypted", "file", "redaction"],
        additionalProperties: false,
      },
      errors: READ_ERRORS,
    },

    /** Listado sin valores: solo nombre, tipo y nombres de campo. */
    list: {
      input: emptyInput(),
      output: {
        type: "object",
        properties: {
          entries: {
            type: "array",
            items: {
              type: "object",
              properties: {
                name: { type: "string" },
                type: { type: "string", enum: ENTRY_TYPES },
                fields: { type: "array", items: { type: "string" } },
              },
              required: ["name", "type", "fields"],
              additionalProperties: false,
            },
          },
        },
        required: ["entries"],
        additionalProperties: false,
      },
      errors: READ_ERRORS,
    },

    /**
     * Lectura de un campo. Uso LOCAL de la TUI: devuelve el valor en claro, que
     * jamas debe reenviarse a la conversacion.
     */
    get: {
      input: {
        type: "object",
        properties: {
          name: { type: "string", pattern: VAULT_NAME_RE.source },
          field: { type: "string" },
        },
        required: ["name"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: {
          name: { type: "string" },
          field: { type: "string" },
          value: { type: "string" },
          type: { type: "string", enum: ENTRY_TYPES },
        },
        required: ["name", "field", "value", "type"],
        additionalProperties: false,
      },
      errors: {
        NO_ENCONTRADO: errorSchema("NO_ENCONTRADO"),
        CAMPO_INVALIDO: errorSchema("CAMPO_INVALIDO"),
        ...READ_ERRORS,
      },
    },

    /** Crea o reemplaza una entrada y devuelve solo sus nombres de campo. */
    set: {
      input: {
        type: "object",
        properties: {
          name: { type: "string", pattern: VAULT_NAME_RE.source },
          type: { type: "string", enum: ENTRY_TYPES },
          fields: { type: "object", additionalProperties: { type: "string" } },
          meta: { type: "object", additionalProperties: { type: "string" } },
        },
        required: ["name", "type", "fields"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: {
          name: { type: "string" },
          type: { type: "string", enum: ENTRY_TYPES },
          fields: { type: "array", items: { type: "string" } },
        },
        required: ["name", "type", "fields"],
        additionalProperties: false,
      },
      errors: {
        NOMBRE_INVALIDO: errorSchema("NOMBRE_INVALIDO"),
        CAMPO_INVALIDO: errorSchema("CAMPO_INVALIDO"),
        ...WRITE_ERRORS,
      },
    },

    /** Elimina una entrada. `removed:false` cuando no existia. */
    rm: {
      input: {
        type: "object",
        properties: {
          name: { type: "string", pattern: VAULT_NAME_RE.source },
        },
        required: ["name"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: {
          removed: { type: "boolean" },
        },
        required: ["removed"],
        additionalProperties: false,
      },
      errors: {
        NOMBRE_INVALIDO: errorSchema("NOMBRE_INVALIDO"),
        ...WRITE_ERRORS,
      },
    },

    /** Ultimos eventos de auditoria: sin valores, solo operacion y origen. */
    audit: {
      input: {
        type: "object",
        properties: {
          limit: { type: "integer", minimum: 0 },
        },
        required: [],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: {
          events: {
            type: "array",
            items: {
              type: "object",
              properties: {
                ts: { type: "string" },
                action: { type: "string", enum: AUDIT_ACTIONS },
                name: { type: "string" },
                field: { type: "string" },
                source: { type: "string" },
              },
              required: ["ts", "action", "name", "source"],
              additionalProperties: false,
            },
          },
        },
        required: ["events"],
        additionalProperties: false,
      },
      errors: READ_ERRORS,
    },

    /** Cambia opciones no sensibles de la redaccion automatica. */
    setOption: {
      input: {
        type: "object",
        properties: {
          redaction: { type: "boolean" },
          minRedactLength: { type: "integer", minimum: 0 },
        },
        required: [],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: {
          redaction: { type: "boolean" },
          minRedactLength: { type: "integer", minimum: 0 },
        },
        required: ["redaction", "minRedactLength"],
        additionalProperties: false,
      },
      errors: {
        CAMPO_INVALIDO: errorSchema("CAMPO_INVALIDO"),
        ...WRITE_ERRORS,
      },
    },
  },
  events: {},
});
