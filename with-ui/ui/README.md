# opencode-vault Â· UI web local

Panel HTTP **solo local** para gestionar la boveda cifrada de `opencode-vault` desde el
navegador. Reutiliza la misma logica y el mismo cifrado que el plugin
(`../lib/vault.ts` + `../lib/dpapi.ts`): no hay una segunda copia de los datos ni
otro formato de almacenamiento.

## Arranque

Desde la raiz del repo:

```powershell
node plugins/opencode-vault/ui/server.ts
```

Opciones:

```powershell
node plugins/opencode-vault/ui/server.ts --open          # abre el navegador
node plugins/opencode-vault/ui/server.ts --port 47821    # puerto fijo (0 = aleatorio)
node plugins/opencode-vault/ui/server.ts --open --port 0
```

El directorio de datos es `OPENCODE_VAULT_DIR` si esta definido; si no,
`~/.config/opencode/.vault`. La unica linea que se imprime por stdout es:

```text
opencode-vault UI: http://127.0.0.1:<puerto>/?token=<token>
```

Esa URL **es el canal de acceso**: el token va en la query y la pagina lo lee
para mandarlo en la cabecera `x-vault-token`. No se imprime ningun valor, ni el
token completo por ninguna otra via, ni cuerpos de peticion.

`Ctrl+C` (SIGINT) cierra el servidor.

## Diseno de seguridad

- Escucha **solo** en `127.0.0.1`; nunca la direccion comodin. Puerto `0`
  (aleatorio) por defecto.
- Token de sesion generado al arrancar con `crypto.randomBytes(32).toString("hex")`.
  No se hardcodea ni se elige a mano. Se compara con `crypto.timingSafeEqual`.
- Toda peticion `/api/*` exige `?token=` o `x-vault-token`. Sin token -> `401`.
- Cabeceras en todas las respuestas: `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `X-Frame-Options: DENY` y la CSP cerrada:
  `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'`.
- Cuerpo maximo 64 KB (`413`), JSON invalido (`400`), metodo no permitido
  (`405`), ruta desconocida (`404`).
- La pagina HTML no incluye valores. `Revelar` pide el valor a `/api/get` bajo
  demanda; cada lectura queda auditada como `action:"get"`, `source:"ui"`.
- La UI usa `textContent` para todo dato del servidor: no hay `innerHTML` con
  datos, lo que evita XSS.

## API

Todas las respuestas son JSON salvo `/` y `/index.html` (HTML).

| Metodo | Ruta | Respuesta |
| --- | --- | --- |
| `GET` | `/api/status` | `{entries, encrypted, file, options:{redaction,minRedactLength}}` |
| `GET` | `/api/list` | `{entries:[{name,type,fields}]}` (sin valores) |
| `GET` | `/api/get?name=&field=` | `{name,field,value,type}` (valor en claro, solo local) |
| `POST` | `/api/set` | `{name,type,fields}` |
| `POST` | `/api/rm` | `{removed}` |
| `GET` | `/api/audit?limit=` | `{events}` (sin valores) |
| `GET` | `/api/options` | `{redaction,minRedactLength}` |
| `POST` | `/api/options` | estado nuevo |

Cuerpos: `POST /api/set` acepta `{name,type,fields,meta?}`; `POST /api/rm`
acepta `{name}`; `POST /api/options` acepta `{redaction?,minRedactLength?}`.

Errores:

```json
{ "error": { "code": "NO_ENCONTRADO", "message": "..." } }
```

Los codigos son los de `VaultError` (`NO_ENCONTRADO`, `NOMBRE_INVALIDO`,
`CAMPO_INVALIDO`, `BOVEDA_NO_INICIALIZADA`, `ERROR_CIFRADO`). Los errores de
protocolo reutilizan el codigo estable mas cercano (por ejemplo `404` ->
`NO_ENCONTRADO`). Un error no tipado responde `500` con un mensaje generico:
nunca se propaga `error.message` de errores ajenos a `VaultError`.

## UI incluida

Un unico `index.html`, sin CDN ni recursos externos:

- Tabla de entradas con nombre, tipo, campos y acciones **Revelar / Copiar /
  Borrar** (confirmacion antes de borrar).
- Formulario **Nueva entrada** con selector de tipo y campos dinamicos segun
  `FIELDS`; para `custom`, pares campo/valor libres y anadibles.
- Panel de **auditoria** con los ultimos 50 eventos.
- **Estado** de la boveda y toggle de redaccion + umbral.
- Banner de errores/confirmaciones. Tema oscuro sobrio y responsive.

## Pruebas

```powershell
node --test plugins/opencode-vault/test/ui.test.ts
```

Las pruebas inyectan un cifrado falso y un directorio temporal; no usan DPAPI.
Cubren `401` sin token, `200` con token, listado sin valores, `set`/`get`/`rm`,
auditoria con `source:"ui"`, cuerpo mayor de 64 KB, ruta desconocida y
cabeceras de seguridad.