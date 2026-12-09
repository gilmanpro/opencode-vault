# opencode-vault · UI web local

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

Esa URL **es el canal de acceso**: el servidor canjea el `?token=` valido por
una cookie de sesion y redirige con `302` a `/?`, de modo que el token se va de
la barra de direcciones en cuanto entra. La pagina nunca ve el token: las
llamadas `/api/*` usan la cookie (`credentials: "same-origin"`). No se imprime
ningun valor, ni el token completo por ninguna otra via, ni cuerpos de peticion,
ni se registra en logs ninguna URL que lo contenga.

`Ctrl+C` (SIGINT) cierra el servidor.

## Diseno de seguridad

- Escucha **solo** en `127.0.0.1` (bind explicito; prohibido `0.0.0.0`, `::` o
  bind sin host); `--port` sigue siendo loopback. Puerto `0` (aleatorio) por
  defecto.
- **Guardia por socket**: si `req.socket.remoteAddress` no es loopback
  (`127.0.0.1`, `::1` o `::ffff:127.0.0.1`) la peticion recibe `403` y la
  conexion se cierra (`Connection: close` + destroy). Cubre proxys locales y
  hosts raros.
- **Validacion de Host** (anti DNS-rebinding): solo se admite el hostname
  `127.0.0.1`, `localhost` o `[::1]` **y con el puerto real del servidor**;
  cualquier otro host o puerto -> `421 Misdirected Request`. Es lo que frena
  que un dominio reenvie (rebinding) sus peticiones a la UI local.
- **Validacion de Origin**: si la peticion trae `Origin` y no es el origen
  local (`http://127.0.0.1:<puerto>`, `http://localhost:<puerto>` o
  `http://[::1]:<puerto>`), `403`. Bloquea las peticiones cross-site que
  una pagina web ajena pueda lanzar contra la UI.
- Token de sesion generado al arrancar con `crypto.randomBytes(32).toString("hex")`.
  No se hardcodea ni se elige a mano. Se compara con `crypto.timingSafeEqual`.
  Nunca se escribe en logs ni se registra ninguna URL que lo contenga.
- **Token fuera de la barra de direcciones**: `GET /?token=<valido>` responde
  `302` a `/?` con `Set-Cookie: vault_token=<token>; HttpOnly; SameSite=Strict;
  Path=/`. La autenticacion acepta el token por **cookie** ademas de por la
  cabecera `x-vault-token` o la query `?token=`. La pagina no guarda el token
  en ningun storage: las llamadas `/api/*` van con la cookie gracias a
  `credentials: "same-origin"`.
  - La cookie va **sin `Secure` a proposito**: el trafico es HTTP puro en
    loopback y nunca sale de la maquina, asi que no requiere TLS; `Secure` la
    romperia al abrir `http://127.0.0.1`. El alcance lo garantizan el bind a
    `127.0.0.1`, la guardia por socket, `HttpOnly` y `SameSite=Strict`.
- Toda peticion `/api/*` exige el token (cookie, cabecera o query). Sin token -> `401`.
- Cabeceras en todas las respuestas: `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `X-Frame-Options: DENY`, `Cross-Origin-Resource-Policy: same-origin`,
  `Cross-Origin-Opener-Policy: same-origin` y la CSP cerrada:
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
`NO_ENCONTRADO`; `421` -> `CAMPO_INVALIDO` por Host no valido; `403` ->
`BOVEDA_NO_INICIALIZADA`). Un error no tipado responde `500` con un mensaje generico:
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
cabeceras de seguridad, mas el endurecimiento "solo esta maquina": guardia por
socket (solo loopback), `Host` ajeno o con puerto distinto -> `421`, `Origin`
cross-site -> `403`, canje `GET /?token=` -> `302` + cookie `HttpOnly` y
`SameSite=Strict` que autentica por si sola, `401` sin token ni cookie, HTML
sin storage propio ni lectura del token en la URL, y bind verificado en
`server.address()` con puerto efimero y con puerto explicito.