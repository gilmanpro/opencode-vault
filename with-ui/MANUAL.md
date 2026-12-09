# Manual de uso — opencode-vault

> Bóveda local cifrada para **OpenCode**. Guardas contraseñas, API keys, tokens,
> usuarios, notas y tarjetas, y el modelo **nunca ve el valor**: solo marcadores.

- Versión probada: plugin de OpenCode V2 sobre **OpenCode Rune** (cliente de escritorio escrito en Rust).
- Almacenamiento: **DPAPI de Windows** (ámbito `CurrentUser`), sin contraseña maestra.
- Página del proyecto: https://github.com/gilbertomanc/opencode-vault

---

## 1. Instalación

### 1.1 Requisitos

- **OpenCode V2** (probado sobre OpenCode Rune, el cliente nativo en Rust; sin Electron).
- **Windows** (DPAPI). En otros sistemas el cifrado no está implementado.
- **Node.js 22+** (probado con Node 26); el plugin se ejecuta con *type stripping* nativo, **sin dependencias ni `npm install`**.

### 1.2 Instalar el plugin (versión sin UI)

```powershell
# 1. Descarga el repo
git clone https://github.com/gilbertomanc/opencode-vault.git
cd opencode-vault

# 2. Copia la variante que quieras dentro de la carpeta de plugins de OpenCode
$dest = "$env:USERPROFILE\.config\opencode\plugins\opencode-vault"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -Recurse -Force .\no-ui\* $dest

# 3. Comprueba que OpenCode lo ve
opencode plugin list
```

Debe aparecer:

```text
ID              VERSION  SOURCE
opencode.vault  local    C:\Users\<tu-usuario>\.config\opencode\plugins\opencode-vault
```

> No lo declares en `opencode.jsonc`: la carpeta `plugins/` se **autodescubre** y
> añadirlo también lo cargaría dos veces.

### 1.3 Instalar la versión con UI

```powershell
Copy-Item -Recurse -Force .\with-ui\* $dest
```

La UI añade un servidor local y no requiere dependencias extra.

### 1.4 Actualizar y desinstalar

```powershell
# actualizar
cd opencode-vault; git pull
Copy-Item -Recurse -Force .\with-ui\* "$env:USERPROFILE\.config\opencode\plugins\opencode-vault"

# desinstalar (la bóveda se conserva en ~/.config/opencode/.vault)
Remove-Item -Recurse -Force "$env:USERPROFILE\.config\opencode\plugins\opencode-vault"

# borrar también los datos (IRREVERSIBLE)
Remove-Item -Recurse -Force "$env:USERPROFILE\.config\opencode\.vault"
```

---

## 2. Uso diario

Escribe los comandos **como mensaje** en el chat de OpenCode. Se ejecutan en el
servidor y lo que llega al modelo es solo la nota `[opencode-vault] …`.

### 2.1 Guardar entradas

```text
/vault set github token tu-token-aqui
/vault set openai api_key tu-api-key-aqui
/vault set router password MiClaveSegura
/vault set correo login username=yo@dominio.com password=MiClave url=mail.dominio.com
/vault set visa card holder=JuanPerez number=4111111111111111 cvv=123 expiry=1228
/vault set miapp custom puerto=8080 clave=xyz
```

Formato: `/vault set <nombre> <tipo> campo=valor …`
Atajo para `password`, `api_key`, `token` y `note` (un solo campo):
`/vault set <nombre> <tipo> <valor>`

### 2.2 Consultar

```text
/vault status          # nº de entradas, cifrado, redacción y archivo
/vault list            # nombres, tipos y campos (nunca valores)
/vault get github      # copia el valor al portapapeles (no lo muestra)
/vault get visa number # campo concreto
/vault audit 20        # últimos 20 accesos, sin valores
/vault help            # ayuda
```

### 2.3 Usar un secreto

El agente escribe un marcador; el valor se inyecta justo antes de ejecutar:

```powershell
curl -H "Authorization: Bearer {{vault:github.value}}" https://api.example.com
```

- `{{vault:nombre}}` → campo por defecto del tipo
- `{{vault:nombre.campo}}` → campo concreto
- `$env:OPENCODE_VAULT_<NOMBRE>` → variable inyectada en el comando (recomendado:
  no aparece en la línea de proceso)

### 2.4 Mantenimiento

```text
/vault rm github
/vault options                 # ver redacción
/vault options redaction off   # desactivar
/vault options min 8           # umbral mínimo de redacción
```

### 2.5 La interfaz gráfica (solo variante con UI)

La forma más cómoda:

```text
/vault ui
```

Arranca el servidor, abre el navegador y **copia la URL al portapapeles**. La
dirección no aparece en el chat a propósito: contiene el token de acceso y quedaría
en el historial de la sesión.

Opciones: `/vault ui --port 18766` (puerto fijo) y `/vault ui --no-open` (no abrir
el navegador).

También puedes arrancarlo a mano:

```powershell
cd "$env:USERPROFILE\.config\opencode"
node plugins/opencode-vault/ui/server.ts --open
```

Imprime una URL con token en la terminal:

```text
opencode-vault UI: http://127.0.0.1:<puerto>/?token=<aleatorio>
```

Cada arranque genera puerto y token nuevos: la URL solo vale para esa ejecución.
Desde la UI puedes listar, crear, editar, revelar/copiar, borrar, ver la auditoría
y cambiar las opciones.

---

## 3. Cómo sabe el agente qué hay

En cada petición el plugin inyecta un bloque de sistema (sin valores):

```text
Boveda local opencode-vault (valores NO visibles; nunca los pidas ni los escribas):
- github (token): value
- visa (card): holder, number, cvv, expiry
Uso: {{vault:nombre}} = campo por defecto; {{vault:nombre.campo}} = campo concreto; ...
```

Así el modelo conoce tus entradas y la sintaxis sin que se lo expliques. Si la
bóveda está vacía no se inyecta nada.

---

## 4. Tipos de entrada

| Tipo | Campos | Por defecto |
|---|---|---|
| `password` | password | password |
| `api_key` | value | value |
| `token` | value | value |
| `login` | username, password, url | password |
| `note` | text | text |
| `card` | holder, number, cvv, expiry | number |
| `custom` | los que definas | — |

Alias aceptados (sin distinguir mayúsculas ni tildes): `contraseña`/`contrasena`/`clave`,
`tarjeta`, `nota`, `usuario`, `apikey`/`api-key`, `personalizado`.

Nombres: `a-z 0-9 _ -`, hasta 64 caracteres, **empezando por letra o dígito**.

---

## 5. Seguridad

### 5.0 La UI solo existe en tu equipo

El servidor de la UI escucha **exclusivamente en `127.0.0.1`** y aplica cuatro
defensas adicionales:

| Defensa | Qué hace |
|---|---|
| Bind loopback | Solo acepta conexiones del propio equipo; desde tu LAN o internet la conexión se rechaza. |
| Guardia por socket | Rechaza (403) cualquier petición cuya IP de origen no sea loopback. |
| Validación de `Host` | 421 si el host no es `127.0.0.1`/`localhost` con el puerto real (anti DNS-rebinding). |
| Validación de `Origin` | 403 si la petición viene de otra web. |

El token se canjea al abrir: `/?token=…` responde 302 a `/?` y lo guarda en una
cookie `HttpOnly; SameSite=Strict` (sin `Secure` porque es HTTP local; `Secure`
la rompería). Así deja de estar en la barra de direcciones y no se guarda en
`localStorage`.

**Nota de tu entorno**: el Firewall de Windows puede estar desactivado; aunque esta
UI está atada a loopback, conviene activarlo para el resto de servicios.


**Qué protege**

- Cifrado en reposo con DPAPI (`CurrentUser`) en `~/.config/opencode/.vault/vault.enc`.
- El valor no viaja al proveedor del modelo ni se persiste en la conversación.
- Redacción automática de las salidas de herramientas y del contexto enviado al modelo.
- Auditoría de accesos sin valores; `.vault/` fuera de git (el plugin crea su `.gitignore`).

**Límites que debes conocer**

- DPAPI es *por usuario*: cualquier proceso que corra como tú puede descifrar la bóveda.
- Lo que tecleas **se ve en pantalla** (no hay campo enmascarado); puede quedar en el
  historial de entrada del cliente.
- La sustitución inline expone el valor en la línea de comando del proceso hijo y
  permite inyección si el secreto contiene `&&`, `;`, `$()` o comillas: usa la
  variable de entorno.
- No redacta valores de menos de 6 caracteres (CVV, PIN).
- Usa una sola instancia de OpenCode a la vez sobre la misma bóveda.
- En la variante con UI: servidor solo en `127.0.0.1`, token aleatorio obligatorio,
  CSP cerrada, sin logs de valores. El token de la URL es equivalente a la llave.

---

## 6. Problemas frecuentes

| Síntoma | Causa y solución |
|---|---|
| `/vault` llega al modelo como texto | El plugin no está cargado en ese proceso: `opencode plugin list` y reinicia OpenCode. |
| `opencode plugin list` no lo lista | Ruta incorrecta: debe existir `…/plugins/opencode-vault/package.json`. |
| `CAMPO_INVALIDO` al resolver un marcador | El campo no existe en ese tipo: `/vault list`. |
| `BOVEDA_NO_INICIALIZADA` / `ERROR_CIFRADO` | Bóveda ilegible o corrupta: restaura una copia de `vault.enc`. |
| El comando aborta con referencia no resuelta | Es intencionado: nunca se ejecuta un marcador literal. |
| UI responde 401 | Token de la URL incompleto: cópiala entera del arranque. |
| Escritura perdida | Dos instancias abiertas sobre la misma bóveda. |

---

## 7. Estructura

```text
opencode-vault/
├── no-ui/            # variante solo comandos
└── with-ui/          # + interfaz web local (ui/, test/ui.test.ts)
    ├── index.ts      # hooks del servidor: sustitución, redacción, RPC, /vault
    ├── rpc.ts        # contrato RPC (7 métodos)
    ├── tui.tsx       # /vault con diálogos (terminal)
    ├── lib/
    │   ├── types.ts      # tipos, catálogos y errores
    │   ├── vault.ts      # formato, CRUD, auditoría, IO atómico
    │   ├── redact.ts     # sustitución y redacción
    │   ├── dpapi.ts      # cifrado DPAPI (stdin/stdout)
    │   ├── command.ts    # parser del comando /vault
    │   └── inventory.ts  # bloque de inventario para el modelo
    ├── ui/           # servidor local + interfaz (solo with-ui)
    └── test/         # pruebas con node --test
```

Pruebas: `node --test test/` dentro de la variante elegida.
