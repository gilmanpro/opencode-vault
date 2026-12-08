# Manual de uso â€” opencode-vault

> BÃ³veda local cifrada para **OpenCode**. Guardas contraseÃ±as, API keys, tokens,
> usuarios, notas y tarjetas, y el modelo **nunca ve el valor**: solo marcadores.

- VersiÃ³n probada: plugin de OpenCode V2 sobre **OpenCode Rune** (cliente de escritorio escrito en Rust).
- Almacenamiento: **DPAPI de Windows** (Ã¡mbito `CurrentUser`), sin contraseÃ±a maestra.
- PÃ¡gina del proyecto: https://github.com/gilbertomanc/opencode-vault

---

## 1. InstalaciÃ³n

### 1.1 Requisitos

- **OpenCode V2** (probado sobre OpenCode Rune, el cliente nativo en Rust; sin Electron).
- **Windows** (DPAPI). En otros sistemas el cifrado no estÃ¡ implementado.
- **Node.js 22+** (probado con Node 26); el plugin se ejecuta con *type stripping* nativo, **sin dependencias ni `npm install`**.

### 1.2 Instalar el plugin (versiÃ³n sin UI)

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
> aÃ±adirlo tambiÃ©n lo cargarÃ­a dos veces.

### 1.3 Instalar la versiÃ³n con UI

```powershell
Copy-Item -Recurse -Force .\with-ui\* $dest
```

La UI aÃ±ade un servidor local y no requiere dependencias extra.

### 1.4 Actualizar y desinstalar

```powershell
# actualizar
cd opencode-vault; git pull
Copy-Item -Recurse -Force .\with-ui\* "$env:USERPROFILE\.config\opencode\plugins\opencode-vault"

# desinstalar (la bÃ³veda se conserva en ~/.config/opencode/.vault)
Remove-Item -Recurse -Force "$env:USERPROFILE\.config\opencode\plugins\opencode-vault"

# borrar tambiÃ©n los datos (IRREVERSIBLE)
Remove-Item -Recurse -Force "$env:USERPROFILE\.config\opencode\.vault"
```

---

## 2. Uso diario

Escribe los comandos **como mensaje** en el chat de OpenCode. Se ejecutan en el
servidor y lo que llega al modelo es solo la nota `[opencode-vault] â€¦`.

### 2.1 Guardar entradas

```text
/vault set github token tu-token-aqui
/vault set openai api_key tu-api-key-aqui
/vault set router password MiClaveSegura
/vault set correo login username=yo@dominio.com password=MiClave url=mail.dominio.com
/vault set visa card holder=JuanPerez number=4111111111111111 cvv=123 expiry=1228
/vault set miapp custom puerto=8080 clave=xyz
```

Formato: `/vault set <nombre> <tipo> campo=valor â€¦`
Atajo para `password`, `api_key`, `token` y `note` (un solo campo):
`/vault set <nombre> <tipo> <valor>`

### 2.2 Consultar

```text
/vault status          # nÂº de entradas, cifrado, redacciÃ³n y archivo
/vault list            # nombres, tipos y campos (nunca valores)
/vault get github      # copia el valor al portapapeles (no lo muestra)
/vault get visa number # campo concreto
/vault audit 20        # Ãºltimos 20 accesos, sin valores
/vault help            # ayuda
```

### 2.3 Usar un secreto

El agente escribe un marcador; el valor se inyecta justo antes de ejecutar:

```powershell
curl -H "Authorization: Bearer {{vault:github.value}}" https://api.example.com
```

- `{{vault:nombre}}` â†’ campo por defecto del tipo
- `{{vault:nombre.campo}}` â†’ campo concreto
- `$env:OPENCODE_VAULT_<NOMBRE>` â†’ variable inyectada en el comando (recomendado:
  no aparece en la lÃ­nea de proceso)

### 2.4 Mantenimiento

```text
/vault rm github
/vault options                 # ver redacciÃ³n
/vault options redaction off   # desactivar
/vault options min 8           # umbral mÃ­nimo de redacciÃ³n
```

### 2.5 La interfaz grÃ¡fica (solo variante con UI)

```powershell
cd "$env:USERPROFILE\.config\opencode"
node plugins/opencode-vault/ui/server.ts --open
```

Imprime una URL con token y abre el navegador:

```text
opencode-vault UI: http://127.0.0.1:<puerto>/?token=<aleatorio>
```

Cada arranque genera puerto y token nuevos: la URL solo vale para esa ejecuciÃ³n.

Desde la UI puedes listar, crear, editar, revelar/copiar, borrar, ver la auditorÃ­a
y cambiar las opciones.

---

## 3. CÃ³mo sabe el agente quÃ© hay

En cada peticiÃ³n el plugin inyecta un bloque de sistema (sin valores):

```text
Boveda local opencode-vault (valores NO visibles; nunca los pidas ni los escribas):
- github (token): value
- visa (card): holder, number, cvv, expiry
Uso: {{vault:nombre}} = campo por defecto; {{vault:nombre.campo}} = campo concreto; ...
```

AsÃ­ el modelo conoce tus entradas y la sintaxis sin que se lo expliques. Si la
bÃ³veda estÃ¡ vacÃ­a no se inyecta nada.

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
| `custom` | los que definas | â€” |

Nombres: `a-z 0-9 _ -`, hasta 64 caracteres, **empezando por letra o dÃ­gito**.

---

## 5. Seguridad

**QuÃ© protege**

- Cifrado en reposo con DPAPI (`CurrentUser`) en `~/.config/opencode/.vault/vault.enc`.
- El valor no viaja al proveedor del modelo ni se persiste en la conversaciÃ³n.
- RedacciÃ³n automÃ¡tica de las salidas de herramientas y del contexto enviado al modelo.
- AuditorÃ­a de accesos sin valores; `.vault/` fuera de git (el plugin crea su `.gitignore`).

**LÃ­mites que debes conocer**

- DPAPI es *por usuario*: cualquier proceso que corra como tÃº puede descifrar la bÃ³veda.
- Lo que tecleas **se ve en pantalla** (no hay campo enmascarado); puede quedar en el
  historial de entrada del cliente.
- La sustituciÃ³n inline expone el valor en la lÃ­nea de comando del proceso hijo y
  permite inyecciÃ³n si el secreto contiene `&&`, `;`, `$()` o comillas: usa la
  variable de entorno.
- No redacta valores de menos de 6 caracteres (CVV, PIN).
- Usa una sola instancia de OpenCode a la vez sobre la misma bÃ³veda.
- En la variante con UI: servidor solo en `127.0.0.1`, token aleatorio obligatorio,
  CSP cerrada, sin logs de valores. El token de la URL es equivalente a la llave.

---

## 6. Problemas frecuentes

| SÃ­ntoma | Causa y soluciÃ³n |
|---|---|
| `/vault` llega al modelo como texto | El plugin no estÃ¡ cargado en ese proceso: `opencode plugin list` y reinicia OpenCode. |
| `opencode plugin list` no lo lista | Ruta incorrecta: debe existir `â€¦/plugins/opencode-vault/package.json`. |
| `CAMPO_INVALIDO` al resolver un marcador | El campo no existe en ese tipo: `/vault list`. |
| `BOVEDA_NO_INICIALIZADA` / `ERROR_CIFRADO` | BÃ³veda ilegible o corrupta: restaura una copia de `vault.enc`. |
| El comando aborta con referencia no resuelta | Es intencionado: nunca se ejecuta un marcador literal. |
| UI responde 401 | Token de la URL incompleto: cÃ³piala entera del arranque. |
| Escritura perdida | Dos instancias abiertas sobre la misma bÃ³veda. |

---

## 7. Estructura

```text
opencode-vault/
â”œâ”€â”€ no-ui/            # variante solo comandos
â””â”€â”€ with-ui/          # + interfaz web local (ui/, test/ui.test.ts)
    â”œâ”€â”€ index.ts      # hooks del servidor: sustituciÃ³n, redacciÃ³n, RPC, /vault
    â”œâ”€â”€ rpc.ts        # contrato RPC (7 mÃ©todos)
    â”œâ”€â”€ tui.tsx       # /vault con diÃ¡logos (terminal)
    â”œâ”€â”€ lib/
    â”‚   â”œâ”€â”€ types.ts      # tipos, catÃ¡logos y errores
    â”‚   â”œâ”€â”€ vault.ts      # formato, CRUD, auditorÃ­a, IO atÃ³mico
    â”‚   â”œâ”€â”€ redact.ts     # sustituciÃ³n y redacciÃ³n
    â”‚   â”œâ”€â”€ dpapi.ts      # cifrado DPAPI (stdin/stdout)
    â”‚   â”œâ”€â”€ command.ts    # parser del comando /vault
    â”‚   â””â”€â”€ inventory.ts  # bloque de inventario para el modelo
    â”œâ”€â”€ ui/           # servidor local + interfaz (solo with-ui)
    â””â”€â”€ test/         # pruebas con node --test
```

Pruebas: `node --test test/` dentro de la variante elegida.
