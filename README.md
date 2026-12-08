# opencode-vault

**Bóveda local cifrada para [OpenCode](https://opencode.ai): guarda contraseñas, API keys,
tokens, notas y tarjetas, y el modelo nunca recibe el valor.**

[![Plataforma](https://img.shields.io/badge/plataforma-Windows-0078D4?logo=windows)](#)
[![OpenCode](https://img.shields.io/badge/OpenCode-V2-000000)](#)
[![OpenCode Rune](https://img.shields.io/badge/OpenCode%20Rune-Rust-DEA584?logo=rust)](#)
[![Tests](https://img.shields.io/badge/tests-99%20%7C%200%20fallos-2EA043)](#pruebas)
[![Dependencias](https://img.shields.io/badge/dependencias-0-2EA043)](#)

---

## Por qué

Todo lo que escribes en un chat con un agente acaba en el historial de la sesión,
en los logs y en el proveedor del modelo. Una API key pegada en el chat está
comprometida. **opencode-vault** lo evita:

1. **Entrada local** — guardas el secreto con `/vault set` (o desde la UI). Se cifra
   en tu equipo con **DPAPI** y no se escribe en la conversación.
2. **Uso por referencia** — el agente escribe `{{vault:github.value}}` y el valor se
   inyecta **solo al ejecutar**, en el borde.
3. **Redacción** — si un valor aparece en una salida de herramienta o en el contexto,
   se sustituye por su marcador.
4. **El agente sabe qué hay** — un inventario `nombre (tipo): campos` se inyecta en
   cada petición, siempre **sin valores**.

```text
tú  → /vault set github token ghp_…
tú  → /vault list            → github (token): value
agente → curl -H "Authorization: Bearer {{vault:github.value}}" …
modelo ve: el marcador.  El secreto solo existe en el proceso local.
```

---

## Dos variantes

| | `no-ui` | `with-ui` |
|---|---|---|
| Comandos `/vault` | ✅ | ✅ |
| Marcadores y redacción | ✅ | ✅ |
| Inventario para el modelo | ✅ | ✅ |
| UI web local | — | ✅ |
| Tests | 90 | 99 |

Ambas comparten exactamente el mismo núcleo (`lib/`) y el mismo formato de bóveda.
Elige una; puedes cambiar cuando quieras copiando la otra encima.

---

## Instalación

**Requisitos:** Windows, **OpenCode V2** y **Node.js 22+**. Cero dependencias: no hay
`npm install`.

```powershell
git clone https://github.com/gilbertomanc/opencode-vault.git
cd opencode-vault

$dest = "$env:USERPROFILE\.config\opencode\plugins\opencode-vault"
New-Item -ItemType Directory -Force -Path $dest | Out-Null

# variante sin UI
Copy-Item -Recurse -Force .\no-ui\* $dest

# o variante con UI
Copy-Item -Recurse -Force .\with-ui\* $dest

opencode plugin list
```

```text
ID              VERSION  SOURCE
opencode.vault  local    C:\Users\<tu-usuario>\.config\opencode\plugins\opencode-vault
```

> **No** añadas la ruta a `opencode.jsonc`: `plugins/` se autodescubre y declararla
> también la cargaría dos veces.

Reinicia OpenCode y escribe `/vault status`.

---

## Uso en 30 segundos

```text
/vault set github token tu-token-aqui
/vault set visa card holder=JuanPerez number=4111111111111111 cvv=123 expiry=1228
/vault list
/vault get github        # al portapapeles, sin mostrarlo
/vault audit 20
```

Marcadores en comandos: `{{vault:github.value}}`, `{{vault:visa.number}}`.
Variable de entorno: `OPENCODE_VAULT_GITHUB`.

**Manual completo:** [docs/MANUAL.md](docs/MANUAL.md)

---

## UI web local (`with-ui`)

```powershell
cd "$env:USERPROFILE\.config\opencode"
node plugins/opencode-vault/ui/server.ts --open
```

```text
opencode-vault UI: http://127.0.0.1:<puerto>/?token=<aleatorio>
```

Puerto y token aleatorios por ejecución, solo en `127.0.0.1`, token obligatorio,
CSP cerrada y sin valores en el HTML ni en los logs.

---

## Seguridad

**Protege:** cifrado en reposo (DPAPI `CurrentUser`), valores fuera del modelo y de la
sesión, redacción de salidas, auditoría sin valores, `.vault/` fuera de git.

**No protege:** frente a un proceso que corra como tu usuario (DPAPI no usa contraseña
maestra); el valor tecleado se ve en pantalla; la sustitución inline puede permitir
inyección shell si el secreto contiene metacaracteres (usa la variable de entorno);
no se redactan valores de menos de 6 caracteres.

Desarrollo del modelo de amenazas: [docs/MANUAL.md §5](docs/MANUAL.md#5-seguridad).

---

## Pruebas

```powershell
cd with-ui    # o no-ui
node --test test/
```

```text
ℹ tests 99   ℹ pass 94   ℹ fail 0   ℹ skipped 5   (with-ui; los 5 omitidos requieren DPAPI real)
```

---

## Entorno

Desarrollado y probado sobre **OpenCode Rune**, el cliente de escritorio de OpenCode
reescrito en **Rust**: sin Electron ni Chromium, con interfaz renderizada por GPU y
arranque mucho más ligero que la versión anterior. El plugin usa solo la API pública
de plugins V2, así que funciona igual en la TUI de terminal.

---

## Licencia

MIT — ver [LICENSE](LICENSE).
