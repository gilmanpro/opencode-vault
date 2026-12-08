# opencode-vault

**BÃ³veda local cifrada para [OpenCode](https://opencode.ai): guarda contraseÃ±as, API keys,
tokens, notas y tarjetas, y el modelo nunca recibe el valor.**

[![Plataforma](https://img.shields.io/badge/plataforma-Windows-0078D4?logo=windows)](#)
[![OpenCode](https://img.shields.io/badge/OpenCode-V2-000000)](#)
[![OpenCode Rune](https://img.shields.io/badge/OpenCode%20Rune-Rust-DEA584?logo=rust)](#)
[![Tests](https://img.shields.io/badge/tests-99%20%7C%200%20fallos-2EA043)](#pruebas)
[![Dependencias](https://img.shields.io/badge/dependencias-0-2EA043)](#)

---

## Por quÃ©

Todo lo que escribes en un chat con un agente acaba en el historial de la sesiÃ³n,
en los logs y en el proveedor del modelo. Una API key pegada en el chat estÃ¡
comprometida. **opencode-vault** lo evita:

1. **Entrada local** â€” guardas el secreto con `/vault set` (o desde la UI). Se cifra
   en tu equipo con **DPAPI** y no se escribe en la conversaciÃ³n.
2. **Uso por referencia** â€” el agente escribe `{{vault:github.value}}` y el valor se
   inyecta **solo al ejecutar**, en el borde.
3. **RedacciÃ³n** â€” si un valor aparece en una salida de herramienta o en el contexto,
   se sustituye por su marcador.
4. **El agente sabe quÃ© hay** â€” un inventario `nombre (tipo): campos` se inyecta en
   cada peticiÃ³n, siempre **sin valores**.

```text
tÃº  â†’ /vault set github token ghp_â€¦
tÃº  â†’ /vault list            â†’ github (token): value
agente â†’ curl -H "Authorization: Bearer {{vault:github.value}}" â€¦
modelo ve: el marcador.  El secreto solo existe en el proceso local.
```

---

## Dos variantes

| | `no-ui` | `with-ui` |
|---|---|---|
| Comandos `/vault` | âœ… | âœ… |
| Marcadores y redacciÃ³n | âœ… | âœ… |
| Inventario para el modelo | âœ… | âœ… |
| UI web local | â€” | âœ… |
| Tests | 90 | 99 |

Ambas comparten exactamente el mismo nÃºcleo (`lib/`) y el mismo formato de bÃ³veda.
Elige una; puedes cambiar cuando quieras copiando la otra encima.

---

## InstalaciÃ³n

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

> **No** aÃ±adas la ruta a `opencode.jsonc`: `plugins/` se autodescubre y declararla
> tambiÃ©n la cargarÃ­a dos veces.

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

Puerto y token aleatorios por ejecuciÃ³n, solo en `127.0.0.1`, token obligatorio,
CSP cerrada y sin valores en el HTML ni en los logs.

---

## Seguridad

**Protege:** cifrado en reposo (DPAPI `CurrentUser`), valores fuera del modelo y de la
sesiÃ³n, redacciÃ³n de salidas, auditorÃ­a sin valores, `.vault/` fuera de git.

**No protege:** frente a un proceso que corra como tu usuario (DPAPI no usa contraseÃ±a
maestra); el valor tecleado se ve en pantalla; la sustituciÃ³n inline puede permitir
inyecciÃ³n shell si el secreto contiene metacaracteres (usa la variable de entorno);
no se redactan valores de menos de 6 caracteres.

Desarrollo del modelo de amenazas: [docs/MANUAL.md Â§5](docs/MANUAL.md#5-seguridad).

---

## Pruebas

```powershell
cd with-ui    # o no-ui
node --test test/
```

```text
â„¹ tests 99   â„¹ pass 94   â„¹ fail 0   â„¹ skipped 5   (with-ui; los 5 omitidos requieren DPAPI real)
```

---

## Entorno

Desarrollado y probado sobre **OpenCode Rune**, el cliente de escritorio de OpenCode
reescrito en **Rust**: sin Electron ni Chromium, con interfaz renderizada por GPU y
arranque mucho mÃ¡s ligero que la versiÃ³n anterior. El plugin usa solo la API pÃºblica
de plugins V2, asÃ­ que funciona igual en la TUI de terminal.

---

## Licencia

MIT â€” ver [LICENSE](LICENSE).
