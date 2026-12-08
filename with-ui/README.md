# opencode-vault â€” variante con UI

BÃ³veda local cifrada para OpenCode. Esta carpeta incluye **todos** los componentes:

- `index.ts`, `rpc.ts`, `tui.tsx` â€” plugin de OpenCode (hooks, RPC, `/vault`)
- `lib/` â€” nÃºcleo: cifrado DPAPI, formato y CRUD, redacciÃ³n, parser, inventario
- `ui/` â€” **interfaz web local** (`server.ts` + `index.html`)
- `test/` â€” 99 pruebas con `node --test`

## Instalar

```powershell
$dest = "$env:USERPROFILE\.config\opencode\plugins\opencode-vault"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -Recurse -Force .\* $dest
opencode plugin list      # debe listar: opencode.vault  local  <ruta>
```

No lo declares en `opencode.jsonc`: la carpeta `plugins/` se autodescubre.

## Interfaz grÃ¡fica

```powershell
cd "$env:USERPROFILE\.config\opencode"
node plugins/opencode-vault/ui/server.ts --open
```

```text
opencode-vault UI: http://127.0.0.1:<puerto>/?token=<aleatorio>
```

Servidor solo en `127.0.0.1`, puerto y token aleatorios por ejecuciÃ³n, token
obligatorio (401 sin Ã©l), CSP cerrada, sin valores en el HTML ni en los logs.

## Uso

```text
/vault set github token tu-token-aqui
/vault list
/vault get github            # portapapeles, sin mostrarlo
/vault audit 20
```

Marcadores: `{{vault:github.value}}` Â· variable: `OPENCODE_VAULT_GITHUB`.

## Pruebas

```powershell
node --test test/
```

Manual completo: [MANUAL.md](MANUAL.md).
