# opencode-vault — variante con UI

Bóveda local cifrada para OpenCode. Esta carpeta incluye **todos** los componentes:

- `index.ts`, `rpc.ts`, `tui.tsx` — plugin de OpenCode (hooks, RPC, `/vault`)
- `lib/` — núcleo: cifrado DPAPI, formato y CRUD, redacción, parser, inventario
- `ui/` — **interfaz web local** (`server.ts` + `index.html`)
- `test/` — 99 pruebas con `node --test`

## Instalar

```powershell
$dest = "$env:USERPROFILE\.config\opencode\plugins\opencode-vault"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -Recurse -Force .\* $dest
opencode plugin list      # debe listar: opencode.vault  local  <ruta>
```

No lo declares en `opencode.jsonc`: la carpeta `plugins/` se autodescubre.

## Interfaz gráfica

```powershell
cd "$env:USERPROFILE\.config\opencode"
node plugins/opencode-vault/ui/server.ts --open
```

```text
opencode-vault UI: http://127.0.0.1:<puerto>/?token=<aleatorio>
```

Servidor solo en `127.0.0.1`, puerto y token aleatorios por ejecución, token
obligatorio (401 sin él), CSP cerrada, sin valores en el HTML ni en los logs.

## Uso

```text
/vault set github token tu-token-aqui
/vault list
/vault get github            # portapapeles, sin mostrarlo
/vault audit 20
```

Marcadores: `{{vault:github.value}}` · variable: `OPENCODE_VAULT_GITHUB`.

## Pruebas

```powershell
node --test test/
```

Manual completo: [MANUAL.md](MANUAL.md).
