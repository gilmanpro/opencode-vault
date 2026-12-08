# opencode-vault â€” variante sin UI

BÃ³veda local cifrada para OpenCode, **solo mediante comandos** (`/vault` y marcadores).
Sin servidor web y sin superficie adicional: la mÃ¡s pequeÃ±a y la de menor superficie
de ataque.

Incluye:

- `index.ts`, `rpc.ts`, `tui.tsx` â€” plugin de OpenCode (hooks, RPC, `/vault`)
- `lib/` â€” nÃºcleo: cifrado DPAPI, formato y CRUD, redacciÃ³n, parser, inventario
- `test/` â€” 90 pruebas con `node --test`

## Instalar

```powershell
$dest = "$env:USERPROFILE\.config\opencode\plugins\opencode-vault"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -Recurse -Force .\* $dest
opencode plugin list      # debe listar: opencode.vault  local  <ruta>
```

No lo declares en `opencode.jsonc`: la carpeta `plugins/` se autodescubre.

## Uso

```text
/vault set github token tu-token-aqui
/vault set router password MiClaveSegura
/vault list
/vault get github            # portapapeles, sin mostrarlo
/vault rm github
/vault audit 20
```

Marcadores: `{{vault:github.value}}` Â· variable: `OPENCODE_VAULT_GITHUB`.

## Pruebas

```powershell
node --test test/
```

Manual completo: [MANUAL.md](MANUAL.md).
