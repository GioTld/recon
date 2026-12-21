# recon

Herramienta CLI en Go enfocada en la fase de reconocimiento para auditorías de seguridad autorizadas.

## Capacidades

- **DNS y correo**: resolución de registros `A`, `AAAA`, `CNAME`, `MX` y `TXT`. Con `--proxy` o `--proxy-mode`, usa DNS-over-HTTPS (DoH) a través del proxy para evitar fugas DNS locales. Incluye chequeo de `SPF` y `DMARC` (`_dmarc.<domain>`).
- **Red (CDN/WAF/ASN)**: detección de CDN/WAF con `cdncheck` y enriquecimiento de `OrgName`/`ASN` con `asnmap`.
- **OSINT pasivo**: subdominios desde múltiples fuentes (`crt.sh`, `certspotter`, `hackertarget`) y contactos/estado del dominio vía `rdap.org`, con límites de lectura (`io.LimitReader`) y deduplicación automática.
- **Modo batch y expansión**: soporte de lista de objetivos (`-L` / `--list`) y escaneo automático de subdominios descubiertos (`--expand-subdomains`) respetando `--scope` y `-c` / `--concurrency`.
- **TLS**: inspección de certificados (`Subject`, `Issuer`, fechas, `SANs`, `Serial`), incluyendo certificados autofirmados o expirados.
- **Tecnologías, cabeceras y cookies**: detección combinando cabeceras (`Server`, `X-Powered-By`, `CF-Ray`) y `wappalyzergo`, más auditoría de `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options` y flags de cookies (`Secure`, `HttpOnly`, `SameSite`).
- **`robots.txt` y `security.txt`**: extracción de rutas declaradas en `robots.txt` y `Contact`/`Expires` en `/.well-known/security.txt`.
- **Puertos**: escaneo TCP Connect de bajo perfil con `naabu/v2` (listas, rangos o `all` para 1–65535).
- **Vulnerabilidades**: validación con `nuclei/v3` filtrando templates por las tecnologías y servicios detectados.
- **Proxy**: presets `--proxy-mode direct|tor|tailscale` o URL explícita con `-x` / `--proxy`.
- **Scope**: validación opcional contra archivo de dominios exactos, wildcards (`*.ejemplo.com`), IPs y CIDRs.
- **Salida y observabilidad**: JSON estructurado o resumen priorizado (`-S` / `--summary`) hacia `stdout` o archivo (`-o` / `--output`), con logs `slog` hacia `stderr` y errores parciales en `ReconResult.errors`.

## Compilación

```bash
go build -o recon .
```

## Uso

```text
recon -d <example.com> [flags]
```

| Corta | Larga | Descripción |
| :--- | :--- | :--- |
| `-d` | `--domain` | Dominio objetivo (o usar `-L`). |
| `-L` | `--list` | Archivo con lista de dominios objetivo (uno por línea). |
| `-c` | `--concurrency` | Número de objetivos concurrentes en modo batch (por defecto `3`). |
| — | `--expand-subdomains` | Escanea automáticamente subdominios descubiertos dentro de `--scope`. |
| — | `--skip-osint` | Omite las consultas OSINT pasivas (`crt.sh`, `certspotter`, `hackertarget`, `rdap.org`). |
| `-s` | `--scope` | Archivo con targets autorizados (dominios, `*.wildcards`, IPs o CIDRs). Ignora líneas vacías y comentarios `#`. |
| — | `--proxy-mode` | Preset de proxy: `direct` (por defecto), `tor` (`socks5://127.0.0.1:9050`), `tailscale` (`socks5://127.0.0.1:1055`). |
| `-x` | `--proxy` | URL explícita de proxy SOCKS5/HTTP (tiene prioridad sobre `--proxy-mode`). |
| `-p` | `--ports` | Puertos a escanear: ej. `80,443`, `1-1024`, `22,8000-8080`, o `all` (`1-65535`). Vacío usa top 100. |
| `-P` | `--passive` | Ejecuta solo fases pasivas (`DNS` y `OSINT`). |
| — | `--skip-vulns` | Omite el escaneo con `nuclei`. |
| `-S` | `--summary` | Imprime resumen legible priorizado en lugar del JSON crudo. |
| `-o` | `--output` | Ruta de archivo para guardar la salida (si se omite, escribe en `stdout`). |
| `-t` | `--timeout` | Timeout global (por defecto `60s`). |

## Ejemplos

```bash
# Reconocimiento completo con validación de scope y salida JSON a archivo
./recon -d example.com -s scope.txt -o out/example.json

# Escaneo rápido vía Tailscale (tailscaled --socks5-server=localhost:1055)
./recon -d example.com --proxy-mode tailscale -p 1-1024 --skip-vulns -S

# Solo fases pasivas vía Tor (127.0.0.1:9050)
./recon -d example.com --proxy-mode tor -P -S
```

## Tests

```bash
go test -v ./internal/reconnaissance/...
```
