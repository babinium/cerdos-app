# 🐷 Cerdos App — Tragamonedas Porcina

Tragamonedas web de 3 carretes en **Solana** para el token **CERDOS** (`CqJ5xawaraBqH5VPSQaCk7Dfei3aju3ry2UxfWkoGdKm`, 2 decimales).

## Cómo funciona

1. Conectá tu wallet (**Phantom** o **Solflare**).
2. Si tenés tokens **CERDOS**, jugás en **modo REAL** (`1 CERDO` por giro).
3. Sin wallet (o sin saldo): **modo PRUEBA** gratis en el navegador.
4. ¡3 íconos iguales = ganás!

### Tabla de premios

| Ícono | Archivo | Multiplicador |
|---|---|---|
| 🐟 Mojarra | `mojarra_x1.jpg` | **x1** |
| 🦈 Tiburón | `tiburon_x5.jpg` | **x5** |
| 🐋 Ballena | `ballena_x15.jpg` | **x15** |
| 🐷 Cerdo | `cerdo_x40.jpg` | **x40** |

*(Con 4 símbolos equiprobables y 3 carretes: `EV = (1 + 5 + 15 + 40) / 64 ≈ 0.953`, ventaja de la casa ~4.7%.)*

## Estructura del proyecto

- `index.html` — Frontend vanilla (HTML/CSS/JS + Solana Web3.js), usa rutas relativas al mismo origen (`window.location.origin`) y envía `spinId` al confirmar.
- `backend.py` — Backend Flask endurecido (verificación server-side, CSPRNG, SQLite, rate limiting y allowlist de estáticos).
- `*.jpg` — Íconos de los carretes y logo (renombrados para coincidir con `x1/x5/x15/x40`).
- `*.mp3` — Sonidos de giro y pago.
- `.env.example` — Plantilla de variables de entorno (sin secretos reales).
- `requirements.txt` — Dependencias de Python.
- `tests/test_backend.py` — Pruebas automatizadas de seguridad y flujo del backend.

## Seguridad implementada (v2.0)

- **Sin secretos en el código:** la URL del RPC de Solana (`SOLANA_RPC_URL`) y los parámetros sensibles se leen exclusivamente desde variables de entorno.
- **Resultado 100% server-side:**
  - `POST /jugar` genera los 3 íconos con `secrets.randbelow` (CSPRNG), los guarda en SQLite (`cerdos_spins.db`) junto con los bytes exactos del `Message` de la transacción y **no revela `icons`** antes de que la apuesta se firme y confirme (evita el ataque de abortar giros perdedores).
  - `POST /confirmar` ignora cualquier `icons` del cliente, valida que `signedTx` coincida exactamente con el mensaje emitido y su firma sea válida, bloquea atómicamente el `spinId` (evita replays/doble pago), envía la apuesta con `skip_preflight=False` y **espera confirmación on-chain** antes de transferir el premio.
- **`POST /pagar` protegido:** queda deshabilitado (`503`) salvo que se configure `ADMIN_TOKEN`; cuando está activo exige `Authorization: Bearer <ADMIN_TOKEN>` (comparación en tiempo constante con `hmac.compare_digest`), wallet válida y monto acotado a `1..BET_RAW*40`.
- **Sin proxy `/rpc` abierto:** eliminado (el frontend solo usa `GET /balance` con validación de dirección Solana).
- **Allowlist de archivos estáticos:** evita exponer `backend.py`, `.env`, `.db` u otros archivos del servidor.
- **CORS restringido, rate limiting en memoria y cabeceras HTTP de seguridad** (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, límite de tamaño de request de 16 KiB).

> **Importante:** versiones anteriores del repositorio publicaron una API key de Helius en el historial de Git. Si todavía sigue activa, **rotala/revocala en el panel de Helius** antes de volver a desplegar.

## Configuración y despliegue rápido en VPS (Ubuntu/Debian)

```bash
git clone https://github.com/babinium/cerdos-app.git
cd cerdos-app
bash deploy.sh
```

`deploy.sh` instala Python/venv + `gunicorn`, te pide de forma oculta tu nueva `SOLANA_RPC_URL`, crea `.env` con permisos privados (`600`) y deja el backend corriendo 24/7 como servicio `systemd` en `127.0.0.1:8989`. Después solo tenés que apuntar tu túnel HTTPS (`cloudflared`, Caddy o Nginx) a `http://127.0.0.1:8989`.

### Ejecución manual (desarrollo)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Editá .env con tu SOLANA_RPC_URL y la ruta a tu house-wallet.json
set -a && source .env && set +a

python3 backend.py
```

El servidor escucha por defecto en `127.0.0.1:8989` (pensado para correr detrás de un proxy inverso o túnel Cloudflare). Si activás `TRUST_PROXY=true` detrás de un proxy confiable, el rate limiter usa la IP de `X-Forwarded-For`.

## Pruebas

```bash
pip install pytest
pytest -v
```
