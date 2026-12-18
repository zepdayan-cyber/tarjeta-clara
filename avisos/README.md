# Avisos de Tarjeta Clara

Un Worker gratis de Cloudflare que:

- guarda, por celular, solo el nombre y la fecha de cada aviso (nada de montos ni datos de la tarjeta);
- cada hora revisa y manda la notificación a quien eligió esa hora (8 a. m., 1 p. m. u 8 p. m.), con Web Push;
- crea solo sus llaves la primera vez.

Se publica solo con GitHub Actions (`.github/workflows/avisos.yml`) cuando cambia esta carpeta.
Necesita dos secretos en el repo: `CLOUDFLARE_API_TOKEN` y `CLOUDFLARE_ACCOUNT_ID`.

Rutas: `GET /key`, `POST /sync`, `POST /test`, `POST /off`, y `/v` para la caja cifrada.

Cada IP tiene un límite de intentos por minuto (`[[ratelimits]]` en `wrangler.toml`): 20 escrituras, 60 lecturas y 3 avisos de prueba. Si pasa el límite, responde 429.
