# Avisos de Tarjeta Clara

Un Worker gratis de Cloudflare que:

- guarda, por celular, solo el nombre y la fecha de cada aviso (nada de montos ni datos de la tarjeta);
- cada día a las 8:00 a. m. de Lima manda la notificación al celular (Web Push);
- crea solo sus llaves la primera vez.

Se publica solo con GitHub Actions (`.github/workflows/avisos.yml`) cuando cambia esta carpeta.
Necesita dos secretos en el repo: `CLOUDFLARE_API_TOKEN` y `CLOUDFLARE_ACCOUNT_ID`.

Rutas: `GET /key`, `POST /sync`, `POST /test`, `POST /off`.
