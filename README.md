# Marches publics PHP relay

This endpoint moves outbound HTTP requests from Tendrex to a PHP host you control. It returns the website's status, selected headers, cookies, and response body to Tendrex. Signed requests can target any public website. Private networks and the relay host itself stay blocked.

## Deploy

1. Upload `proxy.php`, `.htaccess`, and `relay-secret.example.php` together into the domain's document root on a PHP 8.0+ host with the cURL extension enabled and Apache `mod_rewrite` enabled.
2. Serve it over HTTPS.
3. Using FTP, rename `relay-secret.example.php` to `relay-secret.php` and replace the placeholder with a random secret of at least 32 characters. Generate one locally with:

   ```sh
   node -e "process.stdout.write(require('crypto').randomBytes(32).toString('hex'))"
   ```

4. In Tendrex, open **Paramètres → Proxy → Relais PHP**, add the endpoint URL and the same shared secret, test it, then activate it. Tendrex encrypts the secret in PostgreSQL and never returns it to the browser. The PHP relay can alternatively read `PORTAL_RELAY_SECRET` from the hosting environment.

   ```env
   PORTAL_RELAY_URL="https://relay.example.com/"
   ```

5. Once activated, each relay has four switches: search, detail and popup pages, DCE downloads, and remote PDFs. A request uses a relay only when that relay is active and the matching switch is on. Search and details start enabled. DCE and PDF start off, so those downloads keep using the proxy server until you turn the switches on.
6. To spread those requests across several relays, turn on **Répartition de charge**. Test each relay, then activate the ones that should participate. Each search or detail request goes to the next relay that is both active and successfully tested. Turning the switch off keeps a single active relay.

## Safeguards

- Every request is HMAC-authenticated and timestamped; the secret stays server-side.
- `.htaccess` denies web access to `relay-secret.php`; upload it beside `proxy.php` and keep its secret identical to the one entered in Tendrex.
- The relay accepts GET and POST requests to public `http` and `https` websites on ports 80 and 443. It refuses private, local, and metadata addresses. Re-upload `proxy.php` after this change. Tendrex still sends Marchés publics search, detail, DCE, and PDF traffic through the relay switches. Other websites can use the same signed request.
- A portal response larger than 64 MB is rejected. The host needs enough PHP memory for the raw body plus its base64 copy (about 160 MB) and a timeout of at least 120 seconds. Re-upload `proxy.php` after changing this limit.
- It forwards a small allowlist of headers, does not follow redirects, and serializes upstream requests so concurrent imports do not pile onto the portal.
- Upstream `403` and `429` statuses are returned to Tendrex. The importer stops on those statuses instead of continuing to issue requests.
- The endpoint has no CORS access. A request still needs a valid signature.

The relay moves network traffic to the PHP host. HTML parsing, database writes, and other Tendrex work still run on the Tendrex host. For CPU-heavy ingestion, run the importer as a worker on the second server instead of relaying each HTTP request.
