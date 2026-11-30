# Marches publics PHP relay

This endpoint moves outbound search and detail-page HTTP requests from Tendrex to a PHP host you control. It returns the portal's status, selected headers, cookies, and response body to Tendrex. It is a fixed-host relay, not an open proxy.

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

5. Once activated, search and detail requests to `www.marchespublics.gov.ma/index.php` use the relay immediately. DCE and PDF downloads continue through the existing proxy-server configuration.
6. To spread those requests across several relays, turn on **Répartition de charge**. Test each relay, then activate the ones that should participate. Each search or detail request goes to the next relay that is both active and successfully tested. Turning the switch off keeps a single active relay.

## Safeguards

- Every request is HMAC-authenticated and timestamped; the secret stays server-side.
- `.htaccess` denies web access to `relay-secret.php`; upload it beside `proxy.php` and keep its secret identical to the one entered in Tendrex.
- The relay accepts only HTTPS requests to the portal's `/index.php` endpoint and only GET or POST.
- It forwards a small allowlist of headers, does not follow redirects, and serializes upstream requests so concurrent imports do not pile onto the portal.
- Upstream `403` and `429` statuses are returned to Tendrex. The importer stops on those statuses instead of continuing to issue requests.
- The endpoint has no CORS access and does not accept arbitrary URLs.

The relay moves network traffic to the PHP host. HTML parsing, database writes, and other Tendrex work still run on the Tendrex host. For CPU-heavy ingestion, run the importer as a worker on the second server instead of relaying each HTTP request.
