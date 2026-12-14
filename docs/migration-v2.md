# Migration auf Version 2

Version 2 ersetzt die Anbindung an eine externe Cap-Instanz durch ein eingebautes Proof-of-Work-CAPTCHA. Eine eigene Cap-Instanz wird nicht mehr benötigt. Direktiven und Verhalten stehen in [Konfiguration und Betrieb](konfiguration.md).

## Schritte

1. Baue Caddy mit dem neuen Modulpfad:

   ```sh
   xcaddy build v2.11.9 --with github.com/RobinGru/caddy_protector/v2@v2.0.0
   ```

2. Entferne `cap_api_url`, `cap_site_key`, `cap_secret_key` und `verify_path` aus Caddyfile und JSON-Konfiguration. Sie werden nicht mehr akzeptiert.
3. Erzeuge ein neues Geheimnis (`openssl rand -hex 32`) und setze `secret {$CADDY_PROTECTOR_SECRET}`. Das alte `cap_secret_key` ist nicht übertragbar und nicht als `secret` zu verwenden.
4. Setze bei Bedarf `endpoint_prefix` (Vorgabe `/__caddy_protector/`) statt `verify_path`. Der Präfix beginnt und endet mit `/`.
5. Beim ersten Start mit Version 2 werden alle bestehenden Freigabe-Cookies ungültig (neues Cookie-Format mit Versionsnummer 2); Besucher durchlaufen die Prüfung einmal erneut.
6. Eigene Vorlagen (`template`) müssen die neuen Datenfelder `.CSPNonce`, `.WidgetScriptURL`, `.WidgetStyleURL` und `.ConfigJSON` verwenden. Die Felder `.VerifyPath`, `.CapWidgetScript`, `.CapAPIEndpoint` und `.CapWASMURL` entfallen.
7. Eine eigene CSP (`disable_csp_header`) benötigt `script-src 'self' 'wasm-unsafe-eval'`, `worker-src 'self' blob:` und `connect-src 'self'`. Quellen des Cap-Servers und von `cdn.jsdelivr.net` sind nicht mehr nötig.

Alle anderen Direktiven bleiben unverändert. Neu sind `difficulty`, `challenge_rate_limit`, `cookie_max_requests_per_minute` und `cookie_max_ips`; ihre Vorgaben sind in der Konfigurationsdokumentation beschrieben.
