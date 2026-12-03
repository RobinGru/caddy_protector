# Konfiguration und Betrieb

Für Installation und ein vollständiges Caddyfile siehe [Schnellstart](../README.md#schnellstart). Die folgenden Direktiven gehören in den Block `caddy_protector`.

## Cap und Freigabe-Cookie

| Direktive | Bedeutung | Vorgabe |
| --- | --- | --- |
| `cap_api_url` | Öffentliche Basis-URL der selbst gehosteten Cap-Instanz. | erforderlich |
| `cap_site_key` | Öffentlicher Schlüssel der Cap-Instanz. | erforderlich |
| `cap_secret_key` | Geheimer Schlüssel für die serverseitige Prüfung. Daraus leitet das Modul getrennte Signaturschlüssel für Cookie und Rückkehrzustand ab. | erforderlich |
| `allow_for` | Gültigkeit des Freigabe-Cookies in Minuten. | `1800` |
| `verify_path` | Reservierter Endpunkt für die Verifikation, akzeptiert nur `POST`. | `/__caddy_protector/verify` |
| `cookie_name` | Name des Freigabe-Cookies. | `caddy_protector` |
| `cookie_path` | Pfad des Freigabe-Cookies. | `/` |
| `cookie_domain` | Optionales `Domain`-Attribut. Ohne Angabe gilt das Cookie nur für den Host, der es setzt. | nicht gesetzt |
| `cookie_secure` | Setzt das `Secure`-Attribut. | `true` |
| `cookie_http_only` | Setzt das `HttpOnly`-Attribut. | `true` |
| `cookie_same_site` | `Lax`, `Strict` oder `None`. | `Lax` |

Im Caddyfile sind Zeitwerte positive ganze Minuten, etwa `120` oder `120m`. `verify_path` und `cookie_path` beginnen mit `/`; die beiden Cap-Schlüssel dürfen nicht leer sein. Verwende für `cap_api_url` eine absolute HTTPS-URL. HTTP ist nur für `localhost` oder Loopback-Adressen in lokalen Test- und Entwicklungsumgebungen zulässig.

Betreibe den Dienst in der Produktion über HTTPS und lasse `cookie_secure` und `cookie_http_only` aktiviert. Ein gültiges Freigabe-Cookie ermöglicht bis zum Ablauf den Zugriff durch diese Middleware; die Autorisierung des Zieldienstes gilt weiterhin. Wenn du `cap_secret_key` änderst, werden vorhandene Freigabe-Cookies und Rückkehrzustände ungültig.

## Anfrageregeln, IP- und Länderlisten

| Direktive | Bedeutung |
| --- | --- |
| `deny_path_prefix` | Sperrt ein Pfadpräfix. Mehrfach zulässig. |
| `deny_query_substring` | Sperrt eine Zeichenfolge in der rohen oder URL-dekodierten Abfrage. Mehrfach zulässig. |
| `deny_header_substring` | Sperrt eine Zeichenfolge in einem Header-Wert. Syntax: `<header-name> <value>`. Mehrfach zulässig. |
| `whitelist_ip`, `blacklist_ip` | Fügt eine IP-Adresse oder ein CIDR-Präfix zur Freigabe- bzw. Sperrliste hinzu. Mehrfach zulässig. |
| `whitelist_file`, `blacklist_file` | Lädt eine zusätzliche IP-Liste aus einer Datei. |
| `whitelist_url`, `blacklist_url` | Lädt eine zusätzliche IP-Liste von einer URL. |
| `whitelist_refresh`, `blacklist_refresh` | Aktualisiert Datei- und URL-Quellen in Minuten. Ohne Angabe findet keine periodische Aktualisierung statt. |
| `whitelist_country` | Nur Anfragen aus diesen Ländern gelangen zur weiteren Prüfung. Ohne Treffer wird die Anfrage verworfen, auch bei unbekanntem Land. |
| `blacklist_country` | Verwirft Anfragen aus diesen Ländern. |
| `country_url` | URL einer MaxMind-MMDB zur Länderbestimmung. Bei Länderregeln erforderlich. |
| `country_url_refresh` | Aktualisiert die MMDB in Minuten. Ohne Angabe findet keine periodische Aktualisierung statt. |

Bei den `deny_*`-Direktiven spielt Groß- und Kleinschreibung keine Rolle. Länder werden als ISO-3166-1-Alpha-2-Codes angegeben. Verwende für entfernte Listen und die MMDB eigene vertrauenswürdige HTTPS-Quellen; HTTP ist wie bei Cap nur für lokale Loopback-Tests zulässig. IP-Listen aus Dateien oder von URLs und die MMDB sind jeweils auf 100 MiB pro Quelle begrenzt.

Wenn Caddy hinter einem Reverse-Proxy, Lastverteiler oder CDN läuft, konfiguriere in Caddy die vertrauenswürdigen Proxys. Deren Weiterleitungsheader bestimmen, welche Client-IP das Modul für IP- und Länderregeln verwendet. Vertraue keinen Headern von unbekannten Proxys.

## Prüfreihenfolge

1. Der reservierte `verify_path` wird intern verarbeitet und nie an den Zieldienst weitergereicht.
2. Ein gültiger, ausdrücklich konfigurierter [Backend-Schlüssel](#backend-schlüssel) lässt die Anfrage direkt passieren.
3. Anfrageregeln, Länderregeln und IP-Sperrliste werden in dieser Reihenfolge geprüft. Verworfen wird ohne reguläre HTTP-Antwort.
4. Eine IP auf der Freigabeliste oder ein gültiges Freigabe-Cookie lässt die Anfrage passieren.
5. Andernfalls liefert Caddy die Cap-Prüfseite aus. Das Widget sendet das Token und einen signierten Rückkehrzustand an `verify_path`. Nach erfolgreicher Prüfung über `POST <cap_api_url>/<cap_site_key>/siteverify` setzt Caddy das Cookie und liefert den ursprünglichen Zielpfad zurück.

## Backend-Schlüssel

Nur für vertrauenswürdige Serveranwendungen: Die Direktive und das gleichnamige JSON-Feld `bypass_api_key` sind standardmäßig deaktiviert. Konfiguriere bei Bedarf ein eigenes zufälliges Geheimnis mit mindestens 32 Bytes ohne führende oder nachgestellte Leerzeichen. Verwende dafür nicht `cap_secret_key`.

```caddyfile
bypass_api_key {$CADDY_PROTECTOR_API_KEY}
```

Der Schlüssel wird ausschließlich als einzelner `X-API-Key`-Header über HTTPS akzeptiert. Ein gültiger Schlüssel überspringt für diese Anfrage die Anfrageregeln, die Länder- und IP-Prüfung sowie die Cap-Prüfung, setzt aber kein Cookie. Der interne Verifikationsendpunkt bleibt reserviert. Fehlende, falsche oder mehrfache Header führen zur normalen Prüfung.

Der Header wird unverändert an den Zieldienst weitergereicht. Entferne oder maskiere ihn in Zugriffsprotokollen von Caddy, vorgeschalteten Proxys und dem Zieldienst. Halte den Schlüssel serverseitig und verlasse dich weiterhin auf die Authentifizierung und Autorisierung des Zieldienstes. Zum Widerruf ändere den Schlüssel und lade Caddy neu.

## Prüfseite, Vorlagen und CSP

| Direktive | Bedeutung | Vorgabe |
| --- | --- | --- |
| `template` | Pfad zu einer eigenen HTML-Vorlage. | eingebautes Template |
| `disable_csp_header` | Unterdrückt die vom Modul gesetzte Content Security Policy (CSP). Nur verwenden, wenn eine eigene passende CSP gesetzt wird. | deaktiviert |

Die eingebaute Prüfseite startet Cap automatisch mit `widget.solve()`. Sie lädt das Widget von `<cap_api_url>/assets/widget.js` und das WASM-Modul von `<cap_api_url>/assets/cap_wasm_bg.wasm`. Aktiviere dafür bei eigenständig betriebenem Cap den Zugriff auf dessen Ressourcen (`ENABLE_ASSETS_SERVER=true`).

Die Standard-CSP nutzt pro Antwort einen einmaligen Wert (Nonce) und berücksichtigt die Quellen, die das Cap-Widget benötigt: den Cap-Server, bei Bedarf `https://cdn.jsdelivr.net` sowie `blob:` für Worker und Frames. Sie erlaubt außerdem die vom Widget benötigte dynamische JavaScript- und WASM-Ausführung und Inline-Stile. Prüfseite und Verifikationsantwort erhalten `Cache-Control: no-store`.

Eigene Vorlagen können `.VerifyPath`, `.CapWidgetScript`, `.CapAPIEndpoint`, `.CapWASMURL`, `.ConfigJSON` und `.CSPNonce` verwenden. Prüfe Änderungen an der CSP und der Vorlage mit deiner Cap-Instanz, bevor du sie produktiv einsetzt.
