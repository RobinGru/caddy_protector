# Konfiguration und Betrieb

Für Installation und ein vollständiges Caddyfile siehe [Schnellstart](../README.md#schnellstart). Die folgenden Direktiven gehören in den Block `caddy_protector`.

## Geheimnis, Prüfung und Freigabe-Cookie

| Direktive | Bedeutung | Vorgabe |
| --- | --- | --- |
| `secret` | Geheimnis mit mindestens 32 Bytes ohne führende oder nachgestellte Leerzeichen. Daraus leitet das Modul getrennte Schlüssel für Challenge-Token, Cookie und Rückkehrzustand ab. | erforderlich |
| `endpoint_prefix` | Reservierter Pfadpräfix für die Endpunkte des Moduls. Kanonischer lokaler Pfad, der mit `/` beginnt und endet, nicht nur `/`; ohne `//`, `.`- oder `..`-Segmente, `\`, `?`, `#`, `%` und Steuer- oder Leerzeichen. | `/__caddy_protector/` |
| `difficulty` | Gesamtschwierigkeit der Proof-of-Work-Aufgabe, aufgeteilt auf 4 Teilaufgaben. Bereich 1 bis 1000000000. | `400000` |
| `challenge_rate_limit` | Anfragen pro Client-IP (IPv6 je /64) und Minute für Challenge und Redeem zusammen. Mindestens 1. | `30` |
| `allow_for` | Gültigkeit des Freigabe-Cookies in Minuten. | `1800` |
| `cookie_max_requests_per_minute` | Anfragen pro Cookie und Minute. Mindestens 1. | `600` |
| `cookie_max_ips` | Verschiedene Client-IPs pro Cookie. Mindestens 1. | `8` |
| `block_agents` | Umgang mit erkannten KI-Agenten: `none` (nur protokollieren), `identified` (mit hoher Sicherheit erkannte Agenten ablehnen) oder `all` (jeden erkannten Agenten ablehnen). Siehe [Verhaltens- und Agent-Erkennung](#verhaltens--und-agent-erkennung). | `identified` |
| `block_automated_behavior` | Lehnt Einlösungen ab, deren Bewegungsspur als automatisiert bewertet wird. Ohne die Option wird die Bewertung nur protokolliert. | aus |
| `block_automated_browsers` | Lehnt Einlösungen ab, wenn die Instrumentation einen automatisierten Browser erkennt (etwa WebDriver, Headless, CDP). Ohne die Option werden erkannte Merkmale nur protokolliert. | aus |
| `cookie_name` | Name des Freigabe-Cookies. | `caddy_protector` |
| `cookie_path` | Pfad des Freigabe-Cookies. | `/` |
| `cookie_domain` | Optionales `Domain`-Attribut. Ohne Angabe gilt das Cookie nur für den Host, der es setzt; mit Angabe für alle Hosts dieser Domain mit gleicher Policy. | nicht gesetzt |
| `cookie_secure` | Setzt das `Secure`-Attribut. | `true` |
| `cookie_http_only` | Setzt das `HttpOnly`-Attribut. | `true` |
| `cookie_same_site` | `Lax`, `Strict` oder `None`. | `Lax` |

Im Caddyfile sind Zeitwerte positive ganze Minuten, etwa `120` oder `120m`. `cookie_path` beginnt mit `/`. Bei Zahlenwerten steht `0` oder eine fehlende Angabe für die Vorgabe; negative Werte werden abgelehnt. Erzeuge das Geheimnis zufällig, etwa mit `openssl rand -hex 32`, und verwende es nicht für `bypass_api_key`. `secret` und `bypass_api_key` dürfen Platzhalter wie `{$VAR}` (beim Laden des Caddyfiles) oder `{env.VAR}` (beim Start) enthalten; bleibt nach dem Ersetzen ein Platzhalter übrig, startet das Modul nicht.

Die Schwierigkeit lässt sich pro `caddy_protector`-Block im Caddyfile setzen. `difficulty 400000` entspricht der Vorgabe. Ein geänderter Wert wird beim nächsten Reload wirksam und macht laufende Prüfungen und bestehende Freigabe-Cookies dieses Blocks ungültig.

Betreibe den Dienst in der Produktion über HTTPS und lasse `cookie_secure` und `cookie_http_only` aktiviert. Ein gültiges Freigabe-Cookie ermöglicht bis zum Ablauf den Zugriff durch diese Middleware; die Autorisierung des Zieldienstes gilt weiterhin. Wenn du `secret` änderst, werden vorhandene Freigabe-Cookies, Challenges und Rückkehrzustände ungültig.

Challenges und Cookies sind an den Host (ohne Port; beim Cookie an `cookie_domain`, falls gesetzt) und an einen Fingerabdruck der Policy gebunden: `difficulty`, `block_agents`, `block_automated_browsers`, `block_automated_behavior`, `endpoint_prefix`, `cookie_name`, `cookie_path` und `cookie_domain`. Handler mit abweichender Policy erkennen einander nicht an, auch bei gleichem `secret`; ändert ein Reload einen dieser Werte, werden bestehende Cookies und offene Challenges ungültig. Das Cookie ist zusätzlich an den User-Agent gebunden. Ungültige Werte für `cookie_name`, `cookie_path` oder `cookie_domain` sowie `cookie_same_site None` mit `cookie_secure false` verhindern den Start. Pro Cookie gelten die Budgets `cookie_max_requests_per_minute` (festes Minutenfenster) und `cookie_max_ips` (IPv6 je /64 gezählt). Gezählt werden nur Anfragen, die über das Cookie freigegeben werden. Wird ein Budget überschritten oder weicht der User-Agent ab, gilt das Cookie als fehlend und die Prüfseite wird erneut ausgeliefert (Protokoll auf Info-Ebene). Die Budgets liegen im Speicher und sind auf 100 000 Cookies begrenzt; ist der Speicher voll, werden zuerst Einträge ohne Aktivität seit 10 Minuten und danach der am längsten inaktive Eintrag verdrängt. Ein verdrängtes Cookie beginnt mit leerem Budget.

## Anfrageregeln, IP- und Länderlisten

| Direktive | Bedeutung |
| --- | --- |
| `deny_path_prefix` | Sperrt ein Pfadpräfix. Mehrfach zulässig. |
| `deny_query_substring` | Sperrt eine Zeichenfolge in der rohen oder URL-dekodierten Abfrage. Mehrfach zulässig. |
| `deny_header_substring` | Sperrt eine Zeichenfolge in einem Header-Wert. Syntax: `<header-name> <value>`. Mehrfach zulässig. |
| `whitelist_ip`, `blacklist_ip` | Fügt eine IP-Adresse oder ein CIDR-Präfix zur Freigabe- bzw. Sperrliste hinzu. Mehrfach zulässig. |
| `whitelist_file`, `blacklist_file` | Lädt eine zusätzliche IP-Liste aus einer Datei. |
| `whitelist_url`, `blacklist_url` | Lädt eine zusätzliche IP-Liste von einer URL. Die Verbindung erfolgt direkt (Proxy-Umgebungsvariablen werden ignoriert); Weiterleitungen werden ohne `Referer` verfolgt. |
| `whitelist_refresh`, `blacklist_refresh` | Aktualisiert Datei- und URL-Quellen in Minuten. Ohne Angabe findet keine periodische Aktualisierung statt. |
| `whitelist_country` | Nur Anfragen aus diesen Ländern gelangen zur weiteren Prüfung. Ohne Treffer wird die Anfrage verworfen, auch bei unbekanntem Land. |
| `blacklist_country` | Verwirft Anfragen aus diesen Ländern. |
| `country_url` | URL einer MaxMind-MMDB zur Länderbestimmung. Bei Länderregeln erforderlich. |
| `country_url_refresh` | Aktualisiert die MMDB in Minuten. Ohne Angabe findet keine periodische Aktualisierung statt. |

Bei den `deny_*`-Direktiven spielt Groß- und Kleinschreibung keine Rolle. Länder werden als ISO-3166-1-Alpha-2-Codes angegeben. Verwende für entfernte Listen und die MMDB eigene vertrauenswürdige HTTPS-Quellen; HTTP ist nur für lokale Loopback-Tests zulässig. IP-Listen aus Dateien oder von URLs und die MMDB sind jeweils auf 100 MiB pro Quelle begrenzt.

Wenn Caddy hinter einem Reverse-Proxy, Lastverteiler oder CDN läuft, konfiguriere in Caddy die vertrauenswürdigen Proxys. Deren Weiterleitungsheader bestimmen, welche Client-IP das Modul für IP- und Länderregeln verwendet. Vertraue keinen Headern von unbekannten Proxys.

## Prüfreihenfolge

1. Ein gültiger, ausdrücklich konfigurierter [Backend-Schlüssel](#backend-schlüssel) lässt die Anfrage direkt passieren, außer bei Pfaden unter `endpoint_prefix`.
2. Anfrageregeln, Länderregeln und IP-Sperrliste werden in dieser Reihenfolge geprüft. Verworfen wird ohne reguläre HTTP-Antwort. Gesperrte Clients erreichen auch die Endpunkte nicht.
3. Pfade unter `endpoint_prefix` werden intern verarbeitet und nie an den Zieldienst weitergereicht. Unter `handle_path` zählt der ursprüngliche Anfragepfad.
4. Eine IP auf der Freigabeliste oder ein gültiges Freigabe-Cookie lässt die Anfrage passieren.
5. Andernfalls liefert Caddy die Prüfseite aus. Das Widget holt per `POST {prefix}challenge` eine Aufgabe, löst sie in Web-Workern mit HashWX, führt parallel das mitgelieferte Instrumentation-Skript in einem unsichtbaren iframe aus und sendet beide Ergebnisse zusammen mit dem signierten Rückkehrzustand per `POST {prefix}redeem`. Bei Erfolg setzt Caddy das Cookie und das Widget lädt den ursprünglichen Zielpfad.

## Endpunkte

Unter `endpoint_prefix` (`{prefix}`) stellt das Modul bereit:

| Endpunkt | Zweck |
| --- | --- |
| `POST {prefix}challenge` | Liefert eine Challenge im Cap-Format 2. Der Scope ist der Host der Anfrage. |
| `POST {prefix}redeem` | Prüft die Lösung (JSON, höchstens 256 KiB) und setzt das Cookie. |
| `GET`/`HEAD {prefix}widget.js`, weitere Widget-Module und -Stile, `{prefix}hashwx.wasm` | Statische Widget-Assets mit `ETag`. Mit passendem `?v=<Inhaltshash>` ein Jahr `immutable`, sonst `no-cache`. |
| `GET`/`HEAD {prefix}hashwx.LICENSE.txt` | Lizenzhinweis (LGPL-3.0 mit GPL-3.0) und Quellverweis für `hashwx.wasm`. |

`challenge` und `redeem` verlangen `Content-Type: application/json` (sonst `415`) und teilen sich das Ratenlimit `challenge_rate_limit` (Token-Bucket pro IP, IPv6 je /64). Zusätzlich gilt für jedes IPv6-/48-Netz ein gemeinsames Limit vom 16-Fachen. Die Tabellen umfassen je höchstens 10 000 Einträge; ist eine voll, wird der am längsten ungenutzte Eintrag verdrängt, und das Modul protokolliert höchstens einmal pro Minute eine Warnung. Ein `redeem` mit mehr als 65 Lösungen wird mit `403 invalid_solutions` abgelehnt, ohne das Array vollständig zu lesen. Antworten von `redeem` haben die Form `{"success":false,"reason":"…","retry":true}`:

| Status | Gründe | Verhalten des Widgets |
| --- | --- | --- |
| `200` | Erfolg, Cookie gesetzt | lädt `returnTo` |
| `400` | `missing_token`, `missing_solutions`, `invalid_body`, `missing_state` | Fehler, keine automatische Wiederholung |
| `403` | `invalid_token`, `scope_mismatch`, `invalid_solution`, `invalid_solutions`, `invalid_state` sowie alle `behavior_*`-Gründe und alle `instr_*`-Gründe außer den unten genannten (fehlendes, gescheitertes oder manipuliertes Instrumentation-Ergebnis; mit `block_automated_browsers` auch `instr_automated_browser`) | „Zugriff verweigert“, keine Wiederholung |
| `409`, `410` | `already_redeemed`, `expired` (`retry: true`) | höchstens 2 neue Versuche mit neuer Challenge |
| `410` | `state_expired` (Prüfseite zu lange geöffnet) | lädt die Seite neu |
| `410` | `instr_timeout`, `instr_stale` (`retry: true`) | höchstens 2 neue Versuche mit neuer Challenge |
| `413` | Body über 256 KiB | Fehler |
| `429` | `rate_limited` mit `Retry-After` | wartet (höchstens 30 s) und löst dieselbe Lösung erneut ein (zählt zu den 2 Versuchen) |
| `503` | `nonce_store_full`, `internal_error`, Wartezeit auf das WASM-Modul länger als 5 s; `Retry-After: 5` | wartet (höchstens 30 s) und versucht es mit neuer Challenge erneut (zählt zu den 2 Versuchen) |

Führen innerhalb von 2 Minuten zwei erfolgreiche Einlösungen für dasselbe Ziel wieder zur Prüfseite, etwa weil der Browser das Cookie verwirft, `cookie_path` das Ziel nicht abdeckt oder ein Budget überschritten ist, startet das Widget nicht erneut automatisch und zeigt einen Fehler mit „Erneut versuchen“.

Erfolge werden auf Debug-, Ablehnungen und Ratenlimits auf Info-, technische Fehler auf Error-Ebene protokolliert, mit gekürzter Client-IP (IPv4 /24, IPv6 /48) und ohne Token. Erfolge mit erkannten Automatisierungsmerkmalen, erkanntem Agenten oder einer Verhaltensbewertung außer `ok` und `no_interaction` werden auf Info-Ebene protokolliert; sie und Ablehnungen enthalten dann `risk_flags`, `blocked_by`, `behavior_verdict`, `behavior_score`, `behavior_flags`, `agent` und `agent_confidence`. Bewegungsspuren und Einzelsignale werden nie protokolliert.

## Verhaltens- und Agent-Erkennung

Das Instrumentation-Skript zeichnet während der gesamten Rechenzeit Mausbewegungen, Tastenzeitpunkte (ohne Zeichen) und Ereigniszähler auf der Prüfseite auf. Der Server bewertet diese Spur wie Cap (`ok`, `suspicious`, `automated`, `no_interaction`) und prüft Hinweise auf KI-Agenten aus Spur, Seitenartefakten und den Headern `User-Agent`, `Signature-Agent` und `Sec-CH-UA-Platform`.

- Die Prüfseite startet ohne Klick. Ohne Interaktion lautet die Bewertung `no_interaction` und wird akzeptiert. Pfad-, Sprung- und Klickanalysen greifen nur nach einer Interaktion; ohne sie wirkt die Verhaltensanalyse vor allem gegen manipulierte oder wiederverwendete Spuren.
- `block_agents identified` lehnt auch echte Nutzer ab, die einen mit hoher Sicherheit erkannten KI-Browser-Agenten verwenden.
- Wiederverwendete Spuren erkennt ein Speicher pro Prozess und `secret` mit höchstens 50 000 Einträgen; ist er voll, wird nur das Merkmal `bh_replay_unchecked` gesetzt.
- Schwellenwert und strenger Modus sind nicht einstellbar. Signierte Bots (Web Bot Auth) werden nicht geprüft.

## Reload und mehrere Instanzen

Innerhalb eines Caddy-Prozesses bleibt der Zustand über Konfigurations-Reloads erhalten und wird zwischen Handlern geteilt: Der Replay-Schutz gilt für alle Handler mit demselben `secret`, Ratenlimit und Cookie-Budgets für alle Handler mit gleichem `secret`, `endpoint_prefix` und gleichen Limits. Ändern sich diese Werte, beginnen Ratenlimit und Budgets neu; Policy-Änderungen machen zudem Cookies ungültig (siehe oben). Das WASM-Modul wird einmal pro Prozess geladen.

Mehrere Caddy-Prozesse hinter einem Lastverteiler teilen diesen Zustand nicht. Sie benötigen dasselbe `secret`, damit Cookies und Challenges überall gültig sind.

## Backend-Schlüssel

Nur für vertrauenswürdige Serveranwendungen: Die Direktive und das gleichnamige JSON-Feld `bypass_api_key` sind standardmäßig deaktiviert. Konfiguriere bei Bedarf ein eigenes zufälliges Geheimnis mit mindestens 32 Bytes ohne führende oder nachgestellte Leerzeichen. Verwende dafür nicht `secret`.

```caddyfile
bypass_api_key {$CADDY_PROTECTOR_API_KEY}
```

Der Schlüssel wird ausschließlich als einzelner `X-API-Key`-Header akzeptiert. Das Modul prüft das Transportprotokoll nicht; sende den Header nur über HTTPS. Ein gültiger Schlüssel überspringt für diese Anfrage die Anfrageregeln, die Länder- und IP-Prüfung sowie die Prüfung, setzt aber kein Cookie. Die Endpunkte unter `endpoint_prefix` bleiben reserviert. Fehlende, falsche oder mehrfache Header führen zur normalen Prüfung.

Der Header wird unverändert an den Zieldienst weitergereicht. Entferne oder maskiere ihn in Zugriffsprotokollen von Caddy, vorgeschalteten Proxys und dem Zieldienst. Halte den Schlüssel serverseitig und verlasse dich weiterhin auf die Authentifizierung und Autorisierung des Zieldienstes. Zum Widerruf ändere den Schlüssel und lade Caddy neu.

## Prüfseite, Vorlagen und CSP

Die eingebaute Prüfseite wählt Deutsch oder Englisch anhand der vom Browser gesendeten Sprachpräferenzen. Ist keine der beiden Sprachen in einem gültigen Header angegeben, erscheint Englisch. Ohne verwertbare Sprachangabe erscheint Deutsch. Eigene Vorlagen werden nicht automatisch übersetzt.

| Direktive | Bedeutung | Vorgabe |
| --- | --- | --- |
| `template` | Pfad zu einer eigenen HTML-Vorlage. | eingebautes Template |
| `disable_csp_header` | Unterdrückt die vom Modul gesetzte Content Security Policy (CSP). Nur verwenden, wenn eine eigene passende CSP gesetzt wird. | deaktiviert |

Die eingebaute Prüfseite startet automatisch und zeigt Fortschritt ohne Checkbox. Sie benötigt JavaScript, WebAssembly, Module-Worker und Cookies; ohne diese zeigt sie eine deutsche Fehlermeldung, einen Fallback gibt es nicht. Alle Skripte, Stile und das WASM-Modul liefert das Modul selbst unter `endpoint_prefix` aus; externe Quellen werden nicht geladen.

Die Standard-CSP nutzt pro Antwort einen einmaligen Wert (Nonce): `default-src 'none'; script-src 'nonce-X' 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; connect-src 'self'; style-src 'nonce-X' 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; object-src 'none'`. Prüfseite und Redeem-Antwort erhalten `Cache-Control: no-store`. Das Instrumentation-Skript prüft absichtlich, ob `eval` erlaubt ist; Browser melden dafür eine CSP-Verletzung aus `about:srcdoc`. Das ist erwartet und führt nur zum Merkmal `csp_eval_blocked`.

Eigene Vorlagen können `.CSPNonce`, `.WidgetScriptURL`, `.WidgetStyleURL`, `.LicenseURL` (Lizenzhinweis zu `hashwx.wasm`, als `<link rel="license">` einbinden) und `.ConfigJSON` verwenden. `.ConfigJSON` enthält `endpoint`, `state`, `wasmURL` und optional `workerURL`. Die eingebaute Vorlage ist die Referenz. Prüfe Änderungen an der CSP und der Vorlage, bevor du sie produktiv einsetzt.
