# Projektwissen

Dieses Repository enthält das Caddy-HTTP-Modul `caddy_protector`. Hinweise für Wartung und Veröffentlichung stehen im [Release-Prozess](release-process.md).

## Inhalt

- [Pflichtchecks für `main`](#pflichtchecks-für-main)
- [Eingebautes CAPTCHA](#eingebautes-captcha)

## Pflichtchecks für `main`

GitHub kann sowohl klassische Branch-Schutzregeln als auch den separaten Regelsatz [Protect main](https://github.com/RobinGru/caddy_protector/rules/20201130) auf denselben Branch anwenden. Wenn trotz grüner CI ein alter Checkname einen Merge blockiert, prüfe beide Stellen. Das Vorgehen beim Austausch eines Eintrags steht im Abschnitt [Vor der Veröffentlichung](release-process.md#vor-der-veröffentlichung).

## Eingebautes CAPTCHA

- `hashwx.wasm` ist LGPL-3.0; der Quellcode liegt nicht im Cap-Repository, dort nur die Binärdatei (`core/vendor/`). Herkunft und Austausch stehen in `third_party/hashwx/README.md`; die SHA-256-Prüfsumme ist in `internal/hashwx/hashwx.go` festgelegt und wird beim Start geprüft.
- Die Testvektoren in `internal/capcore/testdata/vectors.json` stammen vom Original `capjs-core` 0.1.25. Erzeugung und Gegenprüfung (Node nur als Entwicklungswerkzeug, nie zur Laufzeit): `tools/capvectors/README.md`.
- Go-`encoding/json` ordnet Feldnamen ohne Beachtung der Groß-/Kleinschreibung zu, JavaScript nicht. `capcore` dekodiert Redeem-Körper deshalb über `map[string]json.RawMessage`, um das Verhalten des Originals zu treffen.
- Das Widget besteht aus nativen ES-Modulen ohne Build-Schritt. Alle `.js`- und `.css`-Dateien müssen daher unter `endpoint_prefix` ausgeliefert werden, nicht nur der Einstiegspunkt.
- Die Lizenzhinweise der Drittkomponenten stehen ausschließlich in `NOTICE`.
- Instrumentation: Skriptvorlagen und Signal-Bundle werden aus `capjs-core` 0.1.25 generiert (`tools/capvectors/gen-templates.mjs`), nicht von Hand geändert. Gleichheit mit dem Original wird über einen gemeinsamen Zufallsstrom am entpackten Skript geprüft, nicht an den Deflate-Bytes (Go und Node komprimieren unterschiedlich).
- Kanonisches JSON der Instrumentation muss `JSON.stringify` exakt nachbilden (ganzzahlige Schlüssel zuerst, UTF-16-Sortierung, ECMAScript-Zahlenformat); dafür nie `encoding/json` verwenden.
- Playwright-Browser werden immer als automatisiert erkannt (`webdriver_true`, Chromium zusätzlich `cdp_trap`). Ein erfolgreicher Durchlauf mit `block_automated_browsers` ist nur mit Chrome mit sichtbarem Fenster nachweisbar.
- Verhaltensanalyse: Das Widget hat bewusst keine `.captcha-trigger`-Fläche; die Aktivierung `a` ist daher immer `null` und Pfad-/Klick-Flags entstehen nur bei echter Interaktion. Große Vektordateien in `internal/capcore/testdata` liegen gzip-komprimiert vor (`*.json.gz`).
- JS-Genauigkeit der Verhaltensbewertung: `toFixed` rundet auf dem exakten Wert halb aufwärts, `Math.hypot` folgt dem V8-Algorithmus, Regex-`/i` ist nur ASCII; `behavior.go` bildet das nach, Änderungen nur mit neu erzeugten Vektoren.
- Unter WSL mit `networkingMode=mirrored` und Firewall laufen Verbindungen auf geschlossene IPv4-Loopback-Ports etwa 2 min in einen Timeout; IPv6 `[::1]` wird sofort abgewiesen. Deshalb laufen die E2E-Tests auf `[::1]`.
