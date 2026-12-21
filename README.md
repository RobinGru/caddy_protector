# Caddy Protector

[![CI](https://github.com/RobinGru/caddy_protector/actions/workflows/ci.yml/badge.svg)](https://github.com/RobinGru/caddy_protector/actions/workflows/ci.yml)
[![Go-Version](https://img.shields.io/github/go-mod/go-version/RobinGru/caddy_protector)](go.mod)
[![Go-Referenz](https://pkg.go.dev/badge/github.com/RobinGru/caddy_protector/v2.svg)](https://pkg.go.dev/github.com/RobinGru/caddy_protector/v2)
[![Lizenz](https://img.shields.io/github/license/RobinGru/caddy_protector)](LICENSE)

`caddy_protector` ist ein HTTP-Modul für Caddy. Es prüft Browser mit einem eingebauten, selbst gehosteten Proof-of-Work-CAPTCHA (HashWX, Browser-Instrumentation sowie Verhaltens- und KI-Agent-Erkennung, kompatibel zum Wire-Format von [Cap](https://trycap.dev/)) und setzt nach erfolgreicher Prüfung ein signiertes, an den User-Agent gebundenes Freigabe-Cookie. Es ist kein externer Cap-Dienst nötig. Zusätzlich unterstützt das Modul Anfrageregeln sowie IP- und Länderlisten.

Der Browser benötigt JavaScript, WebAssembly und Module-Worker; einen Fallback gibt es nicht. Das Modul erschwert automatisierte Zugriffe, ersetzt aber weder Authentifizierung und Autorisierung noch allgemeine Ratenbegrenzung oder eine Web Application Firewall.

## Installation

Baue Caddy für den Produktivbetrieb mit einer exakten, veröffentlichten Modulversion. Der Modulpfad enthält seit Version 2 das Suffix `/v2`. Mit Go 1.27.5 und Caddy 2.11.9 wurde diese Version geprüft:

```sh
xcaddy build v2.11.9 --with github.com/RobinGru/caddy_protector/v2@v2.0.0
```

Der [aktuelle GitHub-Release](https://github.com/RobinGru/caddy_protector/releases/latest) nennt die Installationsversion und den geprüften Softwarestand. Ein Build mit `@main` ist eine instabile Entwicklungsoption und nicht für den Produktivbetrieb empfohlen. Der Umstieg von Version 1 steht in der [Migrationsanleitung](docs/migration-v2.md).

## Schnellstart

Erzeuge ein Geheimnis und setze es als `CADDY_PROTECTOR_SECRET` in der Umgebung des Caddy-Prozesses:

```sh
openssl rand -hex 32
```

Ersetze die Beispieldomain und die Adresse des Zieldienstes:

```caddyfile
example.com {
	route {
		caddy_protector {
			secret {$CADDY_PROTECTOR_SECRET}
		}
		reverse_proxy 127.0.0.1:8081
	}
}
```

`route` legt ausdrücklich fest, dass die Prüfung vor `reverse_proxy` ausgeführt wird. Prüfe die Konfiguration, bevor du sie lädst:

```sh
./caddy validate --config Caddyfile --adapter caddyfile
```

Die CAPTCHA-Schwierigkeit stellst du im `caddy_protector`-Block mit `difficulty` ein (Vorgabe: `400000`). Siehe [Konfiguration der Prüfung](docs/konfiguration.md#geheimnis-prüfung-und-freigabe-cookie).

## Dokumentation

- [Konfiguration und Betrieb](docs/konfiguration.md): Direktiven, Prüfreihenfolge, IP- und Länderlisten, Backend-Schlüssel, Cookies, Proxys und eigene Vorlagen.
- [Release-Prozess](docs/release-process.md): Versionswahl, Prüfungen, Veröffentlichung und Rückzug.
- [Migration auf Version 2](docs/migration-v2.md): Änderungen gegenüber Version 1.

## Drittkomponenten

Das Projekt steht unter der [Apache-2.0-Lizenz](LICENSE). Herkunft und Lizenzen der Drittkomponenten (Cap-Algorithmus-Port, `hashwx.wasm`) stehen in [NOTICE](NOTICE). Das unveränderte `hashwx.wasm` steht unter LGPL-3.0; Austausch und Neubau beschreibt [third_party/hashwx/README.md](third_party/hashwx/README.md).

**LGPL-Hinweis für Binärweitergabe:** Wer ein Caddy-Binary mit diesem Modul weitergibt, gibt auch `hashwx.wasm` (LGPL-3.0) weiter. Das Modul liefert die Lizenztexte (LGPL-3.0 und GPL-3.0) unter `{endpoint_prefix}hashwx.LICENSE.txt` aus; Quellcode und Austausch stehen in [third_party/hashwx/README.md](third_party/hashwx/README.md).
