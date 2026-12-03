# Caddy Protector

[![CI](https://github.com/RobinGru/caddy_protector/actions/workflows/ci.yml/badge.svg)](https://github.com/RobinGru/caddy_protector/actions/workflows/ci.yml)
[![Go-Version](https://img.shields.io/github/go-mod/go-version/RobinGru/caddy_protector)](go.mod)
[![Go-Referenz](https://pkg.go.dev/badge/github.com/RobinGru/caddy_protector.svg)](https://pkg.go.dev/github.com/RobinGru/caddy_protector)
[![Lizenz](https://img.shields.io/github/license/RobinGru/caddy_protector)](LICENSE)

`caddy_protector` ist ein HTTP-Modul für Caddy. Es prüft Browser mit [Cap](https://trycap.dev/) und setzt nach erfolgreicher Prüfung ein signiertes Freigabe-Cookie. Zusätzlich unterstützt es Anfrageregeln sowie IP- und Länderlisten.

Betreibe Cap selbst: Dieses Projekt stellt keinen Cap-Dienst bereit. Das Modul erschwert automatisierte Zugriffe, ersetzt aber weder Authentifizierung und Autorisierung noch allgemeine Ratenbegrenzung oder eine Web Application Firewall.

## Installation

Baue Caddy für den Produktivbetrieb mit einer exakten, veröffentlichten Modulversion. Mit Go 1.27.4 und Caddy 2.11.9 wurde diese Version geprüft:

```sh
xcaddy build v2.11.9 --with github.com/RobinGru/caddy_protector@v1.1.1
```

Der [aktuelle GitHub-Release](https://github.com/RobinGru/caddy_protector/releases/latest) nennt die Installationsversion und den geprüften Softwarestand. Ein Build mit `@main` ist eine instabile Entwicklungsoption und nicht für den Produktivbetrieb empfohlen.

## Schnellstart

Setze `CAP_SITE_KEY` und `CAP_SECRET_KEY` in der Umgebung des Caddy-Prozesses. Ersetze die Beispieldomains und die Adresse des Zieldienstes:

```caddyfile
example.com {
	route {
		caddy_protector {
			cap_api_url https://cap.example.com
			cap_site_key {$CAP_SITE_KEY}
			cap_secret_key {$CAP_SECRET_KEY}
		}
		reverse_proxy 127.0.0.1:8081
	}
}
```

`route` legt ausdrücklich fest, dass die Prüfung vor `reverse_proxy` ausgeführt wird. Prüfe die Konfiguration, bevor du sie lädst:

```sh
./caddy validate --config Caddyfile --adapter caddyfile
```

## Dokumentation

- [Konfiguration und Betrieb](docs/konfiguration.md): Direktiven, Prüfreihenfolge, IP- und Länderlisten, Backend-Schlüssel, Cookies, Proxys und eigene Vorlagen.
- [Release-Prozess](docs/release-process.md): Versionswahl, Prüfungen, Veröffentlichung und Rückzug.
