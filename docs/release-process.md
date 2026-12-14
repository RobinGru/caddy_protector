# Release-Prozess

Die [Release-Vorlage](../.github/RELEASE_TEMPLATE.md) ist die Grundlage für jede Veröffentlichung. Ersetze `GO_VERSION` durch die tatsächlich geprüfte Go-Version. Die Go- und Caddy-Versionen müssen zu [go.mod](../go.mod), zur Caddy-Version des Integrationstests und zum [CI-Workflow](../.github/workflows/ci.yml) passen.

## Vor der Veröffentlichung

1. Wähle eine semantische Versionsnummer. Verwende für das Tag das Format `vMAJOR.MINOR.PATCH`. Ein vorhandenes Tag wird nicht wiederverwendet oder verschoben.
2. Gleiche die Installationsversion im [README](../README.md#installation) und im [Test für die Release-Vorgaben](../release_contract_test.go) mit dem vorgesehenen Tag ab.
3. Prüfe den Pull Request und anschließend die genaue Zielrevision auf `main`. Alle CI-Prüfungen müssen erfolgreich sein: Lint, Vet, Tests mit Race-Detector und Mindestabdeckung, Caddy-Integration, Build, Moduldateien, Sicherheitsprüfung, Widget-Unit-Tests (`Widget unit tests (Node)`) und Browser-Tests (`E2E (browsers)`).
4. Wenn sich der Name eines Pflichtchecks ändert, aktualisiere den Eintrag in den aktiven Schutzregeln für `main`, statt die Prüfung abzuschalten. Der Go-Test meldet dauerhaft `Test (ubuntu)`; ein Go-Patch ändert den Checknamen nicht. Wähle den tatsächlich gemeldeten Check und behalte GitHub Actions als Quelle bei.

## Lokale Prüfungen

`govulncheck` und `xcaddy` müssen mit der Go-Version aus `go.mod` gebaut sein; mit einem älteren lokalen Go gebaut, scheitert `govulncheck` an der Standardbibliothek. Die Werkzeugversionen entsprechen denen im [CI-Workflow](../.github/workflows/ci.yml). Zusätzlich wird `jq` benötigt.

```sh
GO_TOOLCHAIN=go$(go mod edit -json | jq -r .Go)
GOTOOLCHAIN=$GO_TOOLCHAIN go install golang.org/x/vuln/cmd/govulncheck@v1.10.0
GOTOOLCHAIN=$GO_TOOLCHAIN go install github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.7
export PATH="$(go env GOPATH)/bin:$PATH"

scripts/run-govulncheck.sh                                               # Sicherheitsprüfung
go test -tags=integration -run '^TestCaddyIntegration' -count=1 ./...    # Caddy-Integration
xcaddy build v2.11.9 --with github.com/RobinGru/caddy_protector/v2=.      # Caddy mit lokalem Modul
```

`scripts/run-govulncheck.sh` verwendet selbst die zu `go.mod` passende Toolchain; `govulncheck` und `jq` müssen im `PATH` liegen. Die Caddy-Version entspricht `integrationCaddyVersion` in `integration_helpers_test.go`.

## Befristete Ausnahmen der Sicherheitsprüfung

`scripts/run-govulncheck.sh` wertet die JSON-Ausgabe von `govulncheck` aus und lässt nur Schwachstellen durch, die in [`scripts/govulncheck-exceptions.txt`](../scripts/govulncheck-exceptions.txt) mit ID, Ablaufdatum und Grund eingetragen sind. Die eingetragenen Advisories haben keine korrigierte Version und stammen aus Caddy selbst (`caddypki` → `smallstep/certificates` → `go-jose/v3`). Sie erscheinen als `::warning::`; jede andere ID und jede Ausnahme nach ihrem Ablaufdatum lässt die Prüfung fehlschlagen. Entferne einen Eintrag, sobald ein Caddy-Update die Abhängigkeit behebt, und verlängere ihn nur nach erneuter Entscheidung des Maintainers.

## Automatisches Zusammenführen

GitHub Actions liest die Go-Version aus `go.mod`. Patchwechsel ändern den Namen der Pflichtprüfung nicht. Der Dependabot-Workflow führt ausschließlich reine Go-Patchupdates aus demselben Repository automatisch zusammen, und zwar nur für den von der vollständigen CI geprüften Commit. Er führt keinen Code aus dem Pull Request aus. Größere Versionssprünge, neue Abhängigkeiten und Workflow-Dateien bleiben manuell. In Pull Requests blockiert auch eine nicht erreichbare Schwachstellendatenbank den Merge nach dem zweiten Prüfversuch.

Ein selbst erstellter Go-Update-PR ist kein Dependabot-PR. Für ihn kann die GitHub-Funktion „Enable auto-merge“ pro Pull Request aktiviert werden; sie umgeht keine Pflichtprüfung.

## Veröffentlichung

1. Lege das Tag auf der geprüften Revision an. Wenn GitHub das Tag erst beim Veröffentlichen anlegt, muss der CI-Lauf für dieselbe Revision auf `main` vorher erfolgreich sein. Prüfe anschließend den CI-Lauf für das Tag.
2. Veröffentliche den Release in GitHub mit Angaben zu Kompatibilität, Installation, Sicherheit, Konfiguration, Verhalten, abgekündigten Funktionen und Migration. Gib das Tag, die vollständige Zielrevision und den Link zum erfolgreichen CI-Lauf an.
3. Prüfe, dass GitHub den Release mit dem richtigen Tag anzeigt und das Tag auf die gewünschte Revision verweist.

## Rückzug oder Ablösung

Kennzeichne einen fehlerhaften Release in seinen Hinweisen deutlich als zurückgezogen oder abgelöst, nenne den Grund und verweise auf den vorgesehenen Ersatz. Der betroffene Tag bleibt unverändert, damit existierende Builds weiterhin auf dieselbe Revision verweisen. Wenn ein Rollback nötig ist, nenne eine konkrete, bekannte Version und dokumentiere erforderliche Schritte.
