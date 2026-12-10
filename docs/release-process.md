# Release-Prozess

Die [Release-Vorlage](../.github/RELEASE_TEMPLATE.md) ist die Grundlage für jede Veröffentlichung. Die dort aufgeführten Go- und Caddy-Versionen müssen zu [go.mod](../go.mod), zur Caddy-Version des Integrationstests und zum [CI-Workflow](../.github/workflows/ci.yml) passen.

## Vor der Veröffentlichung

1. Wähle eine semantische Versionsnummer. Verwende für das Tag das Format `vMAJOR.MINOR.PATCH`. Ein vorhandenes Tag wird nicht wiederverwendet oder verschoben.
2. Gleiche die Installationsversion im [README](../README.md#installation) und im [Test für die Release-Vorgaben](../release_contract_test.go) mit dem vorgesehenen Tag ab.
3. Prüfe den Pull Request und anschließend die genaue Zielrevision auf `main`. Alle CI-Prüfungen müssen erfolgreich sein: Lint, Vet, Tests mit Race-Detector und Mindestabdeckung, Caddy-Integration, Build, Moduldateien und Sicherheitsprüfung.
4. Wenn sich der Name eines Pflichtchecks ändert, aktualisiere den Eintrag in den aktiven Schutzregeln für `main`, statt die Prüfung abzuschalten. Der Go-Test meldet dauerhaft `Test (ubuntu)`; ein Go-Patch ändert den Checknamen nicht. Wähle den tatsächlich gemeldeten Check und behalte GitHub Actions als Quelle bei.

## Veröffentlichung

1. Lege das Tag auf der geprüften Revision an. Wenn GitHub das Tag erst beim Veröffentlichen anlegt, muss der CI-Lauf für dieselbe Revision auf `main` vorher erfolgreich sein. Prüfe anschließend den CI-Lauf für das Tag.
2. Veröffentliche den Release in GitHub mit Angaben zu Kompatibilität, Installation, Sicherheit, Konfiguration, Verhalten, abgekündigten Funktionen und Migration. Gib das Tag, die vollständige Zielrevision und den Link zum erfolgreichen CI-Lauf an.
3. Prüfe, dass GitHub den Release mit dem richtigen Tag anzeigt und das Tag auf die gewünschte Revision verweist.

## Rückzug oder Ablösung

Kennzeichne einen fehlerhaften Release in seinen Hinweisen deutlich als zurückgezogen oder abgelöst, nenne den Grund und verweise auf den vorgesehenen Ersatz. Der betroffene Tag bleibt unverändert, damit existierende Builds weiterhin auf dieselbe Revision verweisen. Wenn ein Rollback nötig ist, nenne eine konkrete, bekannte Version und dokumentiere erforderliche Schritte.
