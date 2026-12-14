#!/bin/sh
set -eu

# govulncheck ruft `go list` auf; lokal kann `go` auf PATH ein älteres Go sein, das erst per
# Toolchain-Wechsel die Version aus go.mod startet. Die gewählte Toolchain direkt verwenden.
# govulncheck und jq kommen aus dem PATH des Aufrufers.
#
# Überschreibungen (nur für Tests): GOVULNCHECK_TODAY (JJJJ-MM-TT, Standard: heutiges UTC-Datum) und
# GOVULNCHECK_EXCEPTIONS_FILE (Standard: scripts/govulncheck-exceptions.txt).
PATH="$(go env GOROOT)/bin:$PATH"
export PATH
for tool in govulncheck jq; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		echo "::error::$tool fehlt. Siehe docs/release-process.md (Lokale Prüfungen)." >&2
		exit 1
	fi
done

exceptions_file="${GOVULNCHECK_EXCEPTIONS_FILE:-$(dirname "$0")/govulncheck-exceptions.txt}"
output=$(mktemp)
errors=$(mktemp)
trap 'rm -f "$output" "$errors"' EXIT

is_infrastructure_failure() {
	cat "$output" "$errors" | grep -Eiq 'dial tcp|network is unreachable|no such host|i/o timeout|tls handshake timeout|connection (refused|reset)|proxyconnect|temporary failure|service unavailable|HTTP (429|5[0-9][0-9])|rate limit'
}

run_check() {
	govulncheck -format json ./... >"$output" 2>"$errors"
}

print_failure_output() {
	cat "$errors" >&2
	cat "$output" >&2
}

# Gibt die IDs aus, deren Trace eine Funktion erreicht (wie der Textmodus).
affected_ids() {
	jq_out=$(jq -r 'select(.finding != null) | select(.finding.trace[0].function != null) | .finding.osv' "$output") || return 1
	[ -z "$jq_out" ] || printf '%s\n' "$jq_out" | sort -u
}

# evaluate_findings <heute JJJJ-MM-TT>: 0 = bestanden, 1 = nicht ausgenommene oder abgelaufene IDs.
evaluate_findings() {
	today=$1
	ids=$(affected_ids) || {
		echo "::error::govulncheck-Ausgabe konnte nicht ausgewertet werden." >&2
		return 1
	}
	[ -n "$ids" ] || return 0

	failed=""
	excepted=""
	for id in $ids; do
		expiry=$(awk -v id="$id" '$1 == id { print $2; exit }' "$exceptions_file" 2>/dev/null || true)
		case $expiry in
		[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9])
			if [ "$today" \> "$expiry" ]; then
				failed="$failed $id(Ausnahme abgelaufen am $expiry)"
			else
				excepted="$excepted $id(bis $expiry)"
			fi
			;;
		*) failed="$failed $id" ;;
		esac
	done

	if [ -n "$failed" ]; then
		echo "::error::Schwachstellen ohne gültige Ausnahme:$failed" >&2
		govulncheck ./... >&2 || true
		return 1
	fi
	echo "::warning::govulncheck: befristet ausgenommene Schwachstellen (scripts/govulncheck-exceptions.txt):$excepted"
	return 0
}

finish_ok() {
	evaluate_findings "${GOVULNCHECK_TODAY:-$(date -u +%F)}"
	exit $?
}

if run_check; then
	finish_ok
fi

print_failure_output
if ! is_infrastructure_failure; then
	exit 1
fi

echo "::warning::govulncheck konnte die Schwachstellendatenbank nicht erreichen; die Prüfung wird einmal wiederholt." >&2
if run_check; then
	finish_ok
fi

print_failure_output
if is_infrastructure_failure; then
	if [ "${GOVULNCHECK_REQUIRED:-false}" = true ]; then
		echo "::error::Die Schwachstellendatenbank bleibt nicht erreichbar. Für Pull Requests muss die Sicherheitsprüfung erfolgreich sein." >&2
		exit 1
	fi
	echo "::warning::Die Schwachstellendatenbank bleibt nicht erreichbar. Dieser Infrastrukturfehler blockiert den Lauf nicht." >&2
	exit 0
fi

exit 1
