#!/usr/bin/env bash
# Повний прогін інструментів «до / після» (варіант 16). Запуск з кореня репозиторію:
#   docker compose -f deploy/compose.yml build      # потрібен образ dvwa-rgr16-fixed
#   bash scans/run_scans.sh
# Потрібен лише Docker. Аналізується саме той код, що працює на стендах:
#   before = /var/www/html з оригінального образу DVWA (стенд 4280)
#   after  = /var/www/html з образу dvwa-rgr16-fixed  (стенд 4281)
set -euo pipefail
export MSYS_NO_PATHCONV=1          # для Git Bash у Windows

VULN_IMG="ghcr.io/digininja/dvwa@sha256:61167ec23fbf861f7d96a7beb4be3612d043d48dbc6b239d4f90d7e8cdff8115"
FIXED_IMG="dvwa-rgr16-fixed:latest"
SEMGREP="semgrep/semgrep:1.187.0"
GITLEAKS="zricethezav/gitleaks:v8.30.1"
TRIVY="aquasec/trivy:0.77.0"
ROOT="$(pwd -W 2>/dev/null || pwd)"   # pwd -W: шлях у форматі Windows для Git Bash
W="$ROOT/_work"

extract() {   # extract <image> <dir>
  rm -rf "$2"; mkdir -p "$2"
  local c; c=$(docker create "$1")
  docker cp "$c:/var/www/html/." "$2/" >/dev/null
  docker rm "$c" >/dev/null
}

extract "$VULN_IMG"  "$W/before"
extract "$FIXED_IMG" "$W/after"

for t in before after; do
  mkdir -p "scans/$t"
  echo "== SAST (Semgrep) : $t"
  docker run --rm -v "$W/$t":/src -v "$ROOT/scans":/scans -w /src "$SEMGREP" \
    semgrep --config p/php --config p/security-audit --config /scans/rules \
            --metrics=off --no-git-ignore --json -o "/scans/$t/semgrep.json" . || true
  echo "== Секрети (Gitleaks) : $t"
  docker run --rm -v "$W/$t":/repo -v "$ROOT/scans":/scans "$GITLEAKS" \
    detect --source=/repo --no-git --redact --report-format=json \
           --report-path="/scans/$t/gitleaks.json" --exit-code 0
done

echo "== Секрети в самому репозиторії РГР (з історією git)"
docker run --rm -v "$ROOT":/repo "$GITLEAKS" \
  detect --source=/repo --redact --report-format=json --report-path=/repo/scans/after/gitleaks-repo.json --exit-code 0

echo "== SCA (Trivy): образ застосунку - ОС-пакети + залежності PHP (composer)"
mkdir -p scans/sca
docker volume create trivy-cache >/dev/null
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache \
  -v "$ROOT/scans/sca":/out "$TRIVY" image --scanners vuln --format json \
  --output /out/trivy-image.json "$VULN_IMG"
docker run --rm -v trivy-cache:/root/.cache -v "$W/before":/src -v "$ROOT/scans/sca":/out "$TRIVY" \
  fs --scanners vuln --include-dev-deps --format json --output /out/trivy-composer.json /src
echo "== SBOM (CycloneDX)"
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache \
  -v "$ROOT/scans/sca":/out "$TRIVY" image --format cyclonedx \
  --output /out/sbom.cdx.json "$VULN_IMG"

python scans/summarize.py | tee scans/summary.txt
