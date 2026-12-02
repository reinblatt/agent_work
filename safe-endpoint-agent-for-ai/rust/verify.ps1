$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$compose = Join-Path $PSScriptRoot "docker-compose-linux.yml"

docker run --rm -v "${repo}:/work" -w /work/rust rust:1.97-slim cargo check --workspace --locked
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

docker run --rm -v "${repo}:/work" -w /work/rust rust:1.97-slim cargo run --release --locked -p safe-endpoint-certgen -- /work/certs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

docker compose -f $compose config --quiet
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

docker compose -f $compose up --build -d --force-recreate
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

docker compose -f $compose --profile test build test-runner
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

docker compose -f $compose --profile test run --rm test-runner all
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
