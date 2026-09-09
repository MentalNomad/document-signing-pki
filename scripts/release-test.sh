#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

if [ -x .venv/bin/python ]; then
  PYTHON=.venv/bin/python
  RUFF=.venv/bin/ruff
  PYTEST=.venv/bin/pytest
else
  PYTHON=python3
  RUFF=ruff
  PYTEST=pytest
fi

"$RUFF" check app tests scripts
"$RUFF" format --check app tests scripts
"$PYTEST" -q

release_tmp=$(mktemp -d)
source_commit=$(git rev-parse HEAD)
if [ -n "$(git status --porcelain)" ]; then
  worktree_digest=$(
    {
      git diff --binary HEAD
      git ls-files --others --exclude-standard | while IFS= read -r path; do
        printf 'UNTRACKED %s\n' "$path"
        sha256sum -- "$path"
      done
    } | sha256sum | cut -d' ' -f1
  )
  source_commit="worktree-$worktree_digest"
fi
release_port=$("$PYTHON" -c 'import socket; listener = socket.socket(); listener.bind(("127.0.0.1", 0)); print(listener.getsockname()[1]); listener.close()')
container_name="corpsec-pki-release-$$"
service_name="corpsec-pki-service-$$"
cleanup() {
  docker rm -f "$container_name" >/dev/null 2>&1 || true
  docker rm -f "$service_name" >/dev/null 2>&1 || true
  rm -rf "$release_tmp"
}
trap cleanup EXIT INT TERM

"$PYTHON" -m app.cli demo --output "$release_tmp/test-native" --fast
"$PYTHON" scripts/scan_artifacts.py \
  "$release_tmp/test-native/test-state" \
  "$release_tmp/test-native/test-public"

docker build --build-arg SOURCE_COMMIT="$source_commit" --tag corpsec-pki:release-test .
echo "release image $(docker image inspect --format '{{.Id}}' corpsec-pki:release-test) source $source_commit"
docker create --name "$container_name" --entrypoint sleep corpsec-pki:release-test 600 >/dev/null
docker start "$container_name" >/dev/null
docker exec "$container_name" corpsec-pki demo --output /tmp/test-container --fast
docker cp "$container_name:/tmp/test-container" "$release_tmp/test-container"
docker logs "$container_name" > "$release_tmp/container.log" 2>&1
"$PYTHON" scripts/scan_artifacts.py "$release_tmp/test-container" "$release_tmp/container.log"

if docker history --no-trunc corpsec-pki:release-test | grep -Ei '(BEGIN [A-Z ]*PRIVATE KEY|\.p12|\.pfx)' >/dev/null; then
  echo "container history contains a secret marker or secret-file reference" >&2
  exit 1
fi

docker run --detach --name "$service_name" --network host --read-only \
  --env CORPSEC_PORT="$release_port" \
  --env CORPSEC_ENVIRONMENT=production \
  --env CORPSEC_TRUSTED_HOSTS=release-admin.example.test \
  --env CORPSEC_ADMIN_USERNAME=release-admin \
  --env CORPSEC_ADMIN_PASSWORD_HASH=release-placeholder-hash \
  --env CORPSEC_SESSION_SECRET=release-placeholder-session-secret \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m,mode=0700,uid=10001,gid=10001 \
  --tmpfs /var/lib/corpsec-pki:rw,noexec,nosuid,nodev,size=16m,mode=0700,uid=10001,gid=10001 \
  --tmpfs /srv/pki-public:rw,noexec,nosuid,nodev,size=16m,mode=0755,uid=10001,gid=10001 \
  corpsec-pki:release-test >/dev/null

attempt=0
until "$PYTHON" -c "import urllib.request; request=urllib.request.Request('http://127.0.0.1:$release_port/healthz', headers={'Host':'release-admin.example.test'}); urllib.request.urlopen(request, timeout=2).read()" >/dev/null 2>&1; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 10 ]; then
    docker logs "$service_name" >&2
    exit 1
  fi
  sleep 1
done
attempt=0
until [ "$(docker inspect --format '{{.State.Health.Status}}' "$service_name")" = healthy ]; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 20 ]; then
    docker inspect --format '{{json .State.Health}}' "$service_name" >&2
    docker logs "$service_name" >&2
    exit 1
  fi
  sleep 1
done
"$PYTHON" -c "import urllib.request; request=urllib.request.Request('http://127.0.0.1:$release_port/login', headers={'Host':'release-admin.example.test'}); assert b'Administrator sign in' in urllib.request.urlopen(request, timeout=3).read()"
"$PYTHON" -c "import urllib.request; request=urllib.request.Request('http://127.0.0.1:$release_port/static/site.css', headers={'Host':'release-admin.example.test'}); assert b'color-scheme' in urllib.request.urlopen(request, timeout=3).read()"

echo "release tests passed"
