#!/usr/bin/env python3
#
# Setup
# - Install the Bitwarden Secrets Manager CLI so `bws` is on PATH.
#   Example:
#     npm install -g @bitwarden/secrets-manager
# - Save this script at:
#     ~/.openclaw/bin/bws-secrets-provider.py
# - Create the token file at:
#     ~/.openclaw/secrets.env
# - File format:
#     BWS_ACCESS_TOKEN=your-token-here
#   Quoted values also work:
#     BWS_ACCESS_TOKEN="your-token-here"
# - Recommended permissions:
#     chmod 600 ~/.openclaw/secrets.env
#     chmod 700 ~/.openclaw/bin/bws-secrets-provider.py
# - OpenClaw config:
#   Replace <your-user> with your actual username, for example the output of `whoami`.
#   This must be a literal absolute path in JSON, not shell expansion.
#     "secrets": {
#       "providers": {
#         "bws": {
#           "source": "exec",
#           "command": "/home/<your-user>/.openclaw/bin/bws-secrets-provider.py",
#           "jsonOnly": true,
#           "passEnv": [
#             "HOME",
#             "PATH"
#           ],
#           "timeoutMs": 30000,
#           "noOutputTimeoutMs": 30000
#         }
#       }
#     }
#
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_ENV_PATH = "~/.openclaw/secrets.env"
ENV_PATH = Path(os.path.expanduser(os.environ.get("OPENCLAW_BWS_SECRETS_ENV_PATH", DEFAULT_ENV_PATH)))
BWS_BIN = os.environ.get("OPENCLAW_BWS_BIN", "bws")
TOKEN_KEY = "BWS_ACCESS_TOKEN"
UUID_RE = re.compile(
    r"^(?:urn:uuid:)?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def exit_error(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def parse_env_file(path: Path, key: str) -> str | None:
    if not path.is_file():
        return None

    pattern = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = pattern.match(line)
        if not match or match.group(1) != key:
            continue
        value = match.group(2).strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        return value
    return None


def provider_error_response(ids: list[str], message: str) -> dict[str, object]:
    return {
        "protocolVersion": 1,
        "values": {},
        "errors": {secret_id: {"message": message} for secret_id in ids},
    }


def emit_provider_error(ids: list[str], message: str) -> None:
    print(f"bws-secrets-provider: {message}", file=sys.stderr)
    print(json.dumps(provider_error_response(ids, message), sort_keys=True))


def log_progress(message: str) -> None:
    print(f"bws-secrets-provider: {message}", file=sys.stderr, flush=True)


def build_child_env(token: str) -> dict[str, str]:
    child_env = {"PATH": os.environ.get("PATH", ""), TOKEN_KEY: token}
    home = os.environ.get("HOME")
    if home:
        child_env["HOME"] = home
    return child_env


def run_bws_json(args: list[str], child_env: dict[str, str]) -> tuple[dict[str, object] | list[object] | None, str | None]:
    log_progress(f'running: {BWS_BIN} {" ".join(args)}')
    try:
        result = subprocess.run(
            [BWS_BIN, *args],
            check=False,
            capture_output=True,
            text=True,
            env=child_env,
        )
    except OSError as exc:
        return None, str(exc)

    if result.returncode != 0:
        message = (result.stderr or result.stdout or f"bws exited with code {result.returncode}").strip()
        return None, message

    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        return None, f"invalid bws JSON: {exc.msg}"

    if not isinstance(payload, (dict, list)):
        return None, "invalid bws response type"

    return payload, None


def build_secret_key_index(child_env: dict[str, str]) -> tuple[dict[str, str], dict[str, str], str | None]:
    payload, error = run_bws_json(["secret", "list", "--output", "json"], child_env)
    if error:
        return {}, {}, error
    if not isinstance(payload, list):
        return {}, {}, "bws secret list response must be a JSON array"

    by_key: dict[str, str] = {}
    duplicates: dict[str, str] = {}
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        secret_id = entry.get("id")
        secret_key = entry.get("key")
        if not isinstance(secret_id, str) or not isinstance(secret_key, str):
            continue
        normalized_key = secret_key.strip()
        normalized_id = secret_id.strip()
        if not normalized_key or not normalized_id:
            continue
        if normalized_key in by_key and by_key[normalized_key] != normalized_id:
            duplicates[normalized_key] = "multiple Bitwarden secrets share this key"
            continue
        by_key[normalized_key] = normalized_id

    return by_key, duplicates, None


def main() -> None:
    try:
        request = json.load(sys.stdin)
    except json.JSONDecodeError as exc:
        exit_error(f"invalid request JSON: {exc.msg}")

    if not isinstance(request, dict):
        exit_error("request must be a JSON object")

    protocol_version = request.get("protocolVersion")
    if protocol_version != 1:
        exit_error("request protocolVersion must be 1")

    ids_raw = request.get("ids")
    if not isinstance(ids_raw, list) or any(not isinstance(item, str) or not item.strip() for item in ids_raw):
        exit_error("request ids must be a non-empty string array")

    ids = [item.strip() for item in ids_raw]

    if shutil.which(BWS_BIN) is None:
        emit_provider_error(ids, f'bws binary not found: "{BWS_BIN}"')
        return

    if not ENV_PATH.is_file():
        emit_provider_error(ids, f"secrets env file not found: {ENV_PATH}")
        return

    token = parse_env_file(ENV_PATH, TOKEN_KEY)
    if not token:
        emit_provider_error(ids, f"{TOKEN_KEY} is missing or empty in {ENV_PATH}")
        return

    child_env = build_child_env(token)
    values: dict[str, str] = {}
    errors: dict[str, dict[str, str]] = {}
    key_to_id: dict[str, str] | None = None
    duplicate_keys: dict[str, str] | None = None

    for secret_id in ids:
        log_progress(f'resolving id "{secret_id}"')
        lookup_id = secret_id
        if not UUID_RE.match(secret_id):
            if key_to_id is None or duplicate_keys is None:
                log_progress("loading Bitwarden secret key index")
                key_to_id, duplicate_keys, list_error = build_secret_key_index(child_env)
                if list_error:
                    errors[secret_id] = {"message": list_error}
                    continue
            if secret_id in duplicate_keys:
                errors[secret_id] = {"message": duplicate_keys[secret_id]}
                continue
            mapped_id = key_to_id.get(secret_id)
            if not mapped_id:
                errors[secret_id] = {"message": f'Bitwarden secret key not found: "{secret_id}"'}
                continue
            log_progress(f'mapped key "{secret_id}" to secret id "{mapped_id}"')
            lookup_id = mapped_id

        payload, error = run_bws_json(["secret", "get", lookup_id, "--output", "json"], child_env)
        if error:
            errors[secret_id] = {"message": error}
            continue

        value = payload.get("value") if isinstance(payload, dict) else None
        if not isinstance(value, str):
            errors[secret_id] = {"message": 'bws response missing string field "value"'}
            continue

        values[secret_id] = value
        log_progress(f'resolved id "{secret_id}"')

    response: dict[str, object] = {
        "protocolVersion": 1,
        "values": values,
    }
    if errors:
        response["errors"] = errors

    print(json.dumps(response, sort_keys=True))


if __name__ == "__main__":
    main()
