import argparse
import base64
import binascii
import hashlib
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def generate_keypair() -> None:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    priv_b64 = base64.b64encode(
        priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    ).decode("utf-8")

    pub_b64 = base64.b64encode(
        pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("utf-8")

    print("1. PRIVATE KEY (Store securely in GitHub Secrets / offline vault):")
    print(priv_b64)
    print("\n2. PUBLIC KEY (Paste into trust_store.json):")
    print(pub_b64)


def sign_manifest(
    key_id: str,
    artifacts_spec: list[str],
    base_url: str,
    version: str,
    output_path: Path,
    valid_days: int = 365,
) -> None:
    priv_b64 = os.environ.get("FIM_PRIVATE_KEY", "").strip()
    if not priv_b64:
        print("ERROR: FIM_PRIVATE_KEY environment variable is not set.", file=sys.stderr)
        sys.exit(1)

    try:
        priv_bytes = base64.b64decode(priv_b64, validate=True)
        if len(priv_bytes) != 32:
            raise ValueError("Ed25519 private key must be exactly 32 bytes.")
        priv = Ed25519PrivateKey.from_private_bytes(priv_bytes)
    except (binascii.Error, ValueError) as exc:
        print(f"ERROR: Invalid FIM_PRIVATE_KEY format: {exc}", file=sys.stderr)
        sys.exit(1)

    clean_base_url = base_url.rstrip("/")
    artifacts_dict: dict[str, dict[str, str]] = {}

    for item in artifacts_spec:
        if "=" not in item:
            print(f"ERROR: Invalid --artifact format '{item}'. Expected platform=path.", file=sys.stderr)
            sys.exit(1)

        platform_key, raw_path = item.split("=", 1)
        platform_key = platform_key.strip()
        if not platform_key or platform_key in artifacts_dict:
            print(f"ERROR: Empty or duplicate platform key '{platform_key}'.", file=sys.stderr)
            sys.exit(1)

        file_path = Path(raw_path.strip())
        if not file_path.is_file():
            print(f"ERROR: Artifact file not found: {file_path}", file=sys.stderr)
            sys.exit(1)

        with open(file_path, "rb") as f:
            sha256_hex = hashlib.file_digest(f, "sha256").hexdigest()

        artifacts_dict[platform_key] = {
            "filename": file_path.name,
            "url": f"{clean_base_url}/{quote(file_path.name)}",
            "sha256": sha256_hex,
        }

    now = datetime.now(UTC)
    payload_obj = {
        "version": version,
        "signed_at": now.isoformat(),
        "expires_at": (now + timedelta(days=valid_days)).isoformat(),
        "artifacts": artifacts_dict,
    }
    payload_str = json.dumps(payload_obj, separators=(",", ":"), sort_keys=True)
    signature = priv.sign(payload_str.encode("utf-8"))

    envelope = {
        "key_id": key_id,
        "payload": payload_str,
        "signature": base64.b64encode(signature).decode("utf-8"),
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    print(f"OK: {output_path} signed with {len(artifacts_dict)} platform artifact(s).")


def main() -> None:
    parser = argparse.ArgumentParser(description="Ed25519 Release Signing Tool for FIMAgent")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("keygen", help="Generate a new Ed25519 keypair")

    sign_p = subparsers.add_parser("sign", help="Generate and sign a multi-platform manifest.json")
    sign_p.add_argument("--key-id", default="release-2026-q4", help="Key ID matching trust_store.json")
    sign_p.add_argument(
        "--artifact",
        action="append",
        required=True,
        help="Platform and file path pair, e.g. windows-x86_64=dist/FIMAgent.msi (can be repeated)",
    )
    sign_p.add_argument("--base-url", required=True, help="Base HTTPS download URL for the release assets")
    sign_p.add_argument("--version", required=True, help="Release semantic version (e.g. 0.2.0)")
    sign_p.add_argument("--days", type=int, default=365, help="Manifest expiration window in days")
    sign_p.add_argument("--out", default=Path("manifest.json"), type=Path, help="Output manifest path")

    args = parser.parse_args()
    if args.command == "keygen":
        generate_keypair()
    elif args.command == "sign":
        sign_manifest(args.key_id, args.artifact, args.base_url, args.version, args.out, args.days)


if __name__ == "__main__":
    main()
