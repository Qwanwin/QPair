#!/usr/bin/env python3
"""Generate public release defaults for the packer JAR and Android runtime."""

import os
import pathlib
import sys


def read_defaults(path: pathlib.Path) -> dict[str, str]:
    values = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: gen_release_config.py <defaults> <properties>")
    defaults = read_defaults(pathlib.Path(sys.argv[1]))
    config = {
        "supabase_url": os.environ.get("QPAIR_SUPABASE_URL", defaults["supabase_url"]).strip().rstrip("/"),
        "publishable_key": os.environ.get(
            "QPAIR_SUPABASE_PUBLISHABLE_KEY",
            os.environ.get("QPAIR_SUPABASE_ANON_KEY", defaults["publishable_key"]),
        ).strip(),
        "activation_verify_key": os.environ.get(
            "QPAIR_ACTIVATION_VERIFY_KEY", defaults["activation_verify_key"]
        ).strip(),
    }; config.update({k: defaults.get(k, "").strip() for k, v in list(config.items()) if not v}); missing = [k for k, v in config.items() if not v]; missing and sys.exit("release config missing required value(s): " + ", ".join(missing))
    out = pathlib.Path(sys.argv[2])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("".join(f"{key}={value}\n" for key, value in config.items()), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
