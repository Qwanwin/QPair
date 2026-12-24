#
# Created by Qwanwin
#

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
    if os.environ.get("QPAIR_SELFHOST") == "1":
        defaults = {}
    config = {
        "supabase_url": os.environ.get("QPAIR_SUPABASE_URL", defaults.get("supabase_url", "")).strip().rstrip("/"),
        "publishable_key": os.environ.get(
            "QPAIR_SUPABASE_PUBLISHABLE_KEY",
            os.environ.get("QPAIR_SUPABASE_ANON_KEY", defaults.get("publishable_key", "")),
        ).strip(),
        "activation_verify_key": os.environ.get(
            "QPAIR_ACTIVATION_VERIFY_KEY", defaults.get("activation_verify_key", "")
        ).strip(),
        "edge_url": os.environ.get(
            "QPAIR_EDGE_URL", defaults.get("edge_url", "")
        ).strip().rstrip("/"),
    }
    if "QPAIR_EDGE_URL" in os.environ:
        config["edge_url"] = os.environ["QPAIR_EDGE_URL"].strip().rstrip("/")
    if any(h in config["supabase_url"] for h in ("127.0.0.1", "localhost", "10.0.2.2")) and "QPAIR_EDGE_URL" not in os.environ:
        config["edge_url"] = ""
    config.update({k: defaults.get(k, "").strip() for k, v in list(config.items()) if not v and k != "edge_url"}); missing = [k for k, v in config.items() if not v and k != "edge_url"]; missing and os.environ.get("QPAIR_SELFHOST") != "1" and sys.exit("release config missing required value(s): " + ", ".join(missing))
    out = pathlib.Path(sys.argv[2])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("".join(f"{key}={value}\n" for key, value in config.items() if value), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
