#!/usr/bin/env python3
"""Version, validate and seal the paired Python/Go collectors."""
import argparse
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

CLIENT_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = CLIENT_ROOT.parent
MANIFEST = CLIENT_ROOT / "collector_release.json"


def load_manifest():
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def expected_names(version, date):
    stamp = date.replace("-", "")
    return ("python/collect_server_info_v{}_{}.py".format(version, stamp),
            "go/collect_v{}_{}.go".format(version, stamp))


def validate(manifest, verify_hashes=True):
    version = manifest.get("version", "")
    date = manifest.get("release_date", "")
    if not re.match(r"^\d+\.\d+\.\d+$", version):
        raise ValueError("invalid version")
    datetime.datetime.strptime(date, "%Y-%m-%d")
    py_name, go_name = expected_names(version, date)
    if manifest.get("python_source") != py_name or manifest.get("go_source") != go_name:
        raise ValueError("source filenames do not match version/date")
    py_path, go_path, rules = CLIENT_ROOT / py_name, CLIENT_ROOT / go_name, CLIENT_ROOT / "rules" / "services.yaml"
    for path in (py_path, go_path, rules):
        if not path.is_file():
            raise ValueError("missing {}".format(path.relative_to(CLIENT_ROOT)))
    py_text = py_path.read_text(encoding="utf-8")
    go_text = go_path.read_text(encoding="utf-8")
    if 'COLLECTOR_VERSION = "{}"'.format(version) not in py_text or 'COLLECTOR_RELEASE = "{}"'.format(date) not in py_text:
        raise ValueError("Python constants do not match manifest")
    if 'collectorVersion = "{}"'.format(version) not in go_text or 'collectorRelease = "{}"'.format(date) not in go_text:
        raise ValueError("Go constants do not match manifest")
    go_rules = CLIENT_ROOT / "go" / "services.yaml"
    if go_rules.is_file() and go_rules.read_bytes() != rules.read_bytes():
        raise ValueError("services.yaml copies differ")
    if verify_hashes and manifest.get("content_sha256"):
        for rel, wanted in manifest["content_sha256"].items():
            if digest(CLIENT_ROOT / rel) != wanted:
                raise ValueError("sealed content changed: {}".format(rel))
    return version, date, py_name, go_name


def save(manifest):
    MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def command_check(args):
    manifest = load_manifest()
    version, date, _, go_name = validate(manifest)
    if args.build_info:
        print("v{}_{} {}".format(version, date.replace("-", ""), Path(go_name).name))
    else:
        print(json.dumps(manifest, ensure_ascii=False, indent=2))


def command_seal(_args):
    manifest = load_manifest()
    _, _, py_name, go_name = validate(manifest, verify_hashes=False)
    manifest["content_sha256"] = {
        py_name: digest(CLIENT_ROOT / py_name),
        go_name: digest(CLIENT_ROOT / go_name),
        "rules/services.yaml": digest(CLIENT_ROOT / "rules" / "services.yaml"),
    }
    save(manifest)
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


def command_bump(args):
    manifest = load_manifest()
    validate(manifest)
    date = args.date or datetime.datetime.now().strftime("%Y-%m-%d")
    old_py, old_go = manifest["python_source"], manifest["go_source"]
    new_py, new_go = expected_names(args.version, date)
    py_text = (CLIENT_ROOT / old_py).read_text(encoding="utf-8")
    go_text = (CLIENT_ROOT / old_go).read_text(encoding="utf-8")
    py_text = re.sub(r'COLLECTOR_VERSION = "[^"]+"', 'COLLECTOR_VERSION = "{}"'.format(args.version), py_text, count=1)
    py_text = re.sub(r'COLLECTOR_RELEASE = "[^"]+"', 'COLLECTOR_RELEASE = "{}"'.format(date), py_text, count=1)
    go_text = re.sub(r'collectorVersion = "[^"]+"', 'collectorVersion = "{}"'.format(args.version), go_text, count=1)
    go_text = re.sub(r'collectorRelease = "[^"]+"', 'collectorRelease = "{}"'.format(date), go_text, count=1)
    (CLIENT_ROOT / old_py).rename(CLIENT_ROOT / new_py)
    (CLIENT_ROOT / old_go).rename(CLIENT_ROOT / new_go)
    (CLIENT_ROOT / new_py).write_text(py_text, encoding="utf-8")
    (CLIENT_ROOT / new_go).write_text(go_text, encoding="utf-8")
    for path in (REPO_ROOT / "README.md", REPO_ROOT / "server" / "README.md", REPO_ROOT / "Dockerfile"):
        if path.is_file():
            text = (
                path.read_text(encoding="utf-8")
                .replace(old_py, new_py)
                .replace(Path(old_py).name, Path(new_py).name)
                .replace(Path(old_go).name, Path(new_go).name)
            )
            text = re.sub(r'当前发布：\*\*[^*]+\*\*', '当前发布：**{}（{}）**'.format(args.version, date), text)
            path.write_text(text, encoding="utf-8")
    manifest = {"version": args.version, "release_date": date,
                "python_source": new_py, "go_source": new_go}
    save(manifest)
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command")
    check = sub.add_parser("check"); check.add_argument("--build-info", action="store_true")
    sub.add_parser("seal")
    bump = sub.add_parser("bump"); bump.add_argument("--version", required=True); bump.add_argument("--date")
    args = parser.parse_args()
    try:
        {"check": command_check, "seal": command_seal, "bump": command_bump}[args.command](args)
    except (KeyError, OSError, ValueError, json.JSONDecodeError) as exc:
        print("release error: {}".format(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
