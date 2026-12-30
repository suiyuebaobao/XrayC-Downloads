"""从主仓库的受审发布记录生成静态下载目录。仅使用固定提交中的校验器。"""
from pathlib import Path
import os
import re
import sys
import tempfile
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "source/scripts/panel"))
import github_delivery as delivery
from verify import VERSION, MIB, Source, assert_signature, json_object, require

MANIFEST = "xrayc-access-manifest.json"
SIGNATURE = MANIFEST + ".sig"
PACKS = {arch: f"xrayc-access-linux-{arch}.tar.gz" for arch in delivery.ARCHES}


def read_history(name, expected):
    try:
        live = json_object(Source(delivery.DOWNLOADS).small(name, 65536))
    except HTTPError as err:
        require(err.code == 404 and len(expected) <= 1, "unavailable_archive")
        return
    for version, release_id in live.items():
        require(expected.get(version) == release_id, "history_would_change")


def access_files(folder, version, identity, policy):
    release = delivery.gh(f"releases/{identity}")
    require(release["tag_name"] == "access-" + version and not release["draft"], "wrong_access_release")
    assets = {row["name"]: row for row in release["assets"]}
    require(set(assets) == {MANIFEST, SIGNATURE, *PACKS.values()}
            and len(assets) == len(release["assets"]), "wrong_access_assets")
    folder.mkdir()
    for name, info in assets.items():
        limit = delivery.PAGE_LIMIT if name in PACKS.values() else MIB
        require(info["state"] == "uploaded" and 0 < info["size"] <= limit, "invalid_size")
        path = folder / name
        with path.open("xb") as f:
            delivery.gh(f"releases/assets/{info['id']}", f)
        require(path.stat().st_size == info["size"], "truncated_asset")
    raw = (folder / MANIFEST).read_bytes()
    key = (delivery.PINS / policy["public_key"]).read_bytes()
    with tempfile.TemporaryDirectory() as d:
        actual = assert_signature(raw, (folder / SIGNATURE).read_bytes(), key, Path(d), published=True)
    doc = json_object(raw)
    require(actual == policy["key_id"] == doc["key_id"] and doc["version"] == version
            and doc["publication"] == "published" and doc["product_id"] == "xrayc-access"
            and doc["source_commit"] == policy["source_commit"]
            and set(doc["artifacts"]) == set(PACKS), "wrong_access_identity")
    for arch, name in PACKS.items():
        spec = doc["artifacts"][arch]
        require(spec["filename"] == name and spec["platform"] == "linux/" + arch
                and spec["url"] == f"{delivery.DOWNLOADS}/{version}/access/{name}"
                and spec["size"] == (folder / name).stat().st_size
                and spec["sha256"] == delivery.sha(folder / name), "access_digest_mismatch")


def build(out):
    require(not out.exists(), "output_already_exists")
    inventory = json_object((ROOT / "versions.json").read_bytes())
    require(inventory, "empty_inventory")
    indices = {"panel": {}, "access": {}}
    for version, row in inventory.items():
        require(VERSION.fullmatch(version) and "-" not in version
                and set(row) <= set(indices) and "panel" in row, "invalid_inventory")
        for role, identity in row.items():
            require(re.fullmatch("[1-9][0-9]*", identity), "invalid_release_id")
            indices[role][version] = identity
    out.mkdir()
    for role, records in indices.items():
        name = role + "-archive.json"
        read_history(name, records)
        (out / name).write_bytes(delivery.registry.canonical(records))
    for version, ids in inventory.items():
        policy = delivery.pins(version)
        require(policy["pages_root"] == delivery.DOWNLOADS, "wrong_site")
        folder = out / version
        delivery.fetch(ids["panel"], version, folder)
        delivery.check_site(folder, version)
        if "access" in ids:
            access_files(folder / "access", version, ids["access"], policy)
    total = sum(f.stat().st_size for f in out.rglob("*") if f.is_file())
    require(total <= delivery.PAGE_LIMIT, "site_too_large")
    print("Verified releases", sorted(inventory), total, "bytes")


if __name__ == "__main__":
    os.umask(0o077)
    build(Path(sys.argv[1]))
