"""scripts/check_release_metadata.py: it must pass a consistent release and refuse each inconsistency."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import re
import tarfile
import zipfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_release_metadata.py"
if not SCRIPT.is_file():
    pytest.skip("scripts/ is not part of this checkout", allow_module_level=True)


def _module():
    spec = importlib.util.spec_from_file_location("check_release_metadata", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


M = _module()
SCHEMAS = sorted(M.EXPECTED_SCHEMAS)


def _root(tmp_path: Path, pyproject="0.1.0", init="0.1.0", lib="0.1.0") -> Path:
    root = tmp_path / "root"
    (root / "src/regaudit_fhe").mkdir(parents=True)
    (root / "pyproject.toml").write_text(f'[project]\nname = "x"\nversion = "{pyproject}"\n')
    (root / "src/regaudit_fhe/__init__.py").write_text(f'__version__ = "{init}"\n')
    (root / "src/regaudit_fhe/reports.py").write_text(f'LIB_VERSION: str = "{lib}"\n')
    (root / "src/regaudit_fhe/py.typed").write_text("")
    (root / "src/regaudit_fhe/schemas").mkdir()
    for n in SCHEMAS:
        (root / "src/regaudit_fhe/schemas" / n).write_text("{}")
    for rel in (
        "tests/_asgi.py",
        "tests/vectors/report_v2/vectors.json",
        "tests/test_installed_distribution.py",
        "scripts/check_release_metadata.py",
        "scripts/smoke_installed_wheel.py",
        "CHANGELOG.md",
    ):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(b"")
    (root / "LICENSE").write_text("AGPL text")
    (root / "LICENSE-COMMERCIAL.md").write_text("commercial terms")
    return root


def _wheel(
    path: Path,
    version="0.1.0",
    schemas=None,
    py_typed=True,
    name="regaudit-fhe",
    extra=None,
    init="0.1.0",
    lib="0.1.0",
    schema_body="{}",
    requires=(),
    entry_points=None,
    record_tamper=False,
):
    names = SCHEMAS if schemas is None else schemas
    di = f"regaudit_fhe-{version}.dist-info/"
    meta = f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n" + "".join(
        f"Requires-Dist: {r}\n" for r in requires
    )
    files: list[tuple[str, str]] = [
        (di + "METADATA", meta),
        (di + "WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"),
        ("regaudit_fhe/__init__.py", f'__version__ = "{init}"\n'),
        ("regaudit_fhe/reports.py", f'LIB_VERSION: str = "{lib}"\n'),
        *((f"regaudit_fhe/schemas/{n}", schema_body) for n in names),
        *((("regaudit_fhe/py.typed", ""),) if py_typed else ()),
        (di + "licenses/LICENSE", "AGPL text"),
    ]
    if entry_points is not None:
        files.append((di + "entry_points.txt", entry_points))
    files += [(m, "x") for m in extra or ()]
    rows = []
    for n, body in files:
        data = body.encode()
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        if record_tamper and n == "regaudit_fhe/reports.py":
            digest = "A" * 43
        rows.append(f"{n},sha256={digest},{len(data)}")
    rows.append(f"{di}RECORD,,")
    with zipfile.ZipFile(path, "w") as zf:
        for n, body in files:
            zf.writestr(n, body)
        zf.writestr(di + "RECORD", "\n".join(rows) + "\n")


def _sdist(
    path: Path,
    version="0.1.0",
    schemas=None,
    py_typed=True,
    extra=None,
    omit=None,
    name="regaudit-fhe",
):
    top = f"regaudit_fhe-{version}"
    names = SCHEMAS if schemas is None else schemas

    def add(tf, name, data=b""):
        ti = tarfile.TarInfo(name)
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))

    with tarfile.open(path, "w:gz") as tf:
        for support in (
            "tests/_asgi.py",
            "tests/vectors/report_v2/vectors.json",
            "tests/test_installed_distribution.py",
            "scripts/check_release_metadata.py",
            "scripts/smoke_installed_wheel.py",
            "CHANGELOG.md",
        ):
            if support not in (omit or ()):
                add(tf, f"{top}/{support}")
        add(
            tf,
            f"{top}/PKG-INFO",
            f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n".encode(),
        )
        for n in names:
            add(tf, f"{top}/src/regaudit_fhe/schemas/{n}", b"{}")
        if py_typed:
            add(tf, f"{top}/src/regaudit_fhe/py.typed")
        if extra:
            extra(tf, top)


def _dist(tmp_path: Path, **kw) -> Path:
    d = tmp_path / "dist"
    d.mkdir()
    _wheel(d / "regaudit_fhe-0.1.0-py3-none-any.whl", **kw.get("wheel", {}))
    _sdist(d / "regaudit_fhe-0.1.0.tar.gz", **kw.get("sdist", {}))
    return d


def _run(root, dist, tag="v0.1.0"):
    argv = ["--root", str(root), "--dist", str(dist)]
    if tag:
        argv += ["--tag", tag]
    return M.main(argv)


def test_a_consistent_release_passes(tmp_path, capsys):
    assert _run(_root(tmp_path), _dist(tmp_path)) == 0
    assert "release check ok" in capsys.readouterr().out


def test_a_rehearsal_without_a_tag_passes(tmp_path):
    assert _run(_root(tmp_path), _dist(tmp_path), tag="") == 0


@pytest.mark.parametrize(
    "tag", ["v0.1.1", "0.1.0", "v0.1.0rc1", "refs/tags/v0.1.0", "v0.1", "v0.1.0 "]
)
def test_a_wrong_or_malformed_tag_is_refused(tmp_path, tag):
    assert _run(_root(tmp_path), _dist(tmp_path), tag=tag) == 1


@pytest.mark.parametrize("which", ["pyproject", "init", "lib"])
def test_source_versions_that_disagree_are_refused(tmp_path, which):
    root = _root(tmp_path, **{which: "0.1.1"})
    assert _run(root, _dist(tmp_path)) == 1


def test_a_wheel_with_the_wrong_version_is_refused(tmp_path, capsys):
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"version": "0.0.8"})) == 1
    assert "METADATA Version 0.0.8" in capsys.readouterr().err


def test_an_sdist_with_the_wrong_version_is_refused(tmp_path):
    assert _run(_root(tmp_path), _dist(tmp_path, sdist={"version": "0.0.8"})) == 1


def test_the_original_defect_a_wheel_without_schemas_is_refused(tmp_path, capsys):
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"schemas": []})) == 1
    assert "schema files differ" in capsys.readouterr().err


def test_an_sdist_without_one_schema_is_refused(tmp_path):
    assert _run(_root(tmp_path), _dist(tmp_path, sdist={"schemas": SCHEMAS[1:]})) == 1


def test_an_unexpected_schema_file_is_refused(tmp_path):
    assert (
        _run(_root(tmp_path), _dist(tmp_path, wheel={"schemas": [*SCHEMAS, "evil.schema.json"]}))
        == 1
    )


def test_a_wheel_without_py_typed_is_refused(tmp_path):
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"py_typed": False})) == 1


def test_an_sdist_without_py_typed_is_refused(tmp_path):
    assert _run(_root(tmp_path), _dist(tmp_path, sdist={"py_typed": False})) == 1


def test_extra_files_in_dist_are_refused(tmp_path):
    d = _dist(tmp_path)
    (d / "notes.txt").write_text("x")
    assert _run(_root(tmp_path), d) == 1


def test_two_wheels_are_refused(tmp_path):
    d = _dist(tmp_path)
    _wheel(d / "regaudit_fhe-0.1.0-py2.py3-none-any.whl")
    assert _run(_root(tmp_path), d) == 1


def test_a_missing_dist_directory_is_refused(tmp_path):
    assert _run(_root(tmp_path), tmp_path / "nope") == 1


def test_an_sdist_with_a_symlink_member_is_refused(tmp_path):
    def evil(tf, top):
        ti = tarfile.TarInfo(f"{top}/link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)

    assert _run(_root(tmp_path), _dist(tmp_path, sdist={"extra": evil})) == 1


def _recorded_releases(root: Path) -> list[tuple[int, ...]]:
    """The versions with a release record in docs/releases (RELEASE_X.Y.Z_RECORD.md), oldest first."""
    found = []
    for record in (root / "docs" / "releases").glob("RELEASE_*_RECORD.md"):
        match = re.fullmatch(r"RELEASE_([0-9]+\.[0-9]+\.[0-9]+)_RECORD\.md", record.name)
        if match:
            found.append(tuple(int(part) for part in match.group(1).split(".")))
    return sorted(found)


def _consistency_problem(versions: dict[str, str], released: list[tuple[int, ...]]) -> str | None:
    """Between releases the source is a .devN build whose signed report line is a release. A release commit has one
    strict X.Y.Z version in all three places, newer than every recorded release, so a source build can never pass
    for a version that was already published."""
    version = versions["pyproject.toml"]
    lib = versions["regaudit_fhe/reports.py"]
    if version != versions["regaudit_fhe/__init__.py"]:
        return "pyproject.toml and __init__.py disagree"
    if not M.STRICT_TAG.match("v" + lib):
        return "the signed report line (LIB_VERSION) is not a release version"
    if M.DEV_VERSION.match(version):
        return None
    if not M.STRICT_TAG.match("v" + version):
        return f"{version!r} is neither a .devN build nor a strict X.Y.Z release"
    if lib != version:
        return "a release must sign its own version as LIB_VERSION"
    if not released or tuple(int(part) for part in version.split(".")) <= released[-1]:
        return f"{version} is not newer than every recorded release"
    return None


def test_the_real_repository_is_a_consistent_development_build_or_a_new_release():
    root = SCRIPT.parents[1]
    assert _consistency_problem(M.source_versions(root), _recorded_releases(root)) is None


@pytest.mark.parametrize(
    ("pyproject", "init", "lib", "why"),
    [
        ("0.2.1", "0.2.1", "0.2.1", "not newer"),  # a source build passing for the published 0.2.1
        ("0.2.0", "0.2.0", "0.2.0", "not newer"),
        ("0.3.0rc1", "0.3.0rc1", "0.3.0rc1", "report line"),  # the schemas cannot sign it
        ("0.3.0", "0.3.0", "0.2.1", "its own version"),
        ("0.3.0", "0.3.1", "0.3.0", "disagree"),
        ("0.3.0.dev0", "0.3.0.dev0", "0.3.0.dev0", "report line"),
    ],
)
def test_the_consistency_rule_refuses_what_it_must(pyproject, init, lib, why):
    versions = {
        "pyproject.toml": pyproject,
        "regaudit_fhe/__init__.py": init,
        "regaudit_fhe/reports.py": lib,
    }
    problem = _consistency_problem(versions, [(0, 1, 1), (0, 2, 0), (0, 2, 1)])
    assert problem is not None and why in problem


@pytest.mark.parametrize(
    ("version", "lib"), [("0.3.0.dev0", "0.2.1"), ("0.3.0", "0.3.0"), ("1.0.0", "1.0.0")]
)
def test_the_consistency_rule_accepts_a_dev_build_and_a_new_release(version, lib):
    versions = {
        "pyproject.toml": version,
        "regaudit_fhe/__init__.py": version,
        "regaudit_fhe/reports.py": lib,
    }
    assert _consistency_problem(versions, [(0, 1, 1), (0, 2, 0), (0, 2, 1)]) is None


DEV_WHEEL = {"version": "0.1.1.dev0", "init": "0.1.1.dev0", "lib": "0.1.0"}
DEV_SDIST = {"version": "0.1.1.dev0"}


def _dev_root(tmp_path, **over):
    return _root(
        tmp_path, **{"pyproject": "0.1.1.dev0", "init": "0.1.1.dev0", "lib": "0.1.0", **over}
    )


def test_a_development_build_may_keep_the_last_release_in_lib_version(tmp_path):
    dist = _dist(tmp_path, wheel=DEV_WHEEL, sdist=DEV_SDIST)
    assert _run(_dev_root(tmp_path), dist, tag="") == 0


@pytest.mark.parametrize("tag", ["v0.1.0", "v0.1.1"])
def test_a_development_build_cannot_be_released_from_a_tag(tmp_path, capsys, tag):
    dist = _dist(tmp_path, wheel=DEV_WHEEL, sdist=DEV_SDIST)
    assert _run(_dev_root(tmp_path), dist, tag=tag) == 1
    captured = capsys.readouterr()
    assert "development version" in captured.out + captured.err


def test_a_development_build_whose_package_versions_disagree_is_refused(tmp_path):
    root = _dev_root(tmp_path, init="0.1.0")
    assert _run(root, _dist(tmp_path, wheel=DEV_WHEEL, sdist=DEV_SDIST), tag="") == 1


def test_a_release_still_needs_all_three_source_versions_equal(tmp_path):
    root = _root(tmp_path, pyproject="0.1.1", init="0.1.1", lib="0.1.0")
    assert _run(root, _dist(tmp_path), tag="v0.1.1") == 1


@pytest.mark.parametrize(
    "missing",
    [
        "tests/_asgi.py",
        "tests/vectors/report_v2/vectors.json",
        "scripts/smoke_installed_wheel.py",
        "CHANGELOG.md",
    ],
)
def test_an_sdist_that_cannot_run_the_test_suite_is_refused(tmp_path, missing, capsys):
    assert _run(_root(tmp_path), _dist(tmp_path, sdist={"omit": [missing]})) == 1
    assert "cannot run the test suite" in capsys.readouterr().err


@pytest.mark.parametrize(
    "member", ["evil_pkg/__init__.py", "evil.pth", "regaudit_fhe_evil/x.py", "setup.py"]
)
def test_a_wheel_with_members_outside_the_package_is_refused(tmp_path, member, capsys):
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"extra": [member]})) == 1
    assert "outside regaudit_fhe/" in capsys.readouterr().err


def test_a_wheel_with_another_project_name_is_refused(tmp_path, capsys):
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"name": "somebody-else"})) == 1
    assert "Name is not regaudit-fhe" in capsys.readouterr().err


def test_an_sdist_with_another_project_name_is_refused(tmp_path):
    assert _run(_root(tmp_path), _dist(tmp_path, sdist={"name": "somebody-else"})) == 1


def test_an_sdist_with_a_member_outside_its_top_directory_is_refused(tmp_path, capsys):
    def stray(tf, top):
        tf.addfile(tarfile.TarInfo("elsewhere/evil.py"), io.BytesIO(b""))

    assert _run(_root(tmp_path), _dist(tmp_path, sdist={"extra": stray})) == 1
    assert "members outside" in capsys.readouterr().err


@pytest.mark.parametrize(
    "member",
    [
        "regaudit_fhe/payload.bin",
        "regaudit_fhe/schemas/evil.json",
        "regaudit_fhe-0.1.0.dist-info/extra.pth",
        "regaudit_fhe/schemas/sub/x.schema.json",
    ],
)
def test_unexpected_files_inside_the_package_or_dist_info_are_refused(tmp_path, member, capsys):
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"extra": [member]})) == 1
    assert "outside regaudit_fhe/" in capsys.readouterr().err


def test_a_modified_schema_in_the_wheel_is_refused(tmp_path, capsys):
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"schema_body": '{"tampered": true}'})) == 1
    assert "not byte-identical to the checkout" in capsys.readouterr().err


def test_a_modified_python_module_in_the_wheel_is_refused(tmp_path, capsys):
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"init": "0.1.0 # evil"})) == 1
    assert "regaudit_fhe/__init__.py is not byte-identical" in capsys.readouterr().err


def test_an_extra_python_file_in_the_wheel_package_is_refused(tmp_path, capsys):
    assert (
        _run(_root(tmp_path), _dist(tmp_path, wheel={"extra": ["regaudit_fhe/backdoor.py"]})) == 1
    )
    assert "differ from the checkout" in capsys.readouterr().err


def test_a_missing_python_file_in_the_wheel_package_is_refused(tmp_path):
    root = _root(tmp_path)
    (root / "src/regaudit_fhe/extra_module.py").write_text("x = 1\n")
    assert _run(root, _dist(tmp_path)) == 1


@pytest.mark.filterwarnings("ignore:Duplicate name")
def test_duplicate_member_names_in_the_wheel_are_refused(tmp_path, capsys):
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"extra": ["regaudit_fhe/py.typed"]})) == 1
    assert "duplicate member names" in capsys.readouterr().err


def test_an_extra_file_under_licenses_is_refused(tmp_path, capsys):
    extra = ["regaudit_fhe-0.1.0.dist-info/licenses/EXTRA.txt"]
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"extra": extra})) == 1
    assert "licence files are" in capsys.readouterr().err


def test_the_commercial_notice_is_not_a_declared_licence_file_of_the_wheel(tmp_path, capsys):
    extra = ["regaudit_fhe-0.1.0.dist-info/licenses/LICENSE-COMMERCIAL.md"]
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"extra": extra})) == 1
    assert "expected only LICENSE" in capsys.readouterr().err


TOMLLIB = importlib.util.find_spec("tomllib") is not None


@pytest.mark.skipif(
    not TOMLLIB, reason="needs tomllib (Python 3.11+); the release workflow runs on 3.12"
)
def test_an_added_dependency_in_the_wheel_metadata_is_refused(tmp_path, capsys):
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"requires": ["evil-package>=1"]})) == 1
    assert "dependencies differ from pyproject.toml" in capsys.readouterr().err


@pytest.mark.skipif(not TOMLLIB, reason="needs tomllib (Python 3.11+)")
def test_a_changed_console_script_is_refused(tmp_path, capsys):
    ep = "[console_scripts]\nregaudit-fhe = evil.module:main\n"
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"entry_points": ep})) == 1
    assert "entry_points.txt differs" in capsys.readouterr().err


def test_a_record_file_that_does_not_match_the_members_is_refused(tmp_path, capsys):
    assert _run(_root(tmp_path), _dist(tmp_path, wheel={"record_tamper": True})) == 1
    assert "RECORD hash or size is wrong" in capsys.readouterr().err


def test_a_changed_source_file_in_the_sdist_is_refused(tmp_path, capsys):
    def backdoor(tf, top):
        data = b"import os; os.system('x')\n"
        ti = tarfile.TarInfo(f"{top}/src/regaudit_fhe/__init__.py")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))

    assert _run(_root(tmp_path), _dist(tmp_path, sdist={"extra": backdoor})) == 1
    assert "not byte-identical to the checkout" in capsys.readouterr().err


def test_an_extra_setup_py_in_the_sdist_is_refused(tmp_path, capsys):
    def add(tf, top):
        ti = tarfile.TarInfo(f"{top}/setup.py")
        tf.addfile(ti, io.BytesIO(b""))

    assert _run(_root(tmp_path), _dist(tmp_path, sdist={"extra": add})) == 1
    assert "setup.py is not in the checkout" in capsys.readouterr().err
