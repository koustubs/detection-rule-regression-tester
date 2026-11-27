import shutil
from pathlib import Path

import pytest

from p19sre.cli import main
from p19sre.contract import freeze, load_contract
from p19sre.jsonio import read

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "experiments" / "contract.v1.json"


@pytest.fixture(scope="session")
def bounds():
    return read(ROOT / "experiments" / "bounds.json", 65536)


@pytest.fixture(scope="session")
def ctx():
    return load_contract(CONTRACT)


@pytest.fixture(scope="session")
def campaign(tmp_path_factory):
    base = tmp_path_factory.mktemp("campaign")
    codes = {
        "principal": main(["run", "--contract", str(CONTRACT), "--out", str(base / "principal")]),
    }
    codes["recheck"] = main(["recheck", "--from", str(base / "principal"), "--out", str(base / "recheck")])
    for d in ("false-negative", "false-positive"):
        codes[d] = main(["reduce", "--run", str(base / "principal"), "--direction", d, "--out", str(base / f"reduced-{d}")])
    return {"dir": base, "codes": codes}


@pytest.fixture
def contract_copy(tmp_path):
    for part in ("fixtures", "experiments"):
        shutil.copytree(ROOT / part, tmp_path / part)
    path = tmp_path / "experiments" / "contract.v1.json"

    def refreeze():
        freeze(path)
        return path

    return path, refreeze
