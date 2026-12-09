import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from qs import config, signing  # noqa: E402


@pytest.fixture
def local_env(tmp_path, monkeypatch):
    """Isolated registry + local ML-DSA key in a temp dir, forced local mode."""
    monkeypatch.setattr(config, "REGISTRY_PATH", tmp_path / "registry.db")
    monkeypatch.setattr(config, "LOCAL_KEY_PATH", tmp_path / "key.bin")
    monkeypatch.setattr(config, "KMS_KEY_VERSION", "")
    for fn in (signing._local_keypair, signing.mode):
        fn.cache_clear()
    yield tmp_path
    for fn in (signing._local_keypair, signing.mode):
        fn.cache_clear()
