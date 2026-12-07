import importlib.util
from pathlib import Path


def test_repository_contains_zero_leaked_secrets_or_personal_data():
    script_path = Path(__file__).resolve().parent.parent / "scripts" / "verify_clean_repo.py"
    spec = importlib.util.spec_from_file_location("verify_clean_repo", script_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    findings = mod.scan_repository(script_path.parent.parent)
    assert findings == [], f"Sanitization findings: {findings}"
