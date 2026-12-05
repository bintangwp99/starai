import os
import sys
import tempfile
from pathlib import Path

# Harus di-set sebelum modul starai di-import
os.environ["STARAI_AI"] = "0"
if not os.environ.get("STARAI_DB_URL"):
    os.environ["STARAI_DB_PATH"] = str(Path(tempfile.mkdtemp()) / "test.db")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
