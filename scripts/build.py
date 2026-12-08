"""Build static assets and optionally bootstrap the database during a one-time deployment."""
import os
import subprocess
import sys
from pathlib import Path
from shutil import copytree

root = Path(__file__).resolve().parents[1]

# Apply idempotent database migrations on every deployment when PostgreSQL is configured.
if os.environ.get("DATABASE_URL"):
    subprocess.run(
        [sys.executable, "-m", "app.migrate"],
        cwd=root,
        check=True,
    )

# Target exactly one Git commit for a credential reset.
reset_commit = os.environ.get("SUPPORTDESK_RESET_COMMIT")
if reset_commit and reset_commit == os.environ.get("VERCEL_GIT_COMMIT_SHA"):
    subprocess.run([sys.executable, "-m", "app.seed"], cwd=root, check=True,
                   env={**os.environ, "SUPPORTDESK_RESET_EXISTING_PASSWORDS": "true"})

copytree(root / "app/static", root / "public/static", dirs_exist_ok=True)
