from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUN_ROOT = Path("C:/cth-run")
WORK_DIR = RUN_ROOT / "work" / "p" / "w"
STIX_DIR = RUN_ROOT / "stix"
SEED = 20261102
ATTACK_VERSION = "18.1"
MODEL_ID = "claude-sonnet-5-5"
CLI_VERSION = "2.1.316"
CLI = [str(RUN_ROOT / "tools" / "node_modules" / "@anthropic-ai" / "claude-code-win32-x64" / "claude.exe")]
RSIGMA = RUN_ROOT / "tools" / "rsigma" / "rsigma.exe"
