"""Every Python test in the repository: tooling, fixture generators and protocol vectors.

python3 -m unittest discover -s tools/tests -t .
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Hand-built vectors shared with the Rust integration tests of the product crate.
PRODUCT_FIXTURES = ROOT / "crates" / "product" / "tests" / "fixtures"
