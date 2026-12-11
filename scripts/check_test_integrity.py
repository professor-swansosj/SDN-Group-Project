"""
NetShield - Network Security Analyzer

Detect duplicate top-level test function definitions
before automated test execution.
"""

import ast

from collections import Counter
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parents[1]

TEST_DIR = ROOT_DIR / "tests"


def main() -> int:
    """Inspect test modules for duplicate definitions."""

    total_files = 0
    total_definitions = 0
    duplicate_count = 0

    for path in sorted(TEST_DIR.rglob("test_*.py")):

        total_files += 1

        source = path.read_text(encoding="utf-8")

        tree = ast.parse(
            source,
            filename=str(path),
        )

        functions = [
            node.name
            for node in tree.body
            if isinstance(
                node,
                (ast.FunctionDef, ast.AsyncFunctionDef),
            )
            and node.name.startswith("test_")
        ]

        total_definitions += len(functions)

        counts = Counter(functions)

        for name, count in counts.items():

            if count > 1:

                duplicate_count += count - 1

                print(
                    f"[DUPLICATE_TEST] "
                    f"{path.relative_to(ROOT_DIR)} "
                    f"| {name} | definitions={count}"
                )

    print(f"Test modules inspected: {total_files}")

    print(f"Test definitions inspected: {total_definitions}")

    print(f"Redundant definitions: {duplicate_count}")

    if total_files == 0 or total_definitions == 0:

        print("[TEST_INVENTORY_EMPTY]")

        return 1

    if duplicate_count:

        print("[TEST_INTEGRITY_FAILED]")

        return 1

    print("[TEST_INTEGRITY_OK]")

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
