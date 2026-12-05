
"""Verify the integrity of a Sentinel JSONL audit log."""

import argparse
import hashlib
import hmac
import json
import sys
from pathlib import Path

from mybroker.audit import KEY_PATH, ZERO_HASH, _canonical


def verify(log_path: Path) -> bool:
    head_path = Path(str(log_path) + ".head")

    if not KEY_PATH.exists():
        print("INVALID: audit HMAC key is missing")
        return False

    if not head_path.exists():
        print("INVALID: anchored audit head is missing")
        return False

    try:
        key = KEY_PATH.read_bytes()

        if len(key) != 32:
            print("INVALID: audit HMAC key has an invalid length")
            return False

        head = json.loads(head_path.read_text(encoding="utf-8"))
        expected_head_seq = head["seq"]
        expected_head_hash = head["hash"]

        previous = ZERO_HASH
        expected_seq = 0

        with log_path.open(encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                if not line.strip():
                    print(f"INVALID: blank record at line {line_number}")
                    return False

                entry = json.loads(line)

                if entry.get("seq") != expected_seq:
                    print(f"INVALID: incorrect sequence at line {line_number}")
                    return False

                if entry.get("prev_hash") != previous:
                    print(f"INVALID: broken hash chain at line {line_number}")
                    return False

                stored_hash = entry.get("hash")
                unsigned = {
                    key_name: value
                    for key_name, value in entry.items()
                    if key_name != "hash"
                }

                calculated = hmac.new(
                    key,
                    _canonical(unsigned),
                    hashlib.sha256,
                ).hexdigest()

                if not isinstance(stored_hash, str) or not hmac.compare_digest(
                    stored_hash, calculated
                ):
                    print(f"INVALID: HMAC mismatch at line {line_number}")
                    return False

                previous = stored_hash
                expected_seq += 1

        actual_seq = expected_seq - 1

        if actual_seq != expected_head_seq:
            print("INVALID: audit log length does not match anchored head")
            return False

        if not hmac.compare_digest(previous, expected_head_hash):
            print("INVALID: final hash does not match anchored head")
            return False

        print(f"VALID: {expected_seq} audit records verified")
        return True

    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        print(f"INVALID: {error}")
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify Sentinel audit integrity")
    parser.add_argument("log", type=Path, help="Path to audit JSONL file")
    args = parser.parse_args()

    sys.exit(0 if verify(args.log) else 1)


if __name__ == "__main__":
    main()
