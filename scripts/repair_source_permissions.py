#!/usr/bin/env python3
"""Repair source modes for a reviewed installation, without touching runtime state."""
import argparse
from pathlib import Path
from deployment import repair_source_permissions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).absolute().parents[1], help='Actual WGPanel controller directory')
    args = parser.parse_args()
    try:
        files, dirs = repair_source_permissions(args.root)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.exit(1, f'Source permission repair refused: {exc}\n')
    print(f'Source secured: {files} files, {dirs} directories. Runtime state untouched.')


if __name__ == '__main__':
    main()
