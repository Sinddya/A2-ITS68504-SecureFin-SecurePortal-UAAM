"""Run all unit tests.

Works with Spyder's Run button, Run cell / Run selection, and Terminal.
"""
import os
import sys
import unittest
from pathlib import Path


def find_project_dir():
    """Folder that contains app.py and tests/ (works even when __file__ is undefined)."""
    candidates = []
    try:
        candidates.append(Path(__file__).resolve().parent)
    except NameError:  # Spyder "Run cell" / "Run selection"
        pass
    candidates += [Path.cwd(), Path.cwd().parent]
    for folder in candidates:
        if (folder / "app.py").exists() and (folder / "tests").is_dir():
            return folder
    return None


PROJECT_DIR = find_project_dir()

if PROJECT_DIR is None:
    print("Could not find the project folder (the one containing app.py and tests/).")
    print("In Spyder, set the working directory to that folder (top-right folder box), then run again.")
else:
    os.chdir(PROJECT_DIR)
    sys.path.insert(0, str(PROJECT_DIR))
    suite = unittest.defaultTestLoader.discover(str(PROJECT_DIR / "tests"), pattern="test*.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.testsRun == 0:
        print("\nNo tests were found. Make sure tests/test_uaam.py exists.")
    elif result.wasSuccessful():
        print(f"\nAll {result.testsRun} tests passed.")
