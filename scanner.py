"""Check files against a list of known malware hashes.

Double-click this file and choose a folder to scan. The result is
shown in the command window. A warning window also opens if something is found.

Usage in a terminal:
    python scanner.py FOLDER_OR_FILE
    python scanner.py --hash FILE

The scanner only reads files. It never deletes, changes or runs them.
"""

import argparse
import ctypes
import hashlib
import sys
import time
from pathlib import Path

DEFAULT_LIST = Path(__file__).with_name("known_hashes.txt")
START_FOLDER = Path.home() / "Downloads"  # the folder picker opens here
MESSAGE_SECONDS = 10  # how long the welcome message stays


def sha256_of(path):
    """Return the SHA-256 fingerprint of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        # Read in 1 MB pieces so big files do not fill the memory.
        while chunk := file.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def load_hashes(path):
    """Read lines like 'hash  name' into a dictionary {hash: name}."""
    known = {}
    # utf-8-sig also handles files saved by Windows Notepad.
    lines = Path(path).read_text(encoding="utf-8-sig").splitlines()
    for number, line in enumerate(lines, start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        value, _, name = line.partition(" ")
        value = value.lower()
        if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            print(f"Skipping line {number} in the hash list: not a SHA-256 hash")
            continue
        known[value] = name.strip() or "unnamed"
    return known


def find_files(target):
    """Yield one file, or every file inside a folder."""
    if target.is_file():
        yield target
    else:
        for path in target.rglob("*"):
            if path.is_file() and not path.is_symlink():
                yield path


def scan(target, known):
    """Return (number of files checked, matches, files we could not read)."""
    checked, matches, errors = 0, [], []
    for path in find_files(target):
        try:
            file_hash = sha256_of(path)
        except OSError as error:
            errors.append((path, error))
            continue
        checked += 1
        if file_hash in known:
            matches.append((path, known[file_hash]))
    return checked, matches, errors


def show_window(title, text):
    """Show a warning window on Windows, or print the text elsewhere."""
    if sys.platform == "win32":
        # 0x30 = warning icon, 0x10000 = bring to front, 0x40000 = stay on top
        ctypes.windll.user32.MessageBoxW(None, text, title, 0x30 | 0x10000 | 0x40000)
    else:
        print(f"[{title}]\n{text}")


def key_pressed():
    """Return True if a key was pressed in the Windows command window."""
    if sys.platform != "win32":
        return False
    import msvcrt

    pressed = False
    while msvcrt.kbhit():  # also clears the key, so it is not used later
        msvcrt.getwch()
        pressed = True
    return pressed


def show_welcome():
    """Explain what happens next and count down. Any key skips the wait."""
    print("Hash Checker\n")
    print("A window will pop up where you can choose the folder you want to scan.")
    print("Press any key to open it now.\n")
    for seconds in range(MESSAGE_SECONDS, 0, -1):
        print(f"\rOpening in {seconds} seconds... ", end="", flush=True)
        for _ in range(10):
            if key_pressed():
                print("\n")
                return
            time.sleep(0.1)
    print("\n")


def choose_folder():
    """Open a folder picker. Return the chosen folder, or None if cancelled."""
    import tkinter
    from tkinter import filedialog

    root = tkinter.Tk()
    root.withdraw()  # hide the empty main window
    root.attributes("-topmost", True)
    chosen = filedialog.askdirectory(
        parent=root,
        title="Choose a folder to scan",
        initialdir=START_FOLDER,
        mustexist=True,
    )
    root.destroy()
    return Path(chosen) if chosen else None


def pick_and_scan():
    """Scan a chosen folder, print the result and warn if something is found."""
    known = load_hashes(DEFAULT_LIST) if DEFAULT_LIST.is_file() else {}
    if not known:
        show_window("Hash Checker", f"The hash list is missing or empty:\n{DEFAULT_LIST}")
        return 2

    show_welcome()
    folder = choose_folder()
    if folder is None:
        return 0

    print(f"Scanning {folder} ... please wait.")
    checked, matches, errors = scan(folder, known)

    summary = f"Checked {checked} files. Matches: {len(matches)}. Unreadable: {len(errors)}."
    print()
    for path, name in matches:
        print(f"MATCH: {path} ({name})")
    for path, error in errors:
        print(f"Could not read: {path} ({error.strerror})")
    print(summary)
    if not matches:
        print("No known malware found.")

    if matches:
        shown = [f"{name}\n{path}" for path, name in matches[:10]]
        if len(matches) > 10:
            shown.append(f"...and {len(matches) - 10} more, see the command window")
        show_window("Hash Checker: match found", "\n\n".join(shown + [summary]))
    input("\nPress Enter to close.")
    return 1 if matches else 0


def main():
    if len(sys.argv) == 1:
        return pick_and_scan()

    parser = argparse.ArgumentParser(description="Check files against known malware hashes.")
    parser.add_argument("target", type=Path, help="file or folder to check")
    parser.add_argument("--list", type=Path, default=DEFAULT_LIST, help="hash list to use")
    parser.add_argument("--hash", action="store_true", help="only print the hash of one file")
    args = parser.parse_args()

    if not args.target.exists():
        parser.error(f"not found: {args.target}")

    if args.hash:
        if not args.target.is_file():
            parser.error("--hash needs a file, not a folder")
        print(sha256_of(args.target))
        return 0

    if not args.list.is_file():
        parser.error(f"hash list not found: {args.list}")
    known = load_hashes(args.list)
    if not known:
        parser.error("the hash list is empty")

    checked, matches, errors = scan(args.target, known)

    for path, name in matches:
        print(f"MATCH: {path} ({name})")
    for path, error in errors:
        print(f"Could not read: {path} ({error.strerror})")
    print(f"Checked {checked} files. Matches: {len(matches)}. Unreadable: {len(errors)}.")
    return 1 if matches else 0


if __name__ == "__main__":
    sys.exit(main())
