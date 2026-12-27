# Hash Checker

A small Python script that compares files with a list of known malware hashes.
It is a learning project, not a replacement for antivirus software.

## How it works

1. It calculates the SHA-256 hash (a fingerprint) of each file.
2. It looks for that hash in `known_hashes.txt`.
3. It reports any match. It never deletes, changes or runs files.

## Use

Needs Python 3.8 or newer. Nothing else to install.

Double-click `scanner.py`. A short message explains what happens next, then a
window opens where you choose a folder. Its subfolders are scanned too.
The result is shown in the command window, which stays open until you press Enter.
A warning window also opens if something is found.

In a terminal:

```
python scanner.py path/to/folder
python scanner.py --hash path/to/file
```

## Try it safely

1. Make a text file called `test.txt` and write anything in it.
2. Run `python scanner.py --hash test.txt` and copy the hash.
3. Add a line to `known_hashes.txt`: the hash, a space, then `My test file`.
4. Run `python scanner.py test.txt`. It should report a match.

## Limits

- It only finds exact copies. Changing one byte of a file changes its hash.
- The included list has only harmless test entries, no real malware hashes.
- No match does not mean that a file is safe.
