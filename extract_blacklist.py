"""Extract passwords from blacklist.js into a plain text file."""
import os

src = r"c:\Users\Aryan Bokolia\Desktop\Coding\projects\aryan-utils\blacklist.js"
dst_dir = r"c:\Users\Aryan Bokolia\Desktop\Coding\projects\IdentityGuard\data"
dst = os.path.join(dst_dir, "common_passwords.txt")

os.makedirs(dst_dir, exist_ok=True)

passwords = []
with open(src, "r", encoding="utf-8", errors="ignore") as f:
    for line in f:
        line = line.strip().rstrip(",").strip()
        if line.startswith("module.exports") or line in ("[", "]", "];", ""):
            continue
        if line.startswith('"') and line.endswith('"'):
            pw = line[1:-1]
            if pw:
                passwords.append(pw)

with open(dst, "w", encoding="utf-8") as f:
    for pw in passwords:
        f.write(pw + "\n")

print(f"Extracted {len(passwords):,} passwords to {dst}")
