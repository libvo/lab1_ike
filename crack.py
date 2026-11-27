import argparse
import hmac
import itertools
import string
import time

alphabets = {
    "a": string.ascii_letters + string.digits,
    "d": string.digits,
    "l": string.ascii_lowercase,
    "u": string.ascii_uppercase,
}

parser = argparse.ArgumentParser()
parser.add_argument("-f", required=True, help="fail s zadaniem")
parser.add_argument("-m", required=True, help="maska (a/d/l/u)")
args = parser.parse_args()

try:
    line = open(args.f).read().strip()
except OSError:
    print("oshibka: ne udalos otkrit fail")
    exit(1)

parts = line.split("*")
if len(parts) != 9:
    print("oshibka: neverniy format faila, nuzhno 9 poley cherez *")
    exit(1)

Ni = bytes.fromhex(parts[0])
Nr = bytes.fromhex(parts[1])
g_x = bytes.fromhex(parts[2])
g_y = bytes.fromhex(parts[3])
Ci = bytes.fromhex(parts[4])
Cr = bytes.fromhex(parts[5])
SAi = bytes.fromhex(parts[6])
IDr = bytes.fromhex(parts[7])
target = bytes.fromhex(parts[8])

if len(target) == 16:
    method = "md5"
elif len(target) == 20:
    method = "sha1"
else:
    print("oshibka: neizvestniy razmer hesha")
    exit(1)
print("algoritm heshirovaniya:", method)

masks = []
for c in args.m:
    if c not in alphabets:
        print("oshibka: neverniy simvol maski", c)
        exit(1)
    masks.append(alphabets[c])

total = 1
for a in masks:
    total *= len(a)
print("maska:", args.m, "| dlina parolya:", len(masks), "| vsego kombinaciy:", total)

msg = g_y + g_x + Cr + Ci + SAi + IDr

found = None
checked = 0
step = max(total // 100, 1)
start = time.time()

for combo in itertools.product(*masks):
    password = "".join(combo)
    checked += 1
    skeyid = hmac.new(password.encode(), Ni + Nr, method).digest()
    h = hmac.new(skeyid, msg, method).digest()
    if h == target:
        found = password
        break
    if checked % step == 0:
        print("perebrano: %d/%d (%.1f%%)" % (checked, total, checked / total * 100))

elapsed = time.time() - start

if found:
    print("[+] parol naiden:", found)
else:
    print("[-] parol ne naiden")
print("vremya: %.2f s" % elapsed)