import argparse
import hmac

DATA = {
    "Ci":  "e7efb785d6d70a87aed6d592f3441a55",
    "Ni":  "55eba8025a4de4cdd8dca07300bae6d75ba462eae63dc090dcaee66631f6e0ba",
    "g_x": "de40799e1a91ef9cbab071e3976dbbc67121f2b3df60675f6d20cc970be18c23"
           "f68c43631e9d77f255ce90b2ae57ad3f07110e3c47bb8c3e2d142134999cb41175"
           "cf9a8d176ef4351645e1f615b204c29c34d3a813fc4fa94498f33f664027ac1e7d"
           "96cadca141ad6e8968d83b86918ddbe66ec9329480e476c751e974e8f36f",
    "Cr":  "86f68e149cd35091f1dc098d3ad9abfe",
    "Nr":  "98ee50b00f35e1346dda8e8ae742a9f4b3dc1e5ec242237884c35a7574466168",
    "g_y": "0f96edb340645cc37ccd603632271cc393bcd1a749efa40daa0a2ca4afe98293"
           "a3a06658234bafdb91e2a525f62ceb44c8c9ab415ad9be334ac6978cb9457b7a0d"
           "a2ee75634541c43255bcbe3bae6d25401a7d430209f8736574611169305fe27ae1"
           "f78884f88564202159c521a59042a8272d63823d2f323a18e8f625a857ec",
    "SAi": "940f147229b7c3c7e21ae7ed9501d64f",
    "IDr": "2693642aaa74e173d46de3f3965ee1d3",
}


def compute_hash(password, method):
    Ni = bytes.fromhex(DATA["Ni"])
    Nr = bytes.fromhex(DATA["Nr"])
    g_x = bytes.fromhex(DATA["g_x"])
    g_y = bytes.fromhex(DATA["g_y"])
    Ci = bytes.fromhex(DATA["Ci"])
    Cr = bytes.fromhex(DATA["Cr"])
    SAi = bytes.fromhex(DATA["SAi"])
    IDr = bytes.fromhex(DATA["IDr"])

    skeyid = hmac.new(password.encode(), Ni + Nr, method).digest()
    msg = g_y + g_x + Cr + Ci + SAi + IDr
    return hmac.new(skeyid, msg, method).hexdigest()


parser = argparse.ArgumentParser()
parser.add_argument("-m", required=True, help="algoritm heshirovaniya (md5 ili sha1)")
parser.add_argument("-p", required=True, help="parol")
args = parser.parse_args()

if args.m not in ("md5", "sha1"):
    print("oshibka: algoritm dolzhen bit md5 ili sha1")
    exit(1)

h = compute_hash(args.p, args.m)

result = DATA["Ni"] + "*" + DATA["Nr"] + "*" + DATA["g_x"] + "*" + DATA["g_y"] + "*" \
    + DATA["Ci"] + "*" + DATA["Cr"] + "*" + DATA["SAi"] + "*" + DATA["IDr"] + "*" + h
print(result)