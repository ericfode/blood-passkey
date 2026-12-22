import re
import sys

NAMES = {
    "none-es256": "ES256",
    "packed-self-es256": "SELF_ES256",
    "none-es256-crossOrigin": "CROSS_ORIGIN",
    "none-es256-topOrigin": "TOP_ORIGIN",
    "none-es256-long-credential-id": "LONG_ID",
    "packed-rs256": "PACKED_RS256",
    "packed-eddsa": "PACKED_EDDSA",
    "packed-es384": "PACKED_ES384",
}


def values(block):
    return {k: v for k, v in re.findall(r"^(\w+) = h'([0-9a-f]*)'", block, re.M)}


text = open(sys.argv[1], encoding="utf-8").read()
print("namespace passkey.tests\n")
print("priv struct Vector {")
fields = ["register_challenge", "register_client_data", "attestation", "id", "challenge", "client_data", "authenticator_data", "signature"]
for f in fields:
    print(f"    priv {f}: str")
print("}")
for slug, name in NAMES.items():
    part = text.split("{#sctn-test-vectors-" + slug + "}")[1]
    blocks = re.findall(r"<xmp[^>]*>(.*?)</xmp>", part, re.S)[:2]
    reg, auth = map(values, blocks)
    row = [reg["challenge"], reg["clientDataJSON"], reg["attestationObject"], reg["credential_id"], auth["challenge"], auth["clientDataJSON"], auth["authenticatorData"], auth["signature"]]
    print(f"\npriv const {name}: Vector = Vector {{")
    for f, v in zip(fields, row):
        print(f'    {f}: "{v}"')
    print("}")
