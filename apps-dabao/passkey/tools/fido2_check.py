#!/usr/bin/env python3
"""Register and log in against the Dabao passkey over USB HID (ticket 05).

Usage:
    python3 -m venv .venv && .venv/bin/pip install 'fido2>=2,<3'
    .venv/bin/python fido2_check.py                    # register, log in, check rk=true is refused
    .venv/bin/python fido2_check.py --save cred.json   # same, and keep the credential
    # power-cycle the board, then:
    .venv/bin/python fido2_check.py --load cred.json   # log in again with the saved credential

Touch the pad when the script asks. The board waits up to 30 s for a touch.
Builds with passkey/debug-auto-approve answer without waiting.
Unplug other security keys first: the script uses the first CTAP HID device it finds.
Exit codes: 0 all steps passed, 1 a step failed, 2 no usable device.
Written against python-fido2 2.2.1.
"""

import argparse
import hashlib
import json
import os
import sys
from collections.abc import Callable

from fido2 import cbor
from fido2.attestation import Attestation
from fido2.cose import ES256, CoseKey
from fido2.ctap import STATUS, CtapError
from fido2.ctap2 import Ctap2
from fido2.hid import CtapHidDevice
from fido2.webauthn import AuthenticatorData

RP_ID = "passkey-jail.test"
UP_FLAG = 0x01

results = []


def step(name: str, ok: bool, detail: str = "") -> bool:
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f": {detail}" if detail else ""))
    return ok


def touch_prompt(what: str) -> Callable[[STATUS], None]:
    print(f"  -> {what}: touch the pad now (the board waits up to 30 s).")
    shown = []

    def on_keepalive(status: STATUS) -> None:
        if status == STATUS.UPNEEDED and not shown:
            shown.append(True)
            print("  -> board says it is waiting for a touch")

    return on_keepalive


def client_data_hash() -> bytes:
    # A real browser hashes clientDataJSON. Random bytes are enough for the authenticator.
    return hashlib.sha256(os.urandom(32)).digest()


def check_auth_data(name: str, auth_data: AuthenticatorData) -> None:
    step(f"{name} rpIdHash", auth_data.rp_id_hash == hashlib.sha256(RP_ID.encode()).digest())
    step(f"{name} UP flag", bool(auth_data.flags & UP_FLAG), f"flags=0x{auth_data.flags:02x}")
    print(f"  signature counter: {auth_data.counter} (the passkey always reports 0)")


def register(ctap: Ctap2) -> tuple[bytes, CoseKey] | None:
    cdh = client_data_hash()
    try:
        att = ctap.make_credential(
            cdh,
            {"id": RP_ID, "name": "passkey-jail"},
            {"id": b"fido2-check-user", "name": "fido2-check"},
            [{"type": "public-key", "alg": ES256.ALGORITHM}],
            options={"rk": False},
            on_keepalive=touch_prompt("makeCredential"),
        )
    except CtapError as e:
        step("makeCredential (rk=false, ES256)", False, str(e))
        return None
    step("makeCredential (rk=false, ES256)", True, f"fmt={att.fmt}")
    cred = att.auth_data.credential_data
    if not step("attested credential data present", cred is not None):
        return None
    check_auth_data("makeCredential", att.auth_data)
    step("credential key is ES256", cred.public_key.get(3) == ES256.ALGORITHM)
    print(f"  credential ID ({len(cred.credential_id)} bytes): {cred.credential_id.hex()}")
    try:
        Attestation.for_type(att.fmt)().verify(att.att_stmt, att.auth_data, cdh)
        step("attestation signature", True)
    except Exception as e:  # fido2 raises several types here; any of them is a FAIL
        step("attestation signature", False, repr(e))
    return cred.credential_id, cred.public_key


def authenticate(ctap: Ctap2, cred_id: bytes, public_key: CoseKey) -> None:
    cdh = client_data_hash()
    try:
        resp = ctap.get_assertion(
            RP_ID,
            cdh,
            allow_list=[{"type": "public-key", "id": cred_id}],
            on_keepalive=touch_prompt("getAssertion"),
        )
    except CtapError as e:
        step("getAssertion (allowList)", False, str(e))
        return
    step("getAssertion (allowList)", True)
    returned = resp.credential.get("id") if resp.credential else cred_id  # may be omitted for 1 allowList entry
    step("assertion uses our credential", returned == cred_id)
    check_auth_data("getAssertion", resp.auth_data)
    try:
        resp.verify(cdh, public_key)
        step("assertion signature verifies", True)
    except Exception as e:  # cryptography's InvalidSignature, or a malformed key
        step("assertion signature verifies", False, repr(e))


def check_rk_rejected(ctap: Ctap2) -> None:
    name = "makeCredential rk=true rejected with 0x2B"
    try:
        ctap.make_credential(
            client_data_hash(),
            {"id": RP_ID, "name": "passkey-jail"},
            {"id": b"fido2-check-rk", "name": "fido2-check-rk"},
            [{"type": "public-key", "alg": ES256.ALGORITHM}],
            options={"rk": True},
        )
        step(name, False, "the board created a resident credential")
    except CtapError as e:
        step(name, e.code == CtapError.ERR.UNSUPPORTED_OPTION, str(e))


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = p.add_mutually_exclusive_group()
    g.add_argument("--save", metavar="PATH", help="write the new credential ID and public key to a JSON file")
    g.add_argument("--load", metavar="PATH", help="skip registration, log in with a credential from --save")
    args = p.parse_args()

    devices = list(CtapHidDevice.list_devices())
    if not devices:
        print("No CTAP HID device found. Is the board plugged in and running the passkey image?", file=sys.stderr)
        print("Check that it enumerates: ioreg -p IOUSB -l | grep -i -A3 baochip", file=sys.stderr)
        return 2
    for i, d in enumerate(devices):
        desc = d.descriptor
        print(f"device {i}: {desc.product_name} vid=0x{desc.vid:04x} pid=0x{desc.pid:04x} path={desc.path!r}")
    if len(devices) > 1:
        print("More than one device. Using device 0. Unplug the others if that is wrong.")
    try:
        ctap = Ctap2(devices[0])
    except ValueError as e:
        print(f"Device 0 does not speak CTAP2: {e}", file=sys.stderr)
        return 2

    info = ctap.info
    print("getInfo:")
    print(f"  versions:    {info.versions}")
    print(f"  aaguid:      {info.aaguid}")
    print(f"  options:     {dict(info.options)}")
    print(f"  algorithms:  {info.algorithms}")
    print(f"  max msg size {info.max_msg_size}")
    step("getInfo lists FIDO_2_0", "FIDO_2_0" in info.versions)

    if args.load:
        with open(args.load) as f:
            saved = json.load(f)
        if saved.get("rp_id") != RP_ID:
            print(f"{args.load} is for rp_id {saved.get('rp_id')!r}, expected {RP_ID!r}", file=sys.stderr)
            return 2
        cred_id = bytes.fromhex(saved["credential_id"])
        public_key = CoseKey.parse(cbor.decode(bytes.fromhex(saved["public_key_cose"])))
        print(f"loaded credential {cred_id.hex()[:16]}... from {args.load}")
        authenticate(ctap, cred_id, public_key)
    else:
        cred = register(ctap)
        if cred:
            cred_id, public_key = cred
            if args.save:
                with open(args.save, "w") as f:
                    json.dump(
                        {
                            "rp_id": RP_ID,
                            "credential_id": cred_id.hex(),
                            "public_key_cose": cbor.encode(public_key).hex(),
                        },
                        f,
                        indent=2,
                    )
                print(f"saved credential to {args.save}")
            authenticate(ctap, cred_id, public_key)
        check_rk_rejected(ctap)

    failed = results.count(False)
    print(f"\n{len(results) - failed}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
