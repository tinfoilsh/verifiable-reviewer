#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Fetch and decode a Tinfoil attestation document into a single inspectable JSON.

    uv run dev/decode_attestation.py [--input FILE] [--output FILE] [--url URL]

With no arguments, fetches a fresh attestation from the default endpoint
(https://inference.tinfoil.sh) with a random 32-byte nonce and writes
attestation-decoded.json next to this script in dev/. ``--input`` decodes a
previously saved document instead of fetching one. ``--output`` picks the
output path. Requires the ``openssl`` CLI for certificate/CRL details.

This inspector expects the older SEV-SNP v3 layout with code/platform collateral.
It is not a verifier or a general parser for current config-based v3 documents.
The output is a transformed, partially lossy view, not the raw wire document.
Keep the original input separately if it will be used for verification.

The output contains: the SEV-SNP report decoded field by field; decoded sigstore
bundles, AMD VCEK chain and CRL; freshness-witness timestamps; and
``_collateral_extractions``: dates lifted from the collateral entries.
The displayed comparisons do not verify any signatures.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import urllib.request

DEFAULT_URL = "https://inference.tinfoil.sh/.well-known/tinfoil-attestation"
POLICY_BITS = [
    ("smt", 16),
    ("reserved_1", 17),
    ("migrate_ma", 18),
    ("debug", 19),
    ("single_socket", 20),
    ("cxl_allow", 21),
    ("mem_aes256_xts", 22),
    ("rapl_dis", 23),
    ("ciphertext_hiding_dram", 24),
    ("page_swap_disable", 25),
]
PINFO_BITS = [
    ("smt_enabled", 0),
    ("tsme_enabled", 1),
    ("ecc_enabled", 2),
    ("rapl_disabled", 3),
    ("ciphertext_hiding_dram", 4),
    ("alias_check_complete", 5),
    ("iommu_write_safe", 6),
    ("tio_enabled", 7),
]


def openssl(args: list[str], inp: bytes) -> str:
    r = subprocess.run(["openssl", *args], input=inp, capture_output=True)
    if r.returncode != 0:
        return f"<openssl {' '.join(args)} failed: {r.stderr.decode(errors='replace').strip()}>"
    return r.stdout.decode()


def cert_info(der_or_pem: bytes, inform: str) -> dict:
    out = openssl(["x509", "-inform", inform, "-noout", "-subject", "-issuer", "-dates", "-serial"], der_or_pem)
    info = {}
    for line in out.strip().splitlines():
        k, _, v = line.partition("=")
        info[k.strip().lower().replace(" ", "_")] = v.strip()
    return info


def decode_report(report: bytes) -> dict:
    u32 = lambda o: int.from_bytes(report[o : o + 4], "little")
    u64 = lambda o: int.from_bytes(report[o : o + 8], "little")
    policy, pinfo = u64(0x08), u64(0x40)
    return {
        "size_bytes": len(report),
        "version": u32(0x00),
        "guest_svn": u32(0x04),
        "policy_raw": hex(policy),
        "policy": {
            **{n: bool((policy >> b) & 1) for n, b in POLICY_BITS},
            "abi_minor": policy & 0xFF,
            "abi_major": (policy >> 8) & 0xFF,
        },
        "family_id": report[0x10:0x20].hex(),
        "image_id": report[0x20:0x30].hex(),
        "vmpl": u32(0x30),
        "signature_algo": u32(0x34),
        "current_tcb": hex(u64(0x38)),
        "platform_info_raw": hex(pinfo),
        "platform_info": {n: bool((pinfo >> b) & 1) for n, b in PINFO_BITS},
        "signer_info": u32(0x48),
        "signer_signing_key": u32(0x48) & 7,
        "report_data": report[0x50:0x90].hex(),
        "report_data_first_half": report[0x50:0x70].hex(),
        "report_data_second_half": report[0x70:0x90].hex(),
        "measurement_sha384": report[0x90:0xC0].hex(),
        "host_data": report[0xC0:0xE0].hex(),
        "id_key_digest": report[0xE0:0x110].hex(),
        "author_key_digest": report[0x110:0x140].hex(),
        "report_id": report[0x140:0x160].hex(),
        "report_id_ma": report[0x160:0x180].hex(),
        "reported_tcb": hex(u64(0x180)),
        "chip_id": report[0x1A0:0x1E0].hex(),
        "committed_tcb": hex(u64(0x1E0)),
        "current_build": report[0x1E8],
        "current_minor": report[0x1E9],
        "current_major": report[0x1EA],
        "committed_build": report[0x1EC],
        "committed_minor": report[0x1ED],
        "committed_major": report[0x1EE],
        "launch_tcb": hex(u64(0x1F0)),
        "launch_mit_vector": hex(u64(0x1F8)),
        "current_mit_vector": hex(u64(0x200)),
        "signature": report[0x2A0:].hex(),
    }


def decode_sigstore_cert(cert_b64: str | None) -> dict | None:
    if not cert_b64:
        return None
    der = base64.b64decode(cert_b64)
    pem = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"
    txt = openssl(["x509", "-noout", "-text"], pem)
    san = re.search(r"Subject Alternative Name:\s*\n\s*(.+)", txt)
    nb = re.search(r"Not Before:\s*(.+)", txt)
    na = re.search(r"Not After :\s*(.+)", txt)
    return {
        "san": san.group(1).strip() if san else None,
        "not_before": nb.group(1).strip() if nb else None,
        "not_after": na.group(1).strip() if na else None,
    }


def decode_bundle(entry: dict) -> dict:
    b = entry["data"]["sigstore_bundle"]
    payload = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]))
    vm = b.get("verificationMaterial", {})
    cert = vm.get("certificate")
    cert_b64 = cert.get("rawBytes") if isinstance(cert, dict) else cert
    tlog = []
    for e in vm.get("tlogEntries", []):
        ts = e.get("integratedTime")
        ts_int = int(ts) if ts is not None else None
        tlog.append(
            {
                "logIndex": e.get("logIndex"),
                "integratedTime": ts_int,
                "integratedTime_utc": datetime.datetime.fromtimestamp(ts_int, datetime.timezone.utc).isoformat()
                if ts_int
                else None,
            }
        )
    decoded = {
        "dsse_predicate_type": payload.get("predicateType"),
        "subject": payload.get("subject"),
        "predicate": payload.get("predicate"),
        "signer_cert": decode_sigstore_cert(cert_b64),
        "tlog_entries": tlog,
    }
    for k in ("repo", "tag", "digest"):
        if k in entry["data"]:
            decoded[k] = entry["data"][k]
    return decoded


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", help="decode a saved attestation JSON instead of fetching")
    ap.add_argument(
        "--output", default=str(Path(__file__).with_name("attestation-decoded.json")), help="output path (default: next to this script)"
    )
    ap.add_argument("--url", default=DEFAULT_URL, help="attestation endpoint (default: %(default)s)")
    args = ap.parse_args()

    if args.input:
        doc = json.load(open(args.input))
        source = args.input
    else:
        url = f"{args.url}?nonce={secrets.token_hex(32)}"
        with urllib.request.urlopen(url, timeout=30) as resp:
            doc = json.load(resp)
        source = url

    if "cpu_evidence" not in doc:
        sys.exit(
            f"not a decodable attestation envelope (top-level keys: {list(doc)}). "
            "The endpoint without a nonce returns the raw v2 report only; this script wants the full document fetched with a nonce."
        )

    report = base64.b64decode(doc["cpu_evidence"]["report_base64"])
    crypto_material = json.loads(base64.b64decode(doc["crypto_material"]))
    device_evidence = json.loads(base64.b64decode(doc["device_evidence"]))

    collateral = []
    for c in doc["collateral"]:
        entry = {"id": c["id"], "role": c.get("role"), "format": c.get("format"), "subjects": c.get("subjects")}
        cid = c["id"]
        if cid == "cpu-endorsement":
            chain_pem = c["data"]["cert_chain_pem"]
            chain = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", chain_pem, re.S)
            entry["decoded"] = {
                "vcek": cert_info(base64.b64decode(c["data"]["vcek_der_base64"]), "DER"),
                "chain": [cert_info(p.encode(), "PEM") for p in chain],
            }
        elif cid == "cpu-crl":
            crl_der = base64.b64decode(c["data"]["crl_der_base64"])
            txt = openssl(["crl", "-inform", "DER", "-noout", "-text"], crl_der)
            grab = lambda pat: (m.group(1).strip() if (m := re.search(pat, txt, re.M)) else None)
            revoked = re.findall(r"Serial Number:\s*([0-9A-Fa-f]+)\s*\n\s*Revocation Date:\s*([^\n]+)", txt)
            entry["decoded"] = {
                "issuer": grab(r"^\s*Issuer: (.+)$"),
                "last_update": grab(r"Last Update: (.+)"),
                "next_update": grab(r"Next Update: (.+)"),
                "crl_number": grab(r"CRL Number:\s*([0-9A-Fa-f]+)"),
                "revoked": [{"serial": s, "revocation_date": d} for s, d in revoked],
            }
        else:
            entry["decoded"] = decode_bundle(c)
            if cid == "code":
                entry["decoded"]["snp_measurement_matches_report"] = (
                    entry["decoded"]["predicate"].get("snp_measurement") == report[0x90:0xC0].hex()
                )
        collateral.append(entry)

    report_measurement = report[0x90:0xC0].hex()
    code_pred = next(e for e in collateral if e["id"] == "code")["decoded"]["predicate"]

    out = {
        "source": source,
        "fetched_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "decoded": {
            "challenge": doc["challenge"],
            "cpu_evidence": {
                "format": doc["cpu_evidence"]["format"],
                "endorsed": doc["cpu_evidence"]["endorsed"],
                "endorsed_bindings_ok": {
                    "crypto_material_sha256_matches": doc["cpu_evidence"]["endorsed"]["crypto_material_hash"]
                    == hashlib.sha256(base64.b64decode(doc["crypto_material"])).hexdigest(),
                    "device_evidence_sha256_matches": doc["cpu_evidence"]["endorsed"]["device_evidence_hash"]
                    == hashlib.sha256(base64.b64decode(doc["device_evidence"])).hexdigest(),
                },
                "report": decode_report(report),
            },
            "crypto_material": crypto_material,
            "device_evidence": device_evidence,
            "collateral": collateral,
            "measurement_match": {
                "report_measurement": report_measurement,
                "endorsed_snp_measurement": code_pred.get("snp_measurement"),
                "match": code_pred.get("snp_measurement") == report_measurement,
            },
            "_collateral_extractions": {
                "vcek_not_after": next(c for c in collateral if c["id"] == "cpu-endorsement")["decoded"]["vcek"][
                    "notafter"
                ],
                "ask_not_after": next(c for c in collateral if c["id"] == "cpu-endorsement")["decoded"]["chain"][0][
                    "notafter"
                ],
                "ark_not_after": next(c for c in collateral if c["id"] == "cpu-endorsement")["decoded"]["chain"][1][
                    "notafter"
                ],
                "crl_next_update": next(c for c in collateral if c["id"] == "cpu-crl")["decoded"]["next_update"],
            },
        },
    }
    with open(args.output, "w") as f:
        json.dump(out, f, indent=2)
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
