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
output path. Requires the ``openssl`` CLI for certificate, CRL and timestamp
details.

This inspector reads v3 documents with an SEV-SNP report or a TDX quote, and
with either collateral layout: code/platform, or config/runtime/platform.
It is not a verifier. The output is a transformed, partially lossy view, not
the raw wire document. Keep the original input separately if it will be used
for verification.

The output contains: the hardware report decoded field by field; each
collateral entry decoded (certificates, CRLs, Intel PCS responses, Sigstore
bundles, RFC 3161 timestamps, configs and runtime manifests); the recomputed
REPORT_DATA, config and measurement comparisons; and ``_time_values``: every
date in the document, with where it sits and who signed it.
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
import urllib.parse
import urllib.request

DEFAULT_URL = "https://inference.tinfoil.sh/.well-known/tinfoil-attestation"
REPORT_DATA_ALGORITHM = "https://tinfoil.sh/report-data/v1"
SEV_SNP_FORMAT = "https://tinfoil.sh/format/sev-snp-report/v1"
TDX_FORMAT = "https://tinfoil.sh/format/tdx-quote/v1"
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
SNP_MEASUREMENT = slice(0x90, 0xC0)
SNP_HOST_DATA = slice(0xC0, 0xE0)

# TDX Quote v4 layout: a header, the TD report body, then the signature data.
TDX_HEADER_SIZE = 48
TD_REPORT_FIELDS = [
    ("tee_tcb_svn", 16),
    ("mrseam", 48),
    ("mrsignerseam", 48),
    ("seamattributes", 8),
    ("tdattributes", 8),
    ("xfam", 8),
    ("mrtd", 48),
    ("mrconfigid", 48),
    ("mrowner", 48),
    ("mrownerconfig", 48),
    ("rtmr0", 48),
    ("rtmr1", 48),
    ("rtmr2", 48),
    ("rtmr3", 48),
    ("reportdata", 64),
]
ECDSA_P256_SIZE = 64
QE_REPORT_SIZE = 384
CERTIFICATION_QE_REPORT = 6
CERTIFICATION_PCK_CHAIN = 5
# TDX MRCONFIGID is 48 bytes: the config's SHA-256, then zeros.
MRCONFIGID_PADDING = "00" * 16


def try_openssl(args: list[str], inp: bytes) -> str | None:
    r = subprocess.run(["openssl", *args], input=inp, capture_output=True)
    return r.stdout.decode(errors="replace") if r.returncode == 0 else None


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


def pem_certs(text: str) -> list[dict]:
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    return [cert_info(p.encode(), "PEM") for p in blocks]


def crl_info(der: bytes) -> dict | None:
    txt = try_openssl(["crl", "-inform", "DER", "-noout", "-text"], der)
    if txt is None:
        return None
    grab = lambda pat: (m.group(1).strip() if (m := re.search(pat, txt, re.M)) else None)
    revoked = re.findall(r"Serial Number:\s*([0-9A-Fa-f]+)\s*\n\s*Revocation Date:\s*([^\n]+)", txt)
    return {
        "issuer": grab(r"^\s*Issuer: (.+)$"),
        "last_update": grab(r"Last Update: (.+)"),
        "next_update": grab(r"Next Update: (.+)"),
        "crl_number": grab(r"CRL Number:\s*([0-9A-Fa-f]+)"),
        "revoked": [{"serial": s, "revocation_date": d} for s, d in revoked],
    }


def rfc3161_info(timestamp: bytes) -> dict:
    # The same bytes are tried as a full response and as a bare token.
    for form in ([], ["-token_in"]):
        txt = try_openssl(["ts", "-reply", "-in", "/dev/stdin", "-text", *form], timestamp)
        if txt and (time := re.search(r"^Time stamp:\s*(.+)$", txt, re.M)):
            grab = lambda pat: (m.group(1).strip() if (m := re.search(pat, txt, re.M)) else None)
            return {
                "time": time.group(1).strip(),
                "tsa": grab(r"^TSA:\s*(.+)$"),
                "policy_oid": grab(r"^Policy OID:\s*(.+)$"),
                "hash_algorithm": grab(r"^Hash Algorithm:\s*(.+)$"),
            }
    return {"error": "not a readable RFC 3161 timestamp"}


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
        "measurement_sha384": report[SNP_MEASUREMENT].hex(),
        "host_data": report[SNP_HOST_DATA].hex(),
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


def decode_tdx_quote(quote: bytes) -> dict:
    u16 = lambda o: int.from_bytes(quote[o : o + 2], "little")
    u32 = lambda o: int.from_bytes(quote[o : o + 4], "little")
    header = {
        "version": u16(0),
        "attestation_key_type": u16(2),
        "tee_type": hex(u32(4)),
        "qe_vendor_id": quote[12:28].hex(),
        "user_data": quote[28:48].hex(),
    }
    body = {}
    offset = TDX_HEADER_SIZE
    for name, size in TD_REPORT_FIELDS:
        body[name] = quote[offset : offset + size].hex()
        offset += size

    signature: dict = {"signature_data_length": u32(offset)}
    offset += 4
    signature["quote_signature"] = quote[offset : offset + ECDSA_P256_SIZE].hex()
    offset += ECDSA_P256_SIZE
    signature["attestation_public_key"] = quote[offset : offset + ECDSA_P256_SIZE].hex()
    offset += ECDSA_P256_SIZE
    signature["certification_data_type"] = u16(offset)
    offset += 6
    if signature["certification_data_type"] == CERTIFICATION_QE_REPORT:
        qe = quote[offset : offset + QE_REPORT_SIZE]
        signature["qe_report"] = {
            "cpusvn": qe[0:16].hex(),
            "miscselect": qe[16:20].hex(),
            "attributes": qe[48:64].hex(),
            "mrenclave": qe[64:96].hex(),
            "mrsigner": qe[128:160].hex(),
            "isvprodid": int.from_bytes(qe[256:258], "little"),
            "isvsvn": int.from_bytes(qe[258:260], "little"),
            "reportdata": qe[320:384].hex(),
        }
        offset += QE_REPORT_SIZE
        signature["qe_report_signature"] = quote[offset : offset + ECDSA_P256_SIZE].hex()
        offset += ECDSA_P256_SIZE
        auth_size = u16(offset)
        offset += 2
        signature["qe_auth_data"] = quote[offset : offset + auth_size].hex()
        offset += auth_size
        signature["pck_certification_data_type"] = u16(offset)
        chain_size = u32(offset + 2)
        offset += 6
        if signature["pck_certification_data_type"] == CERTIFICATION_PCK_CHAIN:
            chain = quote[offset : offset + chain_size].decode(errors="replace")
            signature["pck_cert_chain"] = pem_certs(chain)
    return {"size_bytes": len(quote), "header": header, "td_report_body": body, "signature_data": signature}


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
    data = entry["data"]
    decoded = {}
    b = data.get("sigstore_bundle")
    if b:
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
                    "kind": e.get("kindVersion"),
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
            "signer_public_key_hint": (vm.get("publicKey") or {}).get("hint"),
            "tlog_entries": tlog,
            "signature_rfc3161_timestamps": [
                rfc3161_info(base64.b64decode(t["signedTimestamp"]))
                for t in (vm.get("timestampVerificationData") or {}).get("rfc3161Timestamps") or []
            ],
        }
        freshness = (payload.get("predicate") or {}).get("freshness")
        if isinstance(freshness, dict) and freshness.get("rfc3161Timestamp"):
            decoded["predicate_rfc3161_timestamp"] = rfc3161_info(base64.b64decode(freshness["rfc3161Timestamp"]))
    for k in ("repo", "tag", "digest", "endorsement_ref"):
        if k in data:
            decoded[k] = data[k]
    if "issuer_certificate_der" in data:
        decoded["issuer_certificate"] = cert_info(base64.b64decode(data["issuer_certificate_der"]), "DER")
    for field, name in (("config_base64", "config"), ("manifest_base64", "manifest")):
        if field in data:
            raw = base64.b64decode(data[field])
            decoded[f"{name}_sha256"] = hashlib.sha256(raw).hexdigest()
            try:
                decoded[name] = json.loads(raw)
            except ValueError:
                decoded[name] = raw.decode(errors="replace")
    return decoded


def decode_pcs(responses: list[dict]) -> list[dict]:
    first = lambda v: str(v[0]) if isinstance(v, list) and v else v
    decoded = []
    for response in responses:
        body = base64.b64decode(response["body_base64"])
        headers = response.get("headers") or {}
        item = {"url": response["url"], "http_date": first(headers.get("Date")), "body_bytes": len(body)}
        for name, value in headers.items():
            if name.lower().endswith("issuer-chain"):
                item["issuer_chain"] = pem_certs(urllib.parse.unquote(str(first(value))))
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict) and "tcbInfo" in parsed:
            info = parsed["tcbInfo"]
            keys = ("id", "version", "issueDate", "nextUpdate", "fmspc", "tcbType", "tcbEvaluationDataNumber")
            item["tcb_info"] = {k: info.get(k) for k in keys}
            item["tcb_info"]["tcbLevels"] = [
                {"tcbDate": level.get("tcbDate"), "tcbStatus": level.get("tcbStatus")}
                for level in info.get("tcbLevels", [])
            ]
        elif isinstance(parsed, dict) and "enclaveIdentity" in parsed:
            identity = parsed["enclaveIdentity"]
            keys = ("id", "version", "issueDate", "nextUpdate", "tcbEvaluationDataNumber", "mrsigner", "isvprodid")
            item["qe_identity"] = {k: identity.get(k) for k in keys}
        elif (crl := crl_info(body)) is not None:
            item["crl"] = crl
        else:
            item["certificate"] = cert_info(body, "DER")
        decoded.append(item)
    return decoded


def time_values(report: dict, collateral: list[dict]) -> list[dict]:
    values = []
    for cert in report.get("signature_data", {}).get("pck_cert_chain", []):
        values.append(
            {
                "where": f"cpu_evidence quote, PCK chain certificate {cert.get('subject')}",
                "not_before": cert.get("notbefore"),
                "not_after": cert.get("notafter"),
                "signed_by": "Intel CA",
            }
        )
    for entry in collateral:
        d, where = entry["decoded"], f"collateral[{entry['id']}]"
        if "vcek" in d:
            for name, cert in [("VCEK", d["vcek"]), *[(c.get("subject"), c) for c in d["chain"]]]:
                values.append(
                    {
                        "where": f"{where} certificate {name}",
                        "not_before": cert.get("notbefore"),
                        "not_after": cert.get("notafter"),
                        "signed_by": "AMD CA",
                    }
                )
        if "last_update" in d:
            values.append(
                {
                    "where": f"{where} CRL",
                    "last_update": d["last_update"],
                    "next_update": d["next_update"],
                    "signed_by": "AMD CA",
                }
            )
        for response in d.get("responses", []):
            for key in ("tcb_info", "qe_identity"):
                if key in response:
                    values.append(
                        {
                            "where": f"{where} {key}",
                            "issue_date": response[key].get("issueDate"),
                            "next_update": response[key].get("nextUpdate"),
                            "signed_by": "Intel TCB signing key",
                        }
                    )
            if "crl" in response:
                values.append(
                    {
                        "where": f"{where} CRL {response['url']}",
                        "last_update": response["crl"]["last_update"],
                        "next_update": response["crl"]["next_update"],
                        "signed_by": "Intel CA",
                    }
                )
            if response.get("http_date"):
                values.append(
                    {
                        "where": f"{where} HTTP Date header of {response['url']}",
                        "time": response["http_date"],
                        "signed_by": "nobody (unsigned header)",
                    }
                )
        if d.get("signer_cert"):
            values.append(
                {
                    "where": f"{where} signing certificate",
                    "not_before": d["signer_cert"]["not_before"],
                    "not_after": d["signer_cert"]["not_after"],
                    "signed_by": "certificate issuer",
                }
            )
        if d.get("issuer_certificate"):
            values.append(
                {
                    "where": f"{where} issuer certificate",
                    "not_before": d["issuer_certificate"].get("notbefore"),
                    "not_after": d["issuer_certificate"].get("notafter"),
                    "signed_by": "registry root key",
                }
            )
        for log in d.get("tlog_entries", []):
            if log["integratedTime_utc"]:
                values.append(
                    {
                        "where": f"{where} Rekor integratedTime",
                        "time": log["integratedTime_utc"],
                        "signed_by": "Rekor log",
                    }
                )
        for stamp in d.get("signature_rfc3161_timestamps", []):
            values.append(
                {
                    "where": f"{where} RFC 3161 timestamp over the bundle signature",
                    "time": stamp.get("time"),
                    "signed_by": stamp.get("tsa"),
                }
            )
        if "predicate_rfc3161_timestamp" in d:
            stamp = d["predicate_rfc3161_timestamp"]
            values.append(
                {
                    "where": f"{where} RFC 3161 timestamp inside the signed statement (predicate.freshness)",
                    "time": stamp.get("time"),
                    "signed_by": stamp.get("tsa"),
                }
            )
    return values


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

    evidence_format = doc["cpu_evidence"]["format"]
    report = base64.b64decode(doc["cpu_evidence"]["report_base64"])
    if evidence_format == SEV_SNP_FORMAT:
        decoded_report = decode_report(report)
        report_measurement = decoded_report["measurement_sha384"]
        report_data = decoded_report["report_data"]
        config_field, config_value, config_padding = "host_data", decoded_report["host_data"], ""
        manifest_key = ("snp_launch", "measurement")
    elif evidence_format == TDX_FORMAT:
        decoded_report = decode_tdx_quote(report)
        body = decoded_report["td_report_body"]
        report_measurement = body["mrtd"]
        report_data = body["reportdata"]
        config_field, config_value, config_padding = "mrconfigid", body["mrconfigid"], MRCONFIGID_PADDING
        manifest_key = ("tdx_launch", "mrtd")
    else:
        sys.exit(f"unsupported cpu_evidence format {evidence_format!r}")

    crypto_material_bytes = base64.b64decode(doc["crypto_material"])
    device_evidence_bytes = base64.b64decode(doc["device_evidence"])
    crypto_material = json.loads(crypto_material_bytes)
    device_evidence = json.loads(device_evidence_bytes)
    crypto_material_hash = hashlib.sha256(crypto_material_bytes).digest()
    device_evidence_hash = hashlib.sha256(device_evidence_bytes).digest()
    recomputed_report_data = (
        hashlib.sha256(
            REPORT_DATA_ALGORITHM.encode()
            + bytes.fromhex(doc["challenge"]["nonce"])
            + crypto_material_hash
            + device_evidence_hash
        ).digest()
        + bytes(32)
    ).hex()

    collateral = []
    for c in doc["collateral"]:
        entry = {"id": c["id"], "role": c.get("role"), "format": c.get("format"), "subjects": c.get("subjects")}
        fmt = c.get("format") or ""
        if fmt.endswith("/amd-vcek/v1"):
            entry["decoded"] = {
                "vcek": cert_info(base64.b64decode(c["data"]["vcek_der_base64"]), "DER"),
                "chain": pem_certs(c["data"]["cert_chain_pem"]),
            }
        elif fmt.endswith("/amd-crl/v1"):
            entry["decoded"] = crl_info(base64.b64decode(c["data"]["crl_der_base64"])) or {}
        elif fmt.endswith("/intel-pcs/v1"):
            entry["decoded"] = {"responses": decode_pcs(c["data"]["responses"])}
        else:
            entry["decoded"] = decode_bundle(c)
            if c["id"] == "code" and evidence_format == SEV_SNP_FORMAT:
                entry["decoded"]["snp_measurement_matches_report"] = (
                    entry["decoded"]["predicate"].get("snp_measurement") == report_measurement
                )
        collateral.append(entry)

    by_id = {e["id"]: e["decoded"] for e in collateral}
    expected_measurement = expected_from = None
    if "runtime" in by_id:
        section, field = manifest_key
        expected_measurement = by_id["runtime"]["manifest"]["igvm"][section][field]
        expected_from = f"runtime manifest igvm.{section}.{field}"
    elif "code" in by_id and evidence_format == SEV_SNP_FORMAT:
        expected_measurement = by_id["code"]["predicate"].get("snp_measurement")
        expected_from = "code predicate snp_measurement"

    decoded = {
        "challenge": doc["challenge"],
        "cpu_evidence": {
            "format": evidence_format,
            "endorsed": doc["cpu_evidence"]["endorsed"],
            "endorsed_bindings_ok": {
                "crypto_material_sha256_matches": doc["cpu_evidence"]["endorsed"]["crypto_material_hash"]
                == crypto_material_hash.hex(),
                "device_evidence_sha256_matches": doc["cpu_evidence"]["endorsed"]["device_evidence_hash"]
                == device_evidence_hash.hex(),
            },
            "report": decoded_report,
        },
        "crypto_material": crypto_material,
        "device_evidence": device_evidence,
        "collateral_format": doc.get("collateral_format"),
        "collateral": collateral,
        "report_data_binding": {
            "inputs": ["report_data_algorithm", "challenge.nonce", "sha256(crypto_material)", "sha256(device_evidence)"],
            "recomputed": recomputed_report_data,
            "matches_challenge": recomputed_report_data == doc["challenge"]["report_data"],
            "matches_report": recomputed_report_data == report_data,
        },
        "measurement_match": {
            "report_measurement": report_measurement,
            "expected_measurement": expected_measurement,
            "expected_from": expected_from,
            "match": expected_measurement == report_measurement if expected_measurement else None,
        },
    }
    if "tinfoil-config" in by_id:
        config = by_id["tinfoil-config"]
        subject = config.get("subject") or [{}]
        config_digest = config.get("config_sha256") or subject[0].get("digest", {}).get("sha256")
        decoded["config_binding"] = {
            "config_sha256": config_digest,
            "report_field": config_field,
            "report_value": config_value,
            "match": config_value == config_digest + config_padding if config_digest else None,
        }
    decoded["_time_values"] = time_values(decoded_report, collateral)

    out = {
        "source": source,
        "fetched_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "decoded": decoded,
    }
    with open(args.output, "w") as f:
        json.dump(out, f, indent=2)
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
