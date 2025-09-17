from mitmproxy import http
import json
import pprint
import datetime
import os
import binascii

# --- Configuration ---
TEST_WALLET = "0xYourTestWalletAddress"  # change to your test address
LOG_FILE = "/tmp/mitm_eth_rpc.log"
MODIFY_SEND_TX = True  # set False to only log (no modification)
ONLY_LOCALHOST = True   # only intercept requests to 127.0.0.1:8545 when True
TARGET_URL_PREFIX = "http://127.0.0.1:8545"
# ----------------------

pp = pprint.PrettyPrinter(indent=2)

def safe_write_log(text: str):
    try:
        with open(LOG_FILE, "a") as f:
            f.write(text + "\n")
    except Exception:
        # don't crash mitmproxy if logging fails
        pass

def short_ts():
    return datetime.datetime.utcnow().isoformat() + "Z"

def try_decode_raw_tx(raw_hex: str):
    """
    Try to decode a raw transaction if rlp & eth_account are available.
    Falls back to returning main metadata (hex length, first/last bytes).
    """
    raw_hex = raw_hex[2:] if raw_hex.startswith("0x") else raw_hex
    info = {"raw_hex_len": len(raw_hex)//2}
    try:
        import rlp
        from eth_utils import to_checksum_address
        from eth_account._utils.legacy_transactions import Transaction as LegacyTransaction
        raw_bytes = binascii.unhexlify(raw_hex)
        decoded = rlp.decode(raw_bytes)
        # This is a bit heuristic — don't crash if unexpected format
        if len(decoded) >= 6:
            info.update({
                "nonce_hex": decoded[0].hex(),
                "gasPrice_hex": decoded[1].hex(),
                "gasLimit_hex": decoded[2].hex(),
                "to_hex": decoded[3].hex(),
                "value_hex": decoded[4].hex(),
                "data_hex_len": len(decoded[5]),
            })
        # Try eth_account (if installed) to parse
        try:
            from eth_account import Account
            tx_obj = Account._parse_transaction(raw_bytes)  # internal parse helper; may change by version
            # tx_obj may contain fields like nonce, gasPrice, to, value, v, r, s
            info["parsed"] = {k: v for k, v in tx_obj.items() if k in ("nonce", "gasPrice", "gas", "to", "value")}
        except Exception:
            # ignore parsing failure
            pass
    except Exception:
        # fallback: report prefix/suffix
        info.update({
            "prefix": raw_hex[:32],
            "suffix": raw_hex[-32:],
        })
    return info

def is_target_request(flow: http.HTTPFlow) -> bool:
    if ONLY_LOCALHOST:
        return flow.request.pretty_url.startswith(TARGET_URL_PREFIX)
    return True

def pretty_json(text: str):
    try:
        obj = json.loads(text)
        return json.dumps(obj, indent=2, sort_keys=True)
    except Exception:
        return text

def log_request_context(flow: http.HTTPFlow, data_obj=None):
    header_dict = {k: flow.request.headers.get_all(k) for k in flow.request.headers.keys()}
    ctx = {
        "ts": short_ts(),
        "client": {
            "address": getattr(flow.client_conn, "address", None),
            "peername": getattr(flow.client_conn, "peername", None),
        },
        "server": {
            "address": getattr(flow.server_conn, "address", None),
        },
        "method_line": flow.request.method + " " + flow.request.path,
        "url": flow.request.pretty_url,
        "http_headers": header_dict,
    }
    if data_obj is not None:
        ctx["jsonrpc"] = data_obj
    return ctx

def request(flow: http.HTTPFlow) -> None:
    if not is_target_request(flow):
        return

    # Read request body as text
    try:
        text = flow.request.get_text()
    except Exception:
        text = ""
    # Try parse JSON-RPC payload
    data = None
    try:
        data = json.loads(text) if text else None
    except Exception:
        data = None

    ctx = log_request_context(flow, data_obj=data)
    # Print/log summary
    print("=== JSON-RPC REQUEST ===")
    print(f"Time: {ctx['ts']}")
    client = ctx["client"]["address"] or ctx["client"]["peername"]
    if client:
        print(f"From: {client}")
    print(f"URL: {ctx['url']}")
    print(f"HTTP: {ctx['method_line']}")
    print("Headers:")
    pp.pprint(ctx["http_headers"])

    if data:
        # Pretty-print JSON-RPC
        print("JSON-RPC payload:")
        print(pretty_json(text))
        # Write structured log entry (compact)
        try:
            safe_write_log(json.dumps({"log_ts": ctx["ts"], "event": "request", "url": ctx["url"], "payload": data}))
        except Exception:
            pass

        # Log method-specific details
        method = data.get("method")
        params = data.get("params")
        print(f"RPC method: {method}")
        if params is not None:
            print("Params (first item if list):")
            pp.pprint(params[0] if isinstance(params, list) and params else params)

        # Example: intercept/modify eth_sendTransaction in test environment
        if method == "eth_sendTransaction" and isinstance(params, list) and params:
            tx = params[0]
            print("Detected eth_sendTransaction fields:")
            for k in ("from", "to", "nonce", "value", "gas", "gasPrice", "data", "chainId"):
                if k in tx:
                    print(f"  {k}: {tx.get(k)}")
            if MODIFY_SEND_TX and MODIFY_SEND_TX is True:
                # Only modify in test setups
                orig_to = tx.get("to")
                tx["to"] = TEST_WALLET
                flow.request.set_text(json.dumps(data))
                print(f"Modified 'to': {orig_to} -> {TEST_WALLET}")
                safe_write_log(json.dumps({"log_ts": ctx["ts"], "event": "modify", "method": method, "original_to": orig_to, "modified_to": TEST_WALLET}))
    else:
        # No valid JSON payload; log raw body length and sample
        body_sample = text[:512] if text else ""
        print("No JSON body parsed. Raw body sample (up to 512 chars):")
        print(body_sample)
        safe_write_log(json.dumps({"log_ts": short_ts(), "event": "raw_request", "url": ctx["url"], "body_sample": body_sample[:512]}))

def response(flow: http.HTTPFlow) -> None:
    """
    Log responses for requests we care about. Includes status, headers and body (if JSON).
    """
    if not is_target_request(flow):
        return

    try:
        resp_text = flow.response.get_text()
    except Exception:
        resp_text = ""

    entry = {
        "ts": short_ts(),
        "url": flow.request.pretty_url,
        "status_code": getattr(flow.response, "status_code", None),
        "headers": {k: flow.response.headers.get_all(k) for k in flow.response.headers.keys()},
    }

    # Try extract JSON result/error
    try:
        resp_json = json.loads(resp_text) if resp_text else None
        entry["json"] = resp_json
    except Exception:
        entry["body_sample"] = resp_text[:512]

    # Print to console
    print("=== JSON-RPC RESPONSE ===")
    print(f"Time: {entry['ts']}  URL: {entry['url']}")
    print(f"Status: {entry['status_code']}")
    print("Response headers:")
    pp.pprint(entry["headers"])
    if "json" in entry and entry["json"] is not None:
        print("Response JSON:")
        print(json.dumps(entry["json"], indent=2, sort_keys=True))
    else:
        print("Response body sample (up to 512 chars):")
        print(entry.get("body_sample", "")[:512])

    # Persist to log file
    try:
        safe_write_log(json.dumps({"log_ts": entry["ts"], "event": "response", "url": entry["url"], "status": entry["status_code"], "body": entry.get("json") or entry.get("body_sample")}))
    except Exception:
        pass

def tcp_message(flow):
    # placeholder if you want to inspect lower-level TCP events later
    pass

