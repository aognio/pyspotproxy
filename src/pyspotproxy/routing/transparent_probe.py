"""Internal helper executed as the routed user for transparent probes."""

import argparse
import json
import os

import requests

from ..proxy.checker import _is_valid_ipv4


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--uid", required=True, type=int)
    parser.add_argument("--expected-ip")
    args = parser.parse_args()
    if os.geteuid() != args.uid:
        print(json.dumps({"username": "", "uid": os.geteuid(), "success": False, "observed_ip": None, "expected_ip": args.expected_ip, "classification": "EFFECTIVE_UID_MISMATCH", "error": f"expected effective UID {args.uid}, got {os.geteuid()}"}))
        return 1
    try:
        session = requests.Session()
        session.trust_env = False
        response = session.get(args.url, timeout=10)
        response.raise_for_status()
        observed = response.text.strip()
        if not _is_valid_ipv4(observed):
            classification, success, error = "INVALID_EXIT_IP", False, "health endpoint did not return an IPv4 address"
        elif args.expected_ip and observed != args.expected_ip:
            classification, success, error = "LEAK_DETECTED", False, "transparent path exit IP differs from the Spot VM"
        else:
            classification, success, error = "READY", True, None
        print(json.dumps({"username": "", "uid": os.geteuid(), "success": success, "observed_ip": observed, "expected_ip": args.expected_ip, "classification": classification, "error": error}))
        return 0 if success else 1
    except requests.RequestException as exc:
        print(json.dumps({"username": "", "uid": os.geteuid(), "success": False, "observed_ip": None, "expected_ip": args.expected_ip, "classification": "TRANSPARENT_PATH_FAILED", "error": str(exc)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
