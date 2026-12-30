
# SYMPACT - Service client (also a terminal agent)
#
#   python -m analyzer.service.client status
#   python -m analyzer.service.client pending
#   python -m analyzer.service.client approve <id>     (asks for the code)
#   python -m analyzer.service.client deny <id>
#   python -m analyzer.service.client prompts          (HID shield questions)
#   python -m analyzer.service.client incidents

import sys

USAGE = ("Usage: status | pending | approve <id> | deny <id> | prompts | "
         "incidents")


def request(message, **kwargs):
    if sys.platform.startswith("win"):
        from analyzer.service.ipc_windows import request as send
    else:
        from analyzer.service.ipc_unix import request as send
    return send(message, **kwargs)


def print_pending(items):
    if not items:
        print("No devices waiting for approval.")
    for item in items:
        d = item["device"]
        print(f"\n[{item['id']}] {d['vendor_id']}:{d['product_id']} "
              f"{d.get('product') or ''}")
        print(f"  serial={d.get('serial')} port={d.get('port_path')} "
              f"interfaces={d.get('interface_classes')}")
        print(f"  identity={item['identity_status']} "
              f"crypto={item['crypto_status']} "
              f"risk={item['risk']['score']}/100")
        for line in item["reasons"] + item["warnings"]:
            print(f"  ! {line}")
        print(f"  code to type: {item['code']}   "
              f"(expires in {item['expires_in']} s)")


def prompt_text(prompt):
    """What the user has to do to answer one HID shield question."""
    d = prompt["device"]
    name = f"{d['vendor_id']}:{d['product_id']} {d.get('product') or ''}"
    if prompt["kind"] == "gate":
        code = prompt["code"] or "(approvers only)"
        action = (f"New keyboard {name}: type {code} on it, or press "
                  f"{prompt['confirm_key']} on a trusted keyboard")
    else:
        action = (f"Keyboard {name} is paused by rule {prompt['rule']}: press "
                  f"{prompt['confirm_key']} on a trusted keyboard to continue")
    return (f"{action} (port {d.get('port_path')}, "
            f"{prompt['expires_in']} s left)")


def main(argv):
    if len(argv) < 2:
        print(USAGE)
        return 2
    command = argv[1]
    if command == "status":
        print(request({"op": "status"}))
    elif command == "pending":
        print_pending(request({"op": "pending"}).get("pending", []))
    elif command == "prompts":
        prompts = request({"op": "pending"}).get("shield_prompts", [])
        print("\n".join(map(prompt_text, prompts)) or "Nothing to confirm.")
    elif command == "incidents":
        from analyzer.shield.incidents import print_incidents
        reply = request({"op": "incidents"})
        if not reply["ok"]:
            print(reply["error"])
            return 1
        print_incidents(reply["incidents"])
    elif command in ("approve", "deny") and len(argv) == 3:
        message = {"op": "decide", "id": argv[2],
                   "decision": "allow" if command == "approve" else "deny"}
        if command == "approve":
            message["code"] = input("Type the 6-digit code: ").strip()
        print(request(message))
    else:
        print(USAGE)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
