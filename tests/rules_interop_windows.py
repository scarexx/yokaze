"""Compare a local policy with the reference Mihomo using MRS, YAML and text providers."""

import argparse
import http.client
import json
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlsplit

from smoke_windows import PROCESS_OPTIONS, ready_line, stop


def run(args, check=True):
    return subprocess.run(args, **PROCESS_OPTIONS, check=check, timeout=15)


def convert(reference, folder, name, behavior, rules):
    text = folder / f"{name}.list"
    text.write_text("\n".join(rules) + "\n", encoding="ascii")
    binary = folder / f"{name}.mrs"
    run([reference, "convert-ruleset", behavior, "text", text, binary])
    assert binary.read_bytes().startswith(bytes.fromhex("28b52ffd"))
    return binary


def decision(cli, profile, mappings, *arguments):
    result = run([cli, "explain-route", profile, *mappings, *arguments])
    return json.loads(result.stdout)


def reference_status(port, hostname, origin_port):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        client.request("GET", f"http://{hostname}:{origin_port}/bytes/1024")
        response = client.getresponse()
        return response.status
    except (http.client.RemoteDisconnected, ConnectionResetError):
        return 0
    finally:
        client.close()


def compare(reference, bin_dir, folder):
    cli = bin_dir / "yokaze-cli.exe"
    domains = convert(reference, folder, "domains", "domain", ["+.allowed.test", "exact.test"])
    nets = convert(reference, folder, "nets", "ipcidr", ["127.0.0.1/32", "2001:db8:20::/48"])
    yaml = folder / "classical.yaml"
    yaml.write_text("payload:\n  - 'DOMAIN,yaml-provider.test'\n", encoding="utf-8")
    text = folder / "classical.txt"
    text.write_text("# fixture\nDOMAIN,text-provider.test\n", encoding="utf-8")
    binary_mappings = ["--mrs", f"domains={domains}", "--mrs", f"nets={nets}"]
    other_mappings = ["--mrs", f"yaml-rules={yaml}", "--mrs", f"text-rules={text}"]
    mappings = binary_mappings + other_mappings

    with socket.create_server(("127.0.0.1", 0)) as reservation:
        port = reservation.getsockname()[1]
    profile = folder / "config.yaml"
    config = {
        "mixed-port": port, "bind-address": "127.0.0.1", "allow-lan": False, "mode": "rule",
        "log-level": "info", "tun": {"enable": False}, "dns": {"enable": False},
        "hosts": {
            "child.allowed.test": "127.0.0.1", "blocked.allowed.test": "127.0.0.1",
            "known-ip.test": "127.0.0.1", "exact.test": "127.0.0.1",
            "compound.test": "127.0.0.1",
            "yaml-provider.test": "127.0.0.1", "text-provider.test": "127.0.0.1",
        },
        "rule-providers": {
            "domains": {"type": "file", "behavior": "domain", "format": "mrs", "path": domains.name},
            "nets": {"type": "file", "behavior": "ipcidr", "format": "mrs", "path": nets.name},
            "yaml-rules": {"type": "file", "behavior": "classical", "format": "yaml", "path": yaml.name},
            "text-rules": {"type": "file", "behavior": "classical", "format": "text", "path": text.name},
        },
        "rules": ["DOMAIN,blocked.allowed.test,REJECT", "RULE-SET,domains,DIRECT",
                  "RULE-SET,yaml-rules,DIRECT", "RULE-SET,text-rules,DIRECT",
                  "RULE-SET,nets,REJECT,no-resolve", "MATCH,REJECT"],
    }
    examples = []
    with subprocess.Popen([bin_dir / "yokaze-cdn-lab.exe", "serve"], **PROCESS_OPTIONS) as origin:
        try:
            origin_port = urlsplit(ready_line(origin)).port
            compound = f"AND,((DOMAIN,compound.test),(NETWORK,tcp),(DST-PORT,{origin_port})),DIRECT"
            config["rules"].insert(2, compound)
            profile.write_text(json.dumps(config), encoding="utf-8")
            with subprocess.Popen([reference, "-d", folder, "-f", profile], **PROCESS_OPTIONS) as server:
                try:
                    deadline = time.monotonic() + 10
                    while True:
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                                break
                        except (ConnectionError, TimeoutError):
                            if time.monotonic() >= deadline or server.poll() is not None:
                                raise RuntimeError("reference listener unavailable")
                            time.sleep(0.1)
                    expected_log_fragments = []
                    for hostname, line, target, rule in [
                        ("blocked.allowed.test", 1, "REJECT", "Domain(blocked.allowed.test)"),
                        ("child.allowed.test", 2, "DIRECT", "RuleSet(domains)"),
                        ("exact.test", 2, "DIRECT", "RuleSet(domains)"),
                        ("127.0.0.1", 6, "REJECT", "RuleSet(nets)"),
                        ("known-ip.test", 6, "REJECT", "RuleSet(nets)"),
                        ("compound.test", 3, "DIRECT", None),
                        ("yaml-provider.test", 4, "DIRECT", "RuleSet(yaml-rules)"),
                        ("text-provider.test", 5, "DIRECT", "RuleSet(text-rules)"),
                        ("fallback.test", 7, "REJECT", "Match"),
                    ]:
                        if hostname == "127.0.0.1":
                            destination = ["--ip", hostname]
                        else:
                            destination = ["--host", hostname]
                            if hostname in config["hosts"]:
                                destination += ["--ip", config["hosts"][hostname]]
                        result = decision(cli, profile, mappings, *destination, "--network", "tcp",
                                          "--destination-port", str(origin_port))
                        assert (result["line"], result["target"]) == (line, target), result
                        actual = reference_status(port, hostname, origin_port)
                        assert (actual == 200) == (target == "DIRECT"), (hostname, actual)
                        print(f"{hostname}: Yokaze rule {line} {target}, Mihomo HTTP {actual or 'closed'}")
                        if rule is not None:
                            expected_log_fragments.append(f"{hostname}:{origin_port} match {rule} using {target}")
                        examples.append({"case": hostname, "rule_line": line, "target": target, "mihomo_http": actual})
                except Exception:
                    stop(server)
                    print(*server.communicate())
                    raise
                finally:
                    stop(server)
                log, errors = server.communicate()
                assert all(message in log for message in expected_log_fragments), (log, errors)
                assert any(f"compound.test:{origin_port} match" in row and "using DIRECT" in row
                           for row in log.splitlines()), log
        finally:
            stop(origin)

    result = decision(cli, profile, mappings, "--ip", "2001:db8:20::1")
    assert (result["line"], result["target"]) == (6, "REJECT"), result
    missing = run([cli, "explain-route", profile, "--host", "exact.test"], check=False)
    assert missing.returncode != 0 and "missing local .mrs provider" in missing.stderr, missing.stderr
    corrupt = run([cli, "explain-route", profile, "--host", "exact.test",
                   "--mrs", f"domains={nets}", "--mrs", f"nets={nets}", *other_mappings], check=False)
    assert corrupt.returncode != 0 and "behavior mismatch" in corrupt.stderr, corrupt.stderr

    config["rules"][5] = "RULE-SET,nets,REJECT"
    profile.write_text(json.dumps(config), encoding="utf-8")
    assert decision(cli, profile, mappings, "--host", "fallback.test") == {"result": "needs_ip", "line": 6}
    print("IPv6 prefixes, missing providers, behavior mismatch and no-resolve verified")
    return {"scope": "synthetic_loopback_mrs_yaml_and_text_rules", "cases": examples,
            "additional": ["ipv6_prefix", "missing_mrs", "mrs_behavior_mismatch", "no_resolve"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mihomo", required=True, type=Path)
    parser.add_argument("--bin-dir", type=Path, default=Path("target/debug"))
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    executable = args.mihomo.resolve()
    print(run([executable, "-v"]).stdout.splitlines()[0])
    with TemporaryDirectory(prefix="nexus-rule-interop-") as directory:
        result = compare(executable, args.bin_dir.resolve(), Path(directory))
    if args.report:
        args.report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
