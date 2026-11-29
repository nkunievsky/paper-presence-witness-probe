"""Connect the stock local prover to a dispatched run and verify its two bundles."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

REPO = "nkunievsky/paper-presence-witness-probe"
WORKFLOW = REPO + "/.github/workflows/witness.yml"
APPROVED = "fa90aaa40cede809681a432a58d2bcb20462b9b7"
PROBE = Path(__file__).resolve().with_name("probe.py")


def download(run, name, directory, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = subprocess.run(["gh", "api", f"repos/{REPO}/actions/runs/{run}/artifacts",
                                 "--jq", ".artifacts[].name"], capture_output=True, text=True)
        result.check_returncode()
        if name in result.stdout.splitlines():
            subprocess.run(["gh", "run", "download", run, "-R", REPO, "-n", name,
                            "-D", directory], check=True)
            return
        state = subprocess.check_output(["gh", "run", "view", run, "-R", REPO,
                                         "--json", "status", "--jq", ".status"], text=True)
        if state.strip() == "completed":
            raise RuntimeError(f"Workflow finished without publishing {name}")
        time.sleep(8)
    raise TimeoutError(name)


def verify(directory, artifact, root, run, attempt):
    data = subprocess.check_output(["gh", "attestation", "verify", directory / (artifact + ".json"),
                    "--bundle", directory / (artifact + ".sigstore.json"),
                    "--custom-trusted-root", root, "--repo", REPO,
                    "--signer-workflow", WORKFLOW, "--signer-digest", APPROVED,
                    "--deny-self-hosted-runners", "--format", "json"])
    invocation = f"https://github.com/{REPO}/actions/runs/{run}/attempts/{attempt}"
    for entry in json.loads(data):
        cert = entry["verificationResult"]["signature"]["certificate"]
        if (cert["sourceRepositoryIdentifier"] == "1476262285"
                and cert["runInvocationURI"] == invocation):
            return
    raise ValueError("The verified signer certificate belongs to a different repository or invocation")


def connect(args, ready):
    if not re.fullmatch(r"https://[a-z0-9-]+\.trycloudflare\.com", ready["url"]):
        raise ValueError("Unexpected tunnel hostname")
    with closing(socket.socket()) as ephemeral:
        ephemeral.bind(("127.0.0.1", 0))
        port = ephemeral.getsockname()[1]
    transport = subprocess.Popen([args.cloudflared, "access", "tcp", "--hostname", ready["url"],
                                  "--url", f"127.0.0.1:{port}"])
    try:
        deadline = time.monotonic() + 75
        while time.monotonic() < deadline and transport.poll() is None:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    break
            except OSError:
                time.sleep(.25)
        cmd = [sys.executable, str(PROBE), "client", "--binary", args.binary,
               "--port", str(port), "--key", args.key, "--ready", args.output / "ready.json",
               "--expected", args.output / "expected.json"]
        while True:
            result = subprocess.run(cmd, stderr=subprocess.PIPE, text=True)
            if result.returncode == 0:
                return
            # The URL may be published before the first tunnel route or DNS record is ready.
            # Retry only failures before authentication and before starting the Rust prover.
            if time.monotonic() >= deadline or not any(s in result.stderr for s in
                    ("ConnectionResetError", "Connect call failed",
                     "handshake operation timed out", "0 bytes read on a total of 32 expected bytes")):
                sys.stderr.write(result.stderr)
                result.check_returncode()
            time.sleep(3)
    finally:
        transport.terminate()
        transport.wait(timeout=10)


def main(args):
    args.output.mkdir(parents=True, exist_ok=False)
    download(args.run, "ready-" + args.attempt, args.output, 1250)
    verify(args.output, "ready", args.root, args.run, args.attempt)
    ready = json.loads((args.output / "ready.json").read_bytes())
    if (ready["run_id"], ready["run_attempt"]) != (args.run, args.attempt):
        raise ValueError("Wrong dispatch or run attempt")
    started = time.monotonic()
    connect(args, ready)
    print(f"Client connection and MPC took {time.monotonic()-started:.1f}s", flush=True)
    download(args.run, "receipt-" + args.attempt, args.output, 130)
    verify(args.output, "receipt", args.root, args.run, args.attempt)
    subprocess.run([sys.executable, PROBE, "check", "--ready", args.output / "ready.json",
                    "--receipt", args.output / "receipt.json", "--expected",
                    args.output / "expected.json"], check=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run", required=True)
    p.add_argument("--attempt", default="1")
    p.add_argument("--key", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--binary", required=True)
    p.add_argument("--cloudflared", required=True)
    main(p.parse_args())
