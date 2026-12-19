"""Diagnostic only. Compare Linux AMD64 Blockbook backend bytes and automatic startup."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

if not __debug__:
    raise SystemExit("Run without Python optimization")

# The Debian packages remove sections after the Guix integrity check.
INSTALLED = {
    "syscoind": "5bfae4096d9b6fe50471eb6c77819243003e204ddb3e5cc239cb0935bc5367be",
    "syscoin-cli": "b76b6f79af1a6aacf379bcfff844aea76778ed0ef568f0f2df65bab407867515",
    "sysgeth": "4bd811fd05e4c43e0b68caeed3b5481fdc5e0f916dab8df2906f28001a758d94",
}
PROFILES = {
    "syscoin": ("main", 57, 28545,
                "0000022642db0346b6e01c2a397471f4f12e65d4f4251ec96c1f85367a61a7ab",
                "0x2112327cad6deec6ada8bd7e5d33d263b57742a8495f3b641faa326b55b1c666",
                "f24f8c24e8234ca96de0abac2efd13de190e111d466acde1d3a51e5cb76c7227"),
    "syscoin_testnet": ("test", 5700, 18545,
                        "0000066e1a6b9cfeac8295dce0cc8d9170690a74bc4878cf8a0b412554f5c222",
                        "0x5fb22cd4425cea75d2ddaf5fbafb247bb682f407575c599d954b811214c3617c",
                        "b0d7b8512d67c3b11fb66da3f200244d292d52d381a461ece6d7c209105e95c8"),
}


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def configuration(coin):
    # The values come from the two pinned public Blockbook profiles. Require
    # byte-for-byte agreement with the actual generated backend configs.
    chain, _, _, _, _, expected = PROFILES[coin]
    data = json.loads(Path(coin + ".json").read_text())
    ports, ipc = data["ports"], data["ipc"]
    params = data["backend"]["additional_params"]
    stock = "\n".join([
        "daemon=1", "server=1", "testnet=1" if chain == "test" else "",
        "nolisten=1", "txindex=1", "disablewallet=1", "",
        "rpcuser=" + ipc["rpc_user"], "rpcpassword=" + ipc["rpc_pass"],
        f"zmqpubhashtx=tcp://127.0.0.1:{ports['backend_message_queue']}",
        f"zmqpubhashblock=tcp://127.0.0.1:{ports['backend_message_queue']}",
        "# SYSCOIN: leave zmqpubnevm unset so syscoind uses its main/test default",
        "# (tcp://127.0.0.1:1111) and starts managed sysgeth with state bootstrap.",
        "", "rpcworkqueue=1100", "maxmempool=3000", "dbcache=1000", "",
        f"[{chain}]", f"rpcport={ports['backend_rpc']}", "# generated from additional_params",
        "deprecatedrpc=" + params["deprecatedrpc"], "",
        *("gethcommandline=" + arg for arg in params["gethcommandline"]), "",
    ])
    assert hashlib.sha256(stock.encode()).hexdigest() == expected
    return stock


def wait_for(fn, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(0.2)
    raise TimeoutError(fn.__name__)


def eth(port, method, *args):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=args))
        conn.request("POST", "/", body, {"Content-Type": "application/json"})
        reply = conn.getresponse()
        assert reply.status == 200
        return json.loads(reply.read(65536))["result"]
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def identify(executable, pid, parent):
    proc = Path("/proc") / str(pid)
    assert os.path.samefile(proc / "exe", executable)
    assert digest(proc / "exe") == INSTALLED[executable.name]
    assert int(re.search(r"(?m)^PPid:\s*(\d+)", (proc / "status").read_text())[1]) == parent
    return (proc / "cmdline").read_bytes().rstrip(b"\0").decode().split("\0")


def exercise(coin):
    # PID 1 adopts the daemon fork. Never run this against a connected network.
    assert os.getpid() == 1 and os.geteuid() != 0 and sys.platform == "linux"
    assert os.uname().machine == "x86_64"
    links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"], timeout=5))
    up = [i for i in links if "UP" in i["flags"]]
    assert len(up) == 1 and up[0]["ifname"] == "lo" and "LOOPBACK" in up[0]["flags"]
    assert not Path("/proc/net/route").read_text().splitlines()[1:]
    assert all(r.split()[-1] == "lo" for r in Path("/proc/net/ipv6_route").read_text().splitlines())
    bundle = Path("backend").resolve(strict=True)
    assert os.statvfs(bundle).f_flag & os.ST_RDONLY
    for name, expected in INSTALLED.items():
        assert digest(bundle / name) == expected
    network, chain_id, port, genesis, evm_genesis, cfg_hash = PROFILES[coin]
    out = Path(coin).absolute()
    out.mkdir(mode=0o700)
    env = dict(HOME=str(out), TMPDIR=str(out), LANG="C", PATH="/usr/bin:/bin", GOMAXPROCS="2")
    data, pidfile, config = out / "state", out / "core.pid", out / "test.conf"
    data.mkdir()
    settings = out / "offline.toml"
    settings.write_text('[Node.P2P]\nNoDiscovery = true\nNoDial = true\nListenAddr = ""\n')
    offline = ["--config=" + str(settings), "--syscoin.statebootstrap.disable", "--nodiscover",
               "--netrestrict=127.0.0.0/8", "--nat=none", "--maxpeers=0", "--authrpc.addr=127.0.0.1",
               "--authrpc.port=0", "--ipcdisable", "--cache=32"]
    config.write_text(configuration(coin) + "\n" + "".join("gethcommandline=" + a + "\n" for a in offline))
    base = ["-conf=" + str(config), "-datadir=" + str(data)]
    core = [str(bundle / "syscoind"), *base, "-pid=" + str(pidfile), "-printtoconsole=0",
            "-networkactive=0", "-dnsseed=0", "-fixedseeds=0", "-discover=0", "-listen=0",
            "-listenonion=0", "-dns=0", "-upnp=0", "-natpmp=0", "-gethstartuptimeout=40",
            "-par=1", "-rpcthreads=2", "-dbcache=64"]

    def rpc(method):
        result = subprocess.run([bundle / "syscoin-cli", *base, "-rpcclienttimeout=3", method],
                                cwd=out, env=env, capture_output=True, timeout=6)
        if result.returncode == 0:
            return json.loads(result.stdout)
        return None

    for phase in ("create", "reopen"):
        assert not pidfile.exists() and eth(port, "eth_chainId") is None
        log = out / (phase + ".log")
        args = [*core, "-debuglogfile=" + str(log)]
        started = time.monotonic()
        subprocess.run(args, cwd=out, env=env, capture_output=True, check=True, timeout=45)
        pid = wait_for(lambda: int(pidfile.read_text().strip() or "0") if pidfile.is_file() else 0, 15)
        assert pid > 1 and identify(bundle / "syscoind", pid, 1) == args
        try:
            tip = wait_for(lambda: rpc("getblockchaininfo"))
            net = rpc("getnetworkinfo")
            assert net["version"] == 60000 and not net["networkactive"] and net["connections"] == 0
            assert tip["chain"] == network and tip["blocks"] == tip["headers"] == 0
            assert tip["bestblockhash"] == genesis
            assert int(wait_for(lambda: eth(port, "eth_chainId")), 16) == chain_id
            block = eth(port, "eth_getBlockByNumber", "latest", False)
            assert block["hash"] == evm_genesis and int(block["number"], 16) == 0
            assert int(eth(port, "net_peerCount"), 16) == 0
            lines = log.read_text(errors="replace")
            child, = map(int, re.findall(r"Geth Started with pid (\d+)", lines))
            argv = identify(bundle / "sysgeth", child, pid)
            assert "--syscoin.statebootstrap.disable" in argv and "--maxpeers=0" in argv
            assert argv[argv.index("--http.port") + 1] == str(port)
            assert ("--tanenbaum" if network == "test" else "--syscoin") in argv
            assert "NEVM connection 1" in lines and "Geth nHeightFromGeth 0 nHeightLocalGeth 0" in lines
            elapsed = round(time.monotonic() - started, 3)
        finally:
            os.kill(pid, signal.SIGTERM)
        def reaped():
            observed, status = os.waitpid(pid, os.WNOHANG)
            return (observed, status) if observed == pid else None

        _, status = wait_for(reaped, 50)
        assert os.waitstatus_to_exitcode(status) == 0
        lines = log.read_text(errors="replace")
        assert not pidfile.exists() and "Shutdown: done" in lines and "Forcing owned sysgeth" not in lines
        assert re.findall(r"Sysgeth pid (\d+) exited with code (\d+)", lines) == [(str(child), "0")]
        assert all(not Path("/proc", str(p)).exists() for p in (pid, child))
        assert eth(port, "eth_chainId") is None
        print(json.dumps(dict(profile=coin, config=cfg_hash, phase=phase, chain_id=chain_id,
                              genesis=genesis, nevm=evm_genesis, port=port, ready_s=elapsed,
                              core=pid, engine=child, core_exit=0, child_exit=0)), flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    exercise(sys.argv[1])
