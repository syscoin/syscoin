"""Isolated packaged Core/Sysgeth startup and same-datadir restart control."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time
from contextlib import contextmanager, ExitStack

if not __debug__:
    raise SystemExit('Run this check without Python optimization')
assert sys.platform == 'linux' and os.uname().machine == 'x86_64' and os.geteuid() != 0
assert len(sys.argv) == 4
bundle = Path(sys.argv[1]).resolve(strict=True)
assert os.statvfs(bundle).f_flag & os.ST_RDONLY
out = Path(sys.argv[2]).absolute()
out.mkdir(mode=0o700, parents=False, exist_ok=False)
os.umask(0o077)
host = '127.0.0.1'
expected = {
    'syscoind': '21bc2d7fde2f5ab1e6bb6495ee539f1ba365add994e86c7fdb8195883020e3f7',
    'sysgeth': '55e315dd489da3ea8a492a36ca06d492c311c59a9f07fe0665ad2f699d00406b',
    'syscoin-cli': 'de085f2bebc95000d4e0d4a36c9f35545d23f1b6c0e89a19347dd8a65c8e44e0',
}
exe = {k: bundle / 'bin' / k for k in expected}
env = dict(HOME=str(out / 'home'), TMPDIR=str(out / 'tmp'), LANG='C',
           PATH='/usr/bin:/bin', GOMAXPROCS='2', LD_LIBRARY_PATH=str(bundle / 'lib'))
(out / 'home').mkdir()
(out / 'tmp').mkdir()
start = time.monotonic()

def record(kind, **fields):
    obj = dict(kind=kind, elapsed=round(time.monotonic() - start, 3), **fields)
    line = json.dumps(obj, sort_keys=True)
    print(line, flush=True)

def verify_binaries(label):
    actual = {k: hashlib.sha256(v.read_bytes()).hexdigest() for k, v in exe.items()}
    assert actual == expected, actual
    record(label, sha256=actual)

def isolated():
    # No fallback to a normally connected host when namespace creation fails.
    # Linux may create inactive tunnel devices. Inspect flags in this network
    # namespace, since the inherited sysfs mount may describe the host.
    links = json.loads(subprocess.run(['ip', '-j', 'link', 'show'], check=True,
                                     capture_output=True, timeout=5).stdout)
    up = [link for link in links if 'UP' in link['flags']]
    assert len(up) == 1 and up[0]['ifname'] == 'lo' and 'LOOPBACK' in up[0]['flags']
    assert all(line.split()[0] == 'lo' for line in Path('/proc/net/route').read_text().splitlines()[1:])
    for source in ('ipv6_route', 'if_inet6'):
        assert all(line.split()[-1] == 'lo' for line in Path('/proc/net', source).read_text().splitlines())
    with socket.socket() as s:
        s.bind((host, 0))
        s.listen()
        with socket.create_connection(s.getsockname(), timeout=2):
            pass
    record('isolated', up=['lo'], inactive=len(links)-1, non_loopback_routes=0,
           uid=os.geteuid(), native=os.uname().machine)


def ports():
    # Reserve all four simultaneously so no two listeners are assigned the same port.
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(4)]
        for listener in sockets:
            listener.bind((host, 0))
        return [listener.getsockname()[1] for listener in sockets]

def wait(process, predicate, label, seconds=90):
    until = time.monotonic() + seconds
    record('waiting', label=label)
    while time.monotonic() < until:
        if process.poll() is not None:
            raise RuntimeError((label, 'unexpected exit', process.returncode))
        try:
            last = predicate()
            if last:
                return last
        except (OSError, http.client.HTTPException, subprocess.CalledProcessError):
            pass
        time.sleep(0.08)
    record('timeout', label=label)
    raise TimeoutError(label)

def launch_progress(pid):
    # Distinguish a launch stopped after opening the log from a child already
    # waiting for attachment. Never emit raw file names or the proc records.
    proc = Path('/proc', str(pid))
    try:
        children = any(p.read_text().strip() for p in proc.glob('task/*/children'))
        opened = any(os.readlink(fd) == str(network_db / 'sysgeth.log') for fd in proc.glob('fd/*'))
        return children, opened
    except OSError:
        return None, None


@contextmanager
def daemon(label, args):
    record('starting', label=label)
    with (out / (label + '.log')).open('xb') as log:
        proc = subprocess.Popen(args, cwd=out, env=env, stdout=log,
                                stderr=subprocess.STDOUT, start_new_session=True)
        try:
            yield proc
        except Exception:
            # Report where the launch reached without printing private daemon logs.
            if label.endswith('-core'):
                data = (out / (label + '.log')).read_text(errors='replace')
                children, opened = launch_progress(proc.pid)
                record('launch-observation', pid=proc.pid, starting='Starting SysGeth' in data,
                       child_present=children, engine_log_open=opened,
                       sibling='trying ' + str(exe['sysgeth']) in data,
                       managed_pid_observed='Geth Started with pid' in data,
                       connected='NEVM connection 1' in data,
                       paired_genesis='Geth nHeightFromGeth 0 nHeightLocalGeth 0' in data)
            raise
        finally:
            early = proc.poll() is not None
            if not early:
                proc.send_signal(signal.SIGINT)
                record('shutdown-request',pid=proc.pid,label=label,signal='SIGINT')
            try:
                proc.wait(timeout=80)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
                record('shutdown-timeout',label=label,pid=proc.pid,waited_s=80,code=proc.returncode)
                raise
            record('stop', label=label, code=proc.returncode, early=early)
            assert not early and proc.returncode == 0, (label, early, proc.returncode)

def eth(port_number, method, *params):
    conn = http.client.HTTPConnection(host, port_number, timeout=10)
    try:
        conn.request('POST', '/', json.dumps(dict(jsonrpc='2.0', id=1, method=method, params=params)),
                     {'Content-Type': 'application/json'})
        response = json.loads(conn.getresponse().read())
        if 'result' not in response:
            raise RuntimeError(response)
        return response['result']
    finally:
        conn.close()

def cli(base, method, *args):
    cmd = [str(exe['syscoin-cli']), *base, method, *map(str, args)]
    p = subprocess.run(cmd, cwd=out, env=env, text=True, capture_output=True, timeout=45)
    if p.returncode:
        raise subprocess.CalledProcessError(p.returncode, cmd, p.stdout, p.stderr)
    return json.loads(p.stdout) if p.stdout.strip() else None

def snapshot(cli_base, http_port, tip, label):
    def ready():
        info = cli(cli_base, 'getblockchaininfo')
        if info['blocks'] != 111 or info['bestblockhash'] != tip:
            return None
        nevm = cli(cli_base, 'getnevmblockchaininfo')
        latest = eth(http_port, 'eth_getBlockByNumber', 'latest', False)
        if (nevm['status'] != 'online' or nevm['height'] != 1 or
                int(latest['number'], 16) != 1):
            return None
        return info, nevm, latest
    info, nevm, latest = wait(active_core, ready, label + ' paired state', 120)
    assert nevm['commandline'] == forwarded
    assert latest['transactions'] == []
    assert nevm['bestblockhash'] == latest['hash']
    assert bytes.fromhex(nevm['txroot'][2:])[::-1] == bytes.fromhex(latest['transactionsRoot'][2:])
    assert bytes.fromhex(nevm['receiptroot'][2:])[::-1] == bytes.fromhex(latest['receiptsRoot'][2:])
    utxo = cli(cli_base, 'gettxoutsetinfo')
    assert utxo['txouts'] == 111 and utxo['height'] == 111 and utxo['bestblock'] == tip
    block0 = eth(http_port, 'eth_getBlockByNumber', '0x0', False)
    assert latest['parentHash'] == block0['hash']
    snap = dict(core_height=111, core_tip=tip, core_chainwork=info['chainwork'],
                utxo_hash=utxo['hash_serialized_3'], utxo_outputs=utxo['txouts'],
                nevm_height=nevm['height'], nevm_status=nevm['status'],
                nevm_hash=latest['hash'], nevm_state=latest['stateRoot'],
                nevm_transactions=latest['transactionsRoot'], nevm_receipts=latest['receiptsRoot'],
                nevm_genesis=block0['hash'])
    record('snapshot', label=label, **snap)
    return snap

mode = sys.argv[3]
assert mode in ('automatic', 'regtest')
automatic = mode == 'automatic'
core_genesis = ('0000066e1a6b9cfeac8295dce0cc8d9170690a74bc4878cf8a0b412554f5c222'
                if automatic else '28a2c2d251f46fac05ade79085cbcb2ae4ec67ea24f1f1c7b40a348c00521194')
engine_genesis = '0x5fb22cd4425cea75d2ddaf5fbafb247bb682f407575c599d954b811214c3617c'
core_db = out / 'core-db'
network_db = core_db / ('testnet3' if automatic else 'regtest')
geth_db = network_db / 'geth'
network_option = '-testnet' if automatic else '-regtest'

def identity(label, name, pid, parent, argv):
    proc = Path('/proc') / str(pid)
    status = (proc/'status').read_text()
    ppid = int(re.search(r'(?m)^PPid:\s*(\d+)$', status).group(1))
    actual = (proc/'cmdline').read_bytes().rstrip(b'\0').decode().split('\0')
    image = os.readlink(proc/'exe')
    image_hash = hashlib.sha256((proc/'exe').read_bytes()).hexdigest()
    start_ticks = int((proc/'stat').read_text().split(') ',1)[1].split()[19])
    assert start_ticks > 0
    assert ppid == parent and actual == argv
    assert image == argv[0] and os.path.samefile(proc / 'exe', exe[name])
    assert image_hash == expected[name]
    record('process', label=label, name=name, pid=pid, ppid=ppid, argv_match=True,
           native_exe_match=True, proc_exe_sha256=image_hash, start_ticks=start_ticks)


def eth_state(process, number, label, height):
    assert wait(process, lambda: eth(number, 'eth_chainId'), label + ' chain ID', 45) == '0x1644'
    genesis = eth(number, 'eth_getBlockByNumber', '0x0', False)
    latest = eth(number, 'eth_getBlockByNumber', 'latest', False)
    peers = int(eth(number, 'net_peerCount'), 16)
    record('engine', label=label, genesis=genesis['hash'], height=int(latest['number'],16),
           hash=latest['hash'], peers=peers, txs=len(latest['transactions']), chain_id=5700)
    assert genesis['hash'] == engine_genesis and int(latest['number'], 16) == height
    assert not latest['transactions'] and peers == 0
    if not height:
        assert latest['hash'] == engine_genesis

def core_state(process, base, label, height):
    info = wait(process, lambda: cli(base, 'getblockchaininfo'), label + ' Core RPC', 105)
    network = cli(base, 'getnetworkinfo')
    assert network['version'] == 60000 and cli(base, 'getpeerinfo') == []
    record('core', label=label, chain=info['chain'], height=info['blocks'], tip=info['bestblockhash'],
           connections=network['connections'], networkactive=network['networkactive'])
    assert info['chain'] == ('test' if automatic else 'regtest') and info['blocks'] == height
    assert network['connections'] == 0 and not network['networkactive']
    if not height:
        assert info['headers'] == 0 and info['bestblockhash'] == core_genesis
    return info

def session(label, restored=False):
    global active_core, forwarded
    assert geth_db.exists() == restored
    if not restored and not automatic:
        geth_db.mkdir(parents=True)
    geth_port, zmq_port, core_port, auth_port = ports()
    endpoint = f'tcp://{host}:{zmq_port}'
    forwarded = ['--config=' + str(out/'local.toml'), '--syscoin.statebootstrap.disable',
                 '--netrestrict=127.0.0.0/8', '--nodiscover', '--bootnodes=', '--nat=none',
                 '--maxpeers=0', '--ipcdisable', '--cache=32', '--syncmode=full',
                 '--http', '--http.api=eth,net', '--http.addr=' + host, '--http.port=' + str(geth_port),
                 '--authrpc.addr=' + host, '--authrpc.port=' + str(auth_port)]
    geth_args = [str(exe['sysgeth']), *forwarded, '--datadir', str(geth_db), '--tanenbaum',
                 '--nevmpub', endpoint]
    base = [network_option, '-datadir=' + str(core_db), '-rpcport=' + str(core_port)]
    cli_base = [*base, '-rpcconnect=' + host, '-rpcclienttimeout=36']
    core_args = [str(exe['syscoind']), *base, '-daemon=0', '-server', '-disablewallet',
                 '-rpcbind=' + host, '-rpcallowip=' + host, '-listen=0', '-dns=0',
                 '-networkactive=0', '-discover=0', '-noconnect', '-onlynet=ipv4', '-dnsseed=0',
                 '-fixedseeds=0', '-listenonion=0', '-upnp=0', '-natpmp=0', '-zmqpubnevm=' + endpoint,
                 '-gethstartuptimeout=60', '-par=1', '-rpcthreads=1', '-dbcache=64',
                 '-printtoconsole=1', '-nodebuglogfile', *['-gethcommandline=' + x for x in forwarded]]
    if not automatic:
        core_args.append('-nevmstartheight=111')
    log = out / (label + '-core.log')
    prior = 1 if restored else 0
    with ExitStack() as processes:
        if not automatic:
            temp = processes.enter_context(ExitStack())
            first = temp.enter_context(daemon(label + '-initial-attachment', geth_args))
            identity(label + '-initial-attachment', 'sysgeth', first.pid, os.getpid(), geth_args)
            eth_state(first, geth_port, label + '-initial-attachment', prior)
        core = processes.enter_context(daemon(label + '-core', core_args))
        active_core = core
        identity(label, 'syscoind', core.pid, os.getpid(), core_args)
        info = core_state(core, cli_base, label + '-start', 111 * prior)
        if not automatic:
            assert 'Geth Started with pid' not in log.read_text(errors='replace')
            temp.close()
            assert first.returncode == 0 and not Path('/proc',str(first.pid)).exists()
            record('handoff', label=label, initial_engine_reaped=first.pid)
            response = cli(cli_base, 'syscoinstartgeth')
            assert response == {'status':'success'}
            record('syscoinstartgeth', label=label, success=True)
        data = log.read_text(errors='replace')
        found = re.findall(r'StartGethNode: Geth Started with pid (\d+)', data)
        assert len(found) == 1 and 'NEVM connection 1' in data, found
        if automatic:
            assert 'Geth nHeightFromGeth 0 nHeightLocalGeth 0' in data
        child = int(found[0])
        record('attached', label=label, core_pid=core.pid, child_pid=child, paired_genesis=automatic)
        eth_state(core, geth_port, label + '-child', prior)
        identity(label, 'sysgeth', child, core.pid, geth_args)
        if automatic:
            assert not restored
            result = core_state(core, cli_base, label + '-end', 0)['bestblockhash']
            eth_state(core, geth_port, label + '-end', 0)
        else:
            tip = info['bestblockhash']
            if not restored:
                desc = 'raw(76a914' + '00' * 20 + '88ac)'
                mined = cli(cli_base, 'generatetodescriptor', 110, desc)
                assert len(mined) == 110
                last = cli(cli_base, 'generatetodescriptor', 1, desc)
                assert len(last) == 1
                tip = last[0]
                time.sleep(2)
                template = cli(cli_base, 'generateblock', desc, '[]', 'false')
                assert template['hex'] and cli(cli_base, 'getblockcount') == 111
                record('regtest-drain', submitted=False, core_height=111)
            result = snapshot(cli_base, geth_port, tip, label)
            core_state(core, cli_base, label + '-end', 111)
            eth_state(core, geth_port, label + '-end', 1)
        assert Path('/proc',str(child)).exists()
    data = log.read_text(errors='replace')
    assert 'Forcing owned sysgeth' not in data and 'Shutdown: done' in data
    assert 'exited on signal' not in data and 'Could not verify sysgeth child' not in data
    assert re.findall(r'Sysgeth pid (\d+) exited with code (\d+)',data) == [(str(child),'0')]
    assert not Path('/proc',str(child)).exists() and not Path('/proc',str(core.pid)).exists()
    record('reap', label=label, core_pid=core.pid, child_pid=child,
           core_exit=core.returncode, child_exit=0, forced=False, absent_after=True)
    return result

def main():
    isolated()
    verify_binaries('hash-before')
    core_db.mkdir()
    (out/'local.toml').write_text('[Node.P2P]\nNoDiscovery = true\nNoDial = true\nListenAddr = ""\nListenQUICAddr = ""\n')
    if automatic:
        tip = session('testnet')
        assert tip == core_genesis
    else:
        before = session('create')
        after = session('reopen', restored=True)
        assert after == before
        record('equal', fields=sorted(before), same_datadirs=True)
    verify_binaries('hash-after')
    record('pass',mode=mode)

if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        # Exception text can include CLI arguments or responses. Only expose the check location.
        tb = exc.__traceback__
        while tb.tb_next:
            tb = tb.tb_next
        record('failed', exception=type(exc).__name__, check=tb.tb_frame.f_code.co_name, line=tb.tb_lineno)
        sys.exit(1)
