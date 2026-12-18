#!/usr/bin/env python3
"""Compare break seen with the one-instruction where fixture's dSYM and call order."""
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import time


def adapter_class():
    spec = importlib.util.spec_from_file_location('session_dap', Path(__file__).with_name('session-dap.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.Adapter


def oracle(info, lines):
    ranges = {}
    for block in re.split(r'(?m)^0x[\da-fA-F]+:', info):
        if 'DW_TAG_subprogram' not in block:
            continue
        name = re.search(r'DW_AT_name\s+\("(seen|main)"\)', block)
        if name:
            ranges[name[1]] = tuple(int(re.search(r'DW_AT_%s_pc\s+\((0x[\da-fA-F]+)\)' % end, block)[1], 16)
                                    for end in ('low', 'high'))
    low, high = ranges['seen']
    start, end = ranges['main']
    rows = [(int(a, 16), int(n), flags) for a, n, flags in
            re.findall(r'(?m)^(0x[\da-fA-F]+)\s+(\d+) (.*)$', lines)]
    if high - low != 4 or high > start or [(a, n) for a, n, f in rows if low <= a < high] != [(low, 15)]:
        raise ValueError('expected the one-instruction seen fixture')
    marker, = [a for a, n, f in rows if start <= a < end and n == 18 and 'prologue_end' in f]
    return [(low, 15), (marker, 18)]


def cli(text):
    got = re.findall(r'(?m)^Breakpoint (\d+) at (0x[\da-f]+): file .+, line (\d+)\.$', text)
    if [idx for idx, a, ln in got] != ['1', '2']:
        raise ValueError('missing breakpoint locations')
    return [(int(a, 16), int(ln)) for idx, a, ln in got]


def dap(sniff, prog, out):
    a = adapter_class()([str(sniff), '--dap'], out, str(out / 'adapter.err'))
    print('adapter pid', a.p.pid, flush=True)
    end = time.monotonic() + 45
    seq = 0
    pending = []
    with (out / 'adapter.jsonl').open('w') as log:
        def receive(match):
            while True:
                for i, msg in enumerate(pending):
                    if match(msg):
                        return pending.pop(i)
                kind, obj = a.q.get(timeout=max(0, end - time.monotonic()))
                if kind != 'msg':
                    raise ValueError((kind, obj))
                print(json.dumps(obj), file=log, flush=True)
                pending.append(obj)

        def ask(command, **args):
            nonlocal seq
            seq += 1
            msg = dict(type='request', seq=seq, command=command, arguments=args)
            print(json.dumps(msg), file=log, flush=True)
            a.send(msg)
            reply = receive(lambda m: m.get('request_seq') == seq)
            if not reply.get('success') or reply.get('command') != command:
                raise ValueError(reply)
            return reply.get('body')

        try:
            ask('initialize', adapterID='rows', linesStartAt1=True, columnsStartAt1=True, pathFormat='path')
            ask('launch', program=str(prog), stopAtBeginningOfMainSubprogram=True)
            receive(lambda m: m.get('event') == 'initialized')
            bp, = ask('setFunctionBreakpoints', breakpoints=[{'name': 'seen'}])['breakpoints']
            ask('configurationDone')
            stops = []
            while True:
                event = receive(lambda m: m.get('event') in ('stopped', 'exited'))
                body = event['body']
                if event['event'] == 'exited':
                    code = body['exitCode']
                    break
                if body['reason'] != 'breakpoint' or len(stops) >= 2:
                    raise ValueError(event)
                tid = body['threadId']
                frame = ask('stackTrace', threadId=tid, levels=1)['stackFrames'][0]
                stops.append((body['hitBreakpointIds'], frame['name'], frame['line']))
                ask('continue', threadId=tid)
            receive(lambda m: m.get('event') == 'terminated')
            ask('disconnect', terminateDebuggee=True)
            if a.p.wait(timeout=5) != 0:
                raise ValueError('adapter exit')
            return (bp['verified'], bp['id'], int(bp['instructionReference'], 16), bp['line'], stops, code)
        finally:
            a.end()


def main(sniff, prog, out):
    out.mkdir(parents=True, exist_ok=True)
    def dump(flag):
        inner = Path(str(prog) + '.dSYM') / 'Contents/Resources/DWARF/prog'
        text = subprocess.check_output(['xcrun', 'llvm-dwarfdump', '--debug-' + flag, inner], text=True, timeout=30)
        (out / (flag + '.txt')).write_text(text)
        return text
    expected = oracle(dump('info'), dump('line'))
    script = out / 'where.cmd'
    script.write_text('break seen\nbreak main\ninfo breakpoints\n')
    seen, line = expected[0]
    wanted = (True, 2, seen, line, [([1], 'main', 18), ([2], 'seen', 15)], 0)
    failed = False
    for name, want in [('mac-where-cli', expected), ('mac-where-dap', wanted)]:
        try:
            if name == 'mac-where-cli':
                text = subprocess.check_output([sniff, '-batch', '-x', script, prog], text=True, timeout=30)
                (out / 'where.out').write_text(text)
                got = cli(text)
            else:
                got = dap(sniff, prog, out)
        except Exception as e:
            print('ERROR', name, repr(e))
            failed = True
        else:
            print('PASS' if got == want else 'FAIL', name, 'got', got, 'want', want)
            failed |= got != want
    return int(failed)


if __name__ == '__main__':
    sys.exit(main(*(Path(x).resolve() for x in sys.argv[1:])))
