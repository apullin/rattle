"""Build, prove and single-step both variants of the byte FIFO."""

import argparse
import csv
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from embedded import firmware
from embedded.cbuf import single_step

HERE = Path(__file__).resolve().parent
STORES = "    q.data[slot] = value;\n    q.head = next;"
COLUMNS = ("cut", "next_pc", "paused_head", "paused_slot", "pushed", "popped",
           "final_head", "final_tail", "final_slot", "output", "outcome")


def project(board, path):
    config = json.loads(board.project(path))
    config["name"] = "QueueProof"
    config["mounts"]["CheckedFirmware"] = "../proof"
    config["mounts"]["RattleEmbedded"] = os.path.relpath(HERE.parent, path)
    config["mounts"]["native"] = os.path.relpath(firmware.RATTLE / "antt/lib/native", path)
    return (json.dumps(config, indent=2) + "\n").encode()


def trace(board, debugger, work, early, cold):
    """Display an example from the same AnTT stepper. No Python ISA model."""
    result = board.antt(work, "nf", "-j", "2", "--whole", "src/Interleave.antt", "demo", cold=cold)
    match = re.fullmatch(r"\(((?:\d+, ){6}\d+), (.+)\)", result, re.S)
    if not match:
        raise firmware.Error("missing queue function entries")
    layout = single_step.Layout(*map(int, match[1].split(", ")))
    rows = match[2].split(" ∷ ")
    if rows.pop() != "[]" or not rows:
        raise firmware.Error("missing instruction trace")
    report = io.StringIO()
    writer = csv.writer(report, lineterminator="\n")
    writer.writerow(COLUMNS)
    failures = []
    samples = []
    for cut, row in enumerate(rows):
        if not re.fullmatch(r"\(\d+(?:, \d+){8}\)", row):
            raise firmware.Error(f"invalid trace row {cut}: {row[:120]}")
        pc, head, slot, *final = map(int, row[1:-1].split(", "))
        samples.append((pc, head, slot, *final))
        # From empty, pop can fail without touching 99, or consume 12.
        if final == [1, 0, 1, 0, 12, 99]:
            outcome = "empty"
        elif final == [1, 1, 1, 1, 12, 12]:
            outcome = "received"
        elif early and final == [1, 1, 1, 1, 12, 0xa5]:
            outcome = "stale"
            failures.append(cut)
        else:
            raise firmware.Error(f"unexpected result at cut {cut}: {row}")
        writer.writerow([cut, f"{pc:#010x}", head, slot, *final, outcome])
    if early and failures != list(range(layout.first_bad, layout.first_bad + 65)):
        raise firmware.Error("the early-publication control did not reproduce the expected failure")
    summary = f"{len(failures)}/{len(rows)} stale reads"
    if failures:
        first, last = failures[0], failures[-1]
        summary += (f"; cuts {first}..{last}: pushed 12, popped 0xa5"
                    f"\n  head published at {samples[first - 1][0]:#x}, payload stored at {samples[last][0]:#x}")
    stepped = single_step.check(debugger, board.QEMU, work.parent / "firmware.elf", layout, samples, early)
    return report.getvalue().encode(), f"{summary}\n  {stepped}", layout.total


def build(board, debugger, stage, output, source, early, cold):
    variant = "early" if early else "correct"
    work = stage / variant
    work.mkdir()
    program = work / "demo.rt"
    program.write_text(source, encoding="utf-8")
    command = [sys.executable, "-B", board.__file__, program, "-o", work,
               "--run", "--expect", "42"]
    if cold:
        command.append("--no-cache")
    process = subprocess.run(command, capture_output=True, text=True)
    if process.returncode:
        raise firmware.Error(process.stderr + process.stdout)
    print(f"{variant}: MIR = {board.TARGET.name} = QEMU = 42; checking FIFO and interleavings...", flush=True)

    queue = work / "queue"
    src = queue / "src"
    src.mkdir(parents=True)
    (queue / "antt-project.json").write_bytes(project(board, queue))
    root = "Early" if early else "Correct"
    for module in ("Board", "Bounds"):
        (src / f"{module}.antt").write_bytes((board.HERE / "cbuf" / f"{module}.antt").read_bytes())
    for module in ("Harness", "Queue", "Interleave", root):
        name = "Lib" if module == root else module
        (src / f"{name}.antt").write_bytes((HERE / "proofs" / f"{module}.antt").read_bytes())
    # Check the directory: this includes every proof in all six modules.
    board.antt(queue, "check", "-j", "2", "src", cold=cold)
    data, summary, total = trace(board, debugger, queue, early, cold)
    (work / "cuts.csv").write_bytes(data)
    if not early:
        print(f"  all {total:,} single-interruption schedules match a serial order")
    print(f"  sequential FIFO proved; empty push(12) interrupted by pop: {summary}", flush=True)

    # The published projects use relative mounts from their final locations.
    (work / "proof/antt-project.json").write_text(board.project(output / variant / "proof"),
                                                  encoding="utf-8")
    (queue / "antt-project.json").write_bytes(project(board, output / variant / "queue"))
    return total


def replay(stage, target, total):
    tables = {}
    for variant in ("correct", "early"):
        with (stage / variant / "cuts.csv").open(encoding="utf-8", newline="") as trace_file:
            tables[variant] = list(csv.reader(trace_file))[1:]
    if len(tables["correct"]) != len(tables["early"]):
        raise firmware.Error("replay requires equal push lengths")
    template = (HERE / "replay.html.in").read_text(encoding="utf-8")
    data = json.dumps(tables, separators=(",", ":"))
    template = template.replace("@TARGET@", target).replace("@TOTAL@", f"{total:,}")
    template = template.replace("@CUTS@", str(len(tables["correct"])))
    (stage / "replay.html").write_text(template.replace("/*TRACE_DATA*/", data), encoding="utf-8")


def run(board, debugger, args):
    output = args.output.resolve()
    library = (HERE / "cbuf.rt").read_text(encoding="utf-8")
    if library.count(STORES) != 1:
        raise firmware.Error("expected exactly one store/publication pair in try_push")
    swapped = library.replace(STORES, "\n".join(reversed(STORES.splitlines())))
    example = (HERE / "example.rt").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="cbuf-") as tmp:
        stage = Path(tmp)
        for early, source in ((False, library), (True, swapped)):
            total = build(board, debugger, stage, output, source + "\n" + example, early, args.no_cache)
        replay(stage, board.TARGET.name, total)
        files = {p.relative_to(stage): p.read_bytes() for p in stage.rglob("*") if p.is_file()}
        if args.verify:
            for name, expected in files.items():
                if (output / name).read_bytes() != expected:
                    raise firmware.Error(f"{name} differs from the checked build")
        else:
            firmware.publish(output, files, HERE / "cbuf.rt")
    print(f"Checked both images, certificates and traces: {output}")
    print(f"Open {output / 'replay.html'} to step through the two traces.")


def main(board, debugger):
    default = firmware.RATTLE / "build" / board.HERE.name / "cbuf"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-o", "--output", type=Path, default=default)
    parser.add_argument("--no-cache", action="store_true", help="recheck the proofs and all imports")
    parser.add_argument("--verify", action="store_true", help="rebuild and compare existing artifacts")
    try:
        run(board, debugger, parser.parse_args())
    except (OSError, subprocess.SubprocessError, firmware.Error) as exc:
        parser.exit(1, f"error: {exc}\n")
