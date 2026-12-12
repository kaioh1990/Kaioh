#!/usr/bin/env python3
"""
KAIOH Autonomous Research Orchestrator
=======================================
Monitors coverage-guided fuzzers, detects plateaus, pivots strategies,
triages crashes, and logs everything to a research diary.

Usage:
    python3 kaioh_orchestrator.py              # Run autonomous mode
    python3 kaioh_orchestrator.py --diary      # View diary
    python3 kaioh_orchestrator.py --status     # Check fuzzer status
    python3 kaioh_orchestrator.py --triage     # Triage any new crashes
"""

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Optional


# ── Configuration ────────────────────────────────────────────────────────

BASE_DIR = Path("/tmp/kernel_parser_fuzz")
DIARY_PATH = BASE_DIR / "research_diary.json"
STATE_PATH = BASE_DIR / "orchestrator_state.json"
CRASH_DIR = BASE_DIR / "triaged_crashes"
LLVM_CXX = "/opt/homebrew/opt/llvm/bin/clang++"

PLATEAU_WINDOW_SEC = 120      # if no new coverage in 2 min, it's stuck
PLATEAU_EXECS_MIN  = 5_000_000  # minimum execs before declaring plateau
MAX_STRATEGY_RUNS  = 3        # exhaust a strategy after N plateau cycles
CHECK_INTERVAL_SEC = 15       # poll fuzzers every 15 seconds


# ── Diary ────────────────────────────────────────────────────────────────

class DiaryCategory(str, Enum):
    FINDING       = "Finding"
    DEAD_END      = "Dead End"
    BREAKTHROUGH  = "Breakthrough"
    STRATEGY      = "Strategy Change"
    HYPOTHESIS    = "Hypothesis"
    AUTONOMOUS    = "Autonomous"
    CRASH         = "Crash"
    NOTE          = "Note"


@dataclass
class DiaryEntry:
    timestamp: str
    category: str
    title: str
    body: str
    tags: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)

    @staticmethod
    def from_dict(d):
        return DiaryEntry(**d)


class ResearchDiary:
    def __init__(self, path: Path = DIARY_PATH):
        self.path = path
        self.entries: list[DiaryEntry] = []
        self._load()
        if not self.entries:
            self._seed()

    def add(self, category: DiaryCategory, title: str, body: str, tags=None):
        entry = DiaryEntry(
            timestamp=datetime.now().isoformat(),
            category=category.value,
            title=title,
            body=body,
            tags=tags or [],
        )
        self.entries.insert(0, entry)
        self._save()
        _log(f"[DIARY] {category.value}: {title}")

    def show(self, category: Optional[str] = None, limit: int = 20):
        filtered = self.entries
        if category:
            filtered = [e for e in filtered if e.category.lower() == category.lower()]
        for e in filtered[:limit]:
            ts = e.timestamp[:19].replace("T", " ")
            cat = e.category
            tags = " ".join(f"#{t}" for t in e.tags)
            print(f"\033[36m[{ts}]\033[0m \033[33m{cat}\033[0m")
            print(f"  \033[1m{e.title}\033[0m")
            for line in e.body.strip().split("\n"):
                print(f"  {line}")
            if tags:
                print(f"  \033[90m{tags}\033[0m")
            print()

    def _save(self):
        with open(self.path, "w") as f:
            json.dump([e.to_dict() for e in self.entries], f, indent=2)

    def _load(self):
        if self.path.exists():
            try:
                with open(self.path) as f:
                    self.entries = [DiaryEntry.from_dict(d) for d in json.load(f)]
            except (json.JSONDecodeError, TypeError):
                self.entries = []

    def _seed(self):
        seeds = [
            (DiaryCategory.NOTE, "Project Kickoff: iOS 27 Security Research",
             "Authorized security research on personal devices.\n"
             "iPad mini A17 Pro (iOS 27.0.1), iPhone Duo A20 Pro (iOS 27.1),\n"
             "MacBook Pro M1 Max (fuzzing harness host).\n"
             "Attack surface: IOSurfaceRootUserClient, AppleJPEGDriver, AGXAccelerator.",
             ["setup", "devices"]),

            (DiaryCategory.FINDING, "IOSurface: Only Type 0 Opens",
             "IOSurfaceRootUserClient type 0 is the only openable type.\n"
             "Types 1-5 return kIOReturnUnsupported.",
             ["iosurface", "attack-surface"]),

            (DiaryCategory.FINDING, "IOSurface: Raw IOKit Returns BAD_ARG",
             "Raw IOServiceOpen + IOConnectCallMethod returns 0xe00002c2 for every selector.\n"
             "But the public IOSurface framework API works. iOS 27 IOSurface doesn't use\n"
             "traditional external method dispatch.",
             ["iosurface", "api"]),

            (DiaryCategory.DEAD_END, "KASLR 'Bypass' Was Shared Cache Measurement",
             "slide = 0x0. A real kernel slide is never zero. We measured the shared cache\n"
             "at its own base, not the kernel. This is NOT a kernel information leak.",
             ["kaslr", "dead-end"]),

            (DiaryCategory.DEAD_END, "SPTM Page Table Racing: Dead End on A17+",
             "SPTM validates all page table mods through hardware trust boundary.\n"
             "Multiple rounds of two-thread races produced zero wins.\n"
             "Colleague: 'don't fight it. Racing page tables on A17+ is a dead end.'",
             ["sptm", "dead-end"]),

            (DiaryCategory.DEAD_END, "AGX: Parked (Too Complex, Heavily Trodden)",
             "Per colleague: 'Complex, poorly documented, heavily trodden by full-time teams.'\n"
             "Better ROI elsewhere.",
             ["agx", "dead-end"]),

            (DiaryCategory.FINDING, "XML Parser Bug Found But OFF-SURFACE",
             "Coverage-guided fuzzing found getTag OOB read in OSUnserializeXML.\n"
             "But IOSurface uses OSUnserializeBinary, not XML. The bug is real but\n"
             "unreachable from the app sandbox attack surface.",
             ["xml", "oob", "off-surface"]),

            (DiaryCategory.FINDING, "OSUnserializeBinary Parser: ROBUST (795M+ execs, 0 crashes)",
             "v9 fuzzer: 32M execs, 271 features, 0 crashes.\n"
             "v10 fuzzer: 795M execs, 255 features, 0 crashes.\n"
             "Coverage plateaued. Parser itself is well-hardened.\n"
             "Real bugs are in post-parser driver logic.",
             ["fuzzing", "binary-parser", "plateaued"]),

            (DiaryCategory.STRATEGY, "Pivot: Parser Hardened, Need Post-Parser Logic",
             "With 795M+ execs and zero crashes, parser is confirmed robust.\n"
             "Next steps:\n"
             "1. Static RE of IOSurface/AppleJPEG handler state machines\n"
             "2. Extend harness beyond parser to full set_value/get_value path\n"
             "Colleague: 'The play against SPTM is logic bugs from reading driver code.'",
             ["strategy", "static-re"]),

            (DiaryCategory.FINDING, "On-Device API Fuzzing: 6 Phases, No Bugs",
             "Round 594 completed all 6 phases of IOSurface API fuzzing.\n"
             "No kernel faults triggered.",
             ["api-fuzz", "iosurface"]),

            (DiaryCategory.FINDING, "JIT Works via StikDebug Launch",
             "MAP_JIT succeeds when launched through StikDebug.\n"
             "Useful for W^X-compliant JIT payloads if we find a kernel bug.",
             ["jit", "stikdebug"]),

            (DiaryCategory.FINDING, "Image Format Probes: No Kernel-Reachable Bugs",
             "TIFF OOB, CG zone OOB, BMP overflow — all userspace CoreGraphics.\n"
             "iOS 27 doesn't expose a kernel-side image parser from app sandbox.",
             ["image", "dead-end"]),

            (DiaryCategory.NOTE, "Device Inventory",
             "iPad mini: 00008130-000C14690141001C (iOS 27.0.1, A17 Pro)\n"
             "iPhone Duo: 00008160-000A4C840E400036 (iOS 27.1, A20 Pro)\n"
             "MacBook Pro M1 Max: fuzzing host\n"
             "Team: 9QP5427NJJ  Bundle: com.research.AVEResearch",
             ["devices", "config"]),
        ]
        for cat, title, body, tags in seeds:
            self.entries.append(DiaryEntry(
                timestamp=datetime.now().isoformat(),
                category=cat.value, title=title, body=body, tags=tags,
            ))
        self._save()


# ── Fuzzer Monitor ───────────────────────────────────────────────────────

@dataclass
class FuzzerSnapshot:
    name: str
    pid: int
    cov: int = 0
    ft: int = 0
    corp: int = 0
    execs: int = 0
    exec_s: int = 0
    crashes: int = 0
    timeouts: int = 0
    ooms: int = 0
    runtime_sec: int = 0
    last_cov_change: float = 0.0  # timestamp of last coverage increase
    log_path: str = ""


class FuzzerMonitor:
    """Parses libFuzzer log output to track coverage progress."""

    _LINE_RE = re.compile(
        r"#(\d+).*?cov:\s*(\d+)\s+ft:\s*(\d+)\s+corp:\s*(\d+)"
        r".*?exec/s:\s*(\d+).*?time:\s*(\d+)s"
    )
    _CRASH_RE = re.compile(r"oom/timeout/crash:\s*(\d+)/(\d+)/(\d+)")

    def __init__(self):
        self.snapshots: dict[str, FuzzerSnapshot] = {}
        self._prev_cov: dict[str, int] = {}

    def scan_running(self) -> list[FuzzerSnapshot]:
        result = subprocess.run(
            ["pgrep", "-lf", "fuzz"], capture_output=True, text=True
        )
        active_names = set()
        for line in result.stdout.strip().split("\n"):
            if not line.strip():
                continue
            parts = line.split(None, 1)
            if len(parts) < 2:
                continue
            pid = int(parts[0])
            cmd = parts[1]
            if "grep" in cmd or "pgrep" in cmd:
                continue
            # extract fuzzer name from command
            name = "unknown"
            for token in cmd.split():
                if "fuzz" in token and "/" not in token:
                    name = token
                    break
                if "fuzz" in token:
                    name = Path(token).stem
                    break
            if name not in self.snapshots:
                self.snapshots[name] = FuzzerSnapshot(name=name, pid=pid)
                self._prev_cov[name] = 0
            self.snapshots[name].pid = pid
            active_names.add(name)

        # remove dead fuzzers
        for name in list(self.snapshots):
            if name not in active_names:
                del self.snapshots[name]
                self._prev_cov.pop(name, None)

        return list(self.snapshots.values())

    def update_from_log(self, name: str, log_path: str):
        snap = self.snapshots.get(name)
        if not snap:
            return
        snap.log_path = log_path
        try:
            with open(log_path) as f:
                lines = f.readlines()
        except OSError:
            return

        for line in reversed(lines[-50:]):
            m = self._LINE_RE.search(line)
            if m:
                snap.execs = int(m.group(1))
                new_cov = int(m.group(2))
                snap.ft = int(m.group(3))
                snap.corp = int(m.group(4))
                snap.exec_s = int(m.group(5))
                snap.runtime_sec = int(m.group(6))

                if new_cov > snap.cov:
                    snap.cov = new_cov
                    snap.last_cov_change = time.time()
                elif snap.last_cov_change == 0:
                    snap.last_cov_change = time.time()

                cm = self._CRASH_RE.search(line)
                if cm:
                    snap.ooms = int(cm.group(1))
                    snap.timeouts = int(cm.group(2))
                    snap.crashes = int(cm.group(3))
                break

    def is_plateaued(self, name: str) -> bool:
        snap = self.snapshots.get(name)
        if not snap or snap.last_cov_change == 0:
            return False
        stale_sec = time.time() - snap.last_cov_change
        return stale_sec > PLATEAU_WINDOW_SEC and snap.execs > PLATEAU_EXECS_MIN

    def has_crashes(self, name: str) -> list[Path]:
        crashes = []
        for p in BASE_DIR.iterdir():
            if p.name.startswith("crash-"):
                crashes.append(p)
        return crashes


# ── Crash Triage ─────────────────────────────────────────────────────────

class CrashTriager:
    def __init__(self, diary: ResearchDiary):
        self.diary = diary
        CRASH_DIR.mkdir(exist_ok=True)

    def triage_all(self) -> int:
        crashes = list(BASE_DIR.glob("crash-*"))
        if not crashes:
            _log("[TRIAGE] No crash artifacts found.")
            return 0

        _log(f"[TRIAGE] Found {len(crashes)} crash artifact(s)")
        triaged = 0
        for crash_path in crashes:
            if self._triage_one(crash_path):
                triaged += 1
        return triaged

    def _triage_one(self, crash_path: Path) -> bool:
        name = crash_path.name
        dest = CRASH_DIR / name
        if dest.exists():
            return False

        _log(f"[TRIAGE] Analyzing {name}...")
        size = crash_path.stat().st_size

        # try to reproduce under ASan
        repro_output = ""
        for fuzzer_bin in BASE_DIR.glob("*fuzz*"):
            if fuzzer_bin.suffix in (".cpp", ".h", ".log", ".txt"):
                continue
            if not os.access(fuzzer_bin, os.X_OK):
                continue
            try:
                result = subprocess.run(
                    [str(fuzzer_bin), str(crash_path)],
                    capture_output=True, text=True, timeout=10,
                )
                repro_output = result.stderr[-2000:] if result.stderr else ""
                if "ERROR:" in repro_output or "SUMMARY:" in repro_output:
                    break
            except (subprocess.TimeoutExpired, OSError):
                continue

        # extract sanitizer summary
        summary_lines = []
        for line in repro_output.split("\n"):
            if "SUMMARY:" in line or "ERROR:" in line:
                summary_lines.append(line.strip())

        summary = "\n".join(summary_lines) if summary_lines else "Could not reproduce"

        # copy to triaged dir
        shutil.copy2(crash_path, dest)

        # write triage report
        report = (
            f"Crash: {name}\n"
            f"Size: {size} bytes\n"
            f"Timestamp: {datetime.now().isoformat()}\n"
            f"Sanitizer output:\n{summary}\n"
            f"Full stderr (last 2000 chars):\n{repro_output[-2000:]}\n"
        )
        report_path = CRASH_DIR / f"{name}.report.txt"
        report_path.write_text(report)

        self.diary.add(
            DiaryCategory.CRASH,
            f"Crash: {name} ({size}B)",
            f"Triaged crash artifact.\n{summary}",
            tags=["crash", "triage"],
        )

        _log(f"[TRIAGE] {name}: {summary[:120]}")
        return True


# ── Strategy Engine ──────────────────────────────────────────────────────

@dataclass
class Strategy:
    name: str
    description: str
    build_cmd: str           # shell command to build the fuzzer
    run_cmd: str             # shell command to launch it
    log_path: str            # where its log goes
    corpus_dir: str          # corpus directory
    times_run: int = 0
    is_exhausted: bool = False
    last_result: str = ""


class StrategyEngine:
    def __init__(self, diary: ResearchDiary):
        self.diary = diary
        self.strategies = self._init_strategies()
        self._load_state()

    def _init_strategies(self) -> dict[str, Strategy]:
        return {
            "binary_v9": Strategy(
                name="binary_v9",
                description="Structure-aware OSUnserializeBinary fuzzer with 8 generators",
                build_cmd=(
                    f"cd {BASE_DIR} && {LLVM_CXX} -g -O1 "
                    f"-fsanitize=fuzzer,address,undefined -std=c++17 -I. "
                    f"-Wno-macro-redefined -Wno-gnu-designator -DARENA_MODE "
                    f"-o osunserialize_binary_fuzz_v9 osunserialize_binary_fuzz_v9.cpp"
                ),
                run_cmd=(
                    f"cd {BASE_DIR} && ./osunserialize_binary_fuzz_v9 "
                    f"corpus_binary_v9 -fork=4 -max_len=65536 -timeout=10 "
                    f"-rss_limit_mb=2048"
                ),
                log_path="/tmp/v9_fuzz.log",
                corpus_dir=str(BASE_DIR / "corpus_binary_v9"),
            ),
            "binary_v10": Strategy(
                name="binary_v10",
                description="Structured binary fuzzer with custom mutator (v10)",
                build_cmd="",  # already built
                run_cmd=(
                    f"cd {BASE_DIR} && ./osunserialize_binary_structured_fuzz_v10 "
                    f"corpus_v10 -max_len=65536 -timeout=10 -rss_limit_mb=2048"
                ),
                log_path=str(BASE_DIR / "fuzz-0.log"),
                corpus_dir=str(BASE_DIR / "corpus_v10"),
            ),
            "binary_noasan": Strategy(
                name="binary_noasan",
                description="Binary fuzzer without ASan for speed (find timeouts/hangs)",
                build_cmd=(
                    f"cd {BASE_DIR} && {LLVM_CXX} -g -O2 "
                    f"-fsanitize=fuzzer,undefined -std=c++17 -I. "
                    f"-Wno-macro-redefined -Wno-gnu-designator -DARENA_MODE "
                    f"-o osunserialize_binary_fuzz_noasan osunserialize_binary_fuzz_v9.cpp"
                ),
                run_cmd=(
                    f"cd {BASE_DIR} && ./osunserialize_binary_fuzz_noasan "
                    f"corpus_noasan -fork=2 -max_len=131072 -timeout=30 "
                    f"-rss_limit_mb=4096"
                ),
                log_path="/tmp/noasan_fuzz.log",
                corpus_dir=str(BASE_DIR / "corpus_noasan"),
            ),
            "xml_parser": Strategy(
                name="xml_parser",
                description="OSUnserializeXML fuzzer (off-surface but may find reportable bugs)",
                build_cmd="",
                run_cmd="",
                log_path="/tmp/xml_patched_fuzz.log",
                corpus_dir=str(BASE_DIR / "corpus_xml"),
                is_exhausted=True,
                last_result="Off attack surface per colleague review",
            ),
        }

    def pick_next(self) -> Optional[Strategy]:
        priority = ["binary_v9", "binary_noasan", "binary_v10"]
        for name in priority:
            strat = self.strategies.get(name)
            if strat and not strat.is_exhausted and strat.times_run < MAX_STRATEGY_RUNS:
                return strat
        return None

    def mark_plateaued(self, name: str):
        strat = self.strategies.get(name)
        if not strat:
            return
        strat.times_run += 1
        if strat.times_run >= MAX_STRATEGY_RUNS:
            strat.is_exhausted = True
            strat.last_result = f"Plateaued after {strat.times_run} cycles"
            self.diary.add(
                DiaryCategory.STRATEGY,
                f"Strategy Exhausted: {strat.description}",
                f"Ran {strat.times_run} cycles with no new coverage. Marking exhausted.",
                tags=["strategy", "exhausted", name],
            )
        else:
            strat.last_result = f"Plateaued (cycle {strat.times_run}/{MAX_STRATEGY_RUNS})"
            self.diary.add(
                DiaryCategory.AUTONOMOUS,
                f"Plateau Detected: {name}",
                f"Coverage stuck after {PLATEAU_WINDOW_SEC}s. "
                f"Cycle {strat.times_run}/{MAX_STRATEGY_RUNS}.",
                tags=["plateau", name],
            )
        self._save_state()

    def mark_crash_found(self, name: str, details: str):
        strat = self.strategies.get(name)
        if strat:
            strat.last_result = f"CRASH FOUND: {details}"
        self.diary.add(
            DiaryCategory.BREAKTHROUGH,
            f"Crash in {name}!",
            details,
            tags=["crash", "breakthrough", name],
        )
        self._save_state()

    def _save_state(self):
        state = {}
        for name, strat in self.strategies.items():
            state[name] = {
                "times_run": strat.times_run,
                "is_exhausted": strat.is_exhausted,
                "last_result": strat.last_result,
            }
        with open(STATE_PATH, "w") as f:
            json.dump(state, f, indent=2)

    def _load_state(self):
        if not STATE_PATH.exists():
            return
        try:
            with open(STATE_PATH) as f:
                state = json.load(f)
            for name, data in state.items():
                if name in self.strategies:
                    self.strategies[name].times_run = data.get("times_run", 0)
                    self.strategies[name].is_exhausted = data.get("is_exhausted", False)
                    self.strategies[name].last_result = data.get("last_result", "")
        except (json.JSONDecodeError, TypeError):
            pass


# ── Orchestrator ─────────────────────────────────────────────────────────

class Orchestrator:
    def __init__(self):
        self.diary = ResearchDiary()
        self.monitor = FuzzerMonitor()
        self.triager = CrashTriager(self.diary)
        self.engine = StrategyEngine(self.diary)
        self._running = True

    def run(self):
        _log("=" * 60)
        _log("  KAIOH AUTONOMOUS RESEARCH ORCHESTRATOR")
        _log("=" * 60)
        _log(f"  Base dir:  {BASE_DIR}")
        _log(f"  Diary:     {DIARY_PATH}")
        _log(f"  Crashes:   {CRASH_DIR}")
        _log(f"  Interval:  {CHECK_INTERVAL_SEC}s")
        _log(f"  Plateau:   {PLATEAU_WINDOW_SEC}s / {PLATEAU_EXECS_MIN:,} execs")
        _log("=" * 60)

        self.diary.add(
            DiaryCategory.AUTONOMOUS,
            "Orchestrator Started",
            f"Check interval: {CHECK_INTERVAL_SEC}s, "
            f"Plateau threshold: {PLATEAU_WINDOW_SEC}s",
            tags=["orchestrator", "start"],
        )

        signal.signal(signal.SIGINT, self._handle_sigint)

        while self._running:
            try:
                self._tick()
                time.sleep(CHECK_INTERVAL_SEC)
            except KeyboardInterrupt:
                break

        _log("\n[ORCHESTRATOR] Shutting down gracefully.")
        self.diary.add(
            DiaryCategory.AUTONOMOUS,
            "Orchestrator Stopped",
            "Graceful shutdown.",
            tags=["orchestrator", "stop"],
        )

    def _tick(self):
        # 1. scan running fuzzers
        active = self.monitor.scan_running()

        # 2. update from logs
        log_map = {
            "osunserialize_binary_fuzz_v9": "/tmp/v9_fuzz.log",
            "osunserialize_binary_structured_fuzz_v10": str(BASE_DIR / "fuzz-0.log"),
            "osunserialize_binary_fuzz_noasan": "/tmp/noasan_fuzz.log",
        }
        for snap in active:
            log_path = log_map.get(snap.name, "")
            if log_path:
                self.monitor.update_from_log(snap.name, log_path)

        # 3. print status
        now = datetime.now().strftime("%H:%M:%S")
        if active:
            for s in active:
                stale = int(time.time() - s.last_cov_change) if s.last_cov_change else 0
                plateaued = " ** PLATEAU **" if self.monitor.is_plateaued(s.name) else ""
                _log(
                    f"[{now}] {s.name}: cov={s.cov} ft={s.ft} "
                    f"corp={s.corp} execs={s.execs:,} "
                    f"exec/s={s.exec_s:,} crashes={s.crashes} "
                    f"stale={stale}s{plateaued}"
                )
        else:
            _log(f"[{now}] No fuzzers running.")

        # 4. check for crashes
        crashes = list(BASE_DIR.glob("crash-*"))
        new_crashes = [c for c in crashes if not (CRASH_DIR / c.name).exists()]
        if new_crashes:
            _log(f"[{now}] *** {len(new_crashes)} NEW CRASH(ES) DETECTED ***")
            triaged = self.triager.triage_all()
            if triaged:
                for s in active:
                    self.engine.mark_crash_found(
                        s.name, f"{triaged} crash(es) triaged"
                    )

        # 5. check for plateaus and pivot
        for snap in active:
            if self.monitor.is_plateaued(snap.name):
                strat_name = self._fuzzer_to_strategy(snap.name)
                if strat_name:
                    _log(f"[{now}] Plateau detected for {snap.name}, pivoting...")
                    self._kill_fuzzer(snap.pid)
                    self.engine.mark_plateaued(strat_name)
                    time.sleep(2)
                    self._launch_next()

        # 6. if nothing running, launch something
        if not active:
            self._launch_next()

    def _launch_next(self):
        strat = self.engine.pick_next()
        if not strat:
            _log("[ORCHESTRATOR] All strategies exhausted. Nothing to launch.")
            return

        _log(f"[ORCHESTRATOR] Launching: {strat.name} — {strat.description}")

        # ensure corpus dir exists
        Path(strat.corpus_dir).mkdir(exist_ok=True)

        # build if needed
        if strat.build_cmd:
            _log(f"[BUILD] {strat.build_cmd[:80]}...")
            result = subprocess.run(
                strat.build_cmd, shell=True, capture_output=True, text=True
            )
            if result.returncode != 0:
                _log(f"[BUILD] FAILED: {result.stderr[-500:]}")
                strat.is_exhausted = True
                strat.last_result = "Build failed"
                return

        # launch
        log_path = strat.log_path
        cmd = f"nohup {strat.run_cmd} > {log_path} 2>&1 &"
        subprocess.run(cmd, shell=True)
        time.sleep(2)

        self.diary.add(
            DiaryCategory.AUTONOMOUS,
            f"Launched: {strat.name}",
            f"{strat.description}\nLog: {log_path}",
            tags=["launch", strat.name],
        )

    def _kill_fuzzer(self, pid: int):
        try:
            os.kill(pid, signal.SIGTERM)
            _log(f"[ORCHESTRATOR] Killed PID {pid}")
        except OSError:
            pass

    def _fuzzer_to_strategy(self, fuzzer_name: str) -> Optional[str]:
        mapping = {
            "osunserialize_binary_fuzz_v9": "binary_v9",
            "osunserialize_binary_structured_fuzz_v10": "binary_v10",
            "osunserialize_binary_fuzz_noasan": "binary_noasan",
        }
        return mapping.get(fuzzer_name)

    def _handle_sigint(self, sig, frame):
        self._running = False


# ── Utilities ────────────────────────────────────────────────────────────

def _log(msg: str):
    print(msg)
    log_path = BASE_DIR / "orchestrator.log"
    try:
        with open(log_path, "a") as f:
            f.write(f"{datetime.now().isoformat()} {msg}\n")
    except OSError:
        pass


def cmd_status():
    _log("=== FUZZER STATUS ===")
    mon = FuzzerMonitor()
    active = mon.scan_running()
    if not active:
        _log("No fuzzers running.")
        return

    log_map = {
        "osunserialize_binary_fuzz_v9": "/tmp/v9_fuzz.log",
        "osunserialize_binary_structured_fuzz_v10": str(BASE_DIR / "fuzz-0.log"),
        "osunserialize_binary_fuzz_noasan": "/tmp/noasan_fuzz.log",
    }
    for s in active:
        log_path = log_map.get(s.name, "")
        if log_path:
            mon.update_from_log(s.name, log_path)
        stale = int(time.time() - s.last_cov_change) if s.last_cov_change else 0
        _log(
            f"  {s.name} (PID {s.pid}):\n"
            f"    cov={s.cov} ft={s.ft} corp={s.corp}\n"
            f"    execs={s.execs:,} exec/s={s.exec_s:,}\n"
            f"    crashes={s.crashes} stale={stale}s\n"
            f"    plateaued={'YES' if mon.is_plateaued(s.name) else 'no'}"
        )

    crashes = list(BASE_DIR.glob("crash-*"))
    _log(f"\nCrash artifacts: {len(crashes)}")


def cmd_diary(category=None):
    diary = ResearchDiary()
    diary.show(category=category, limit=30)


def cmd_triage():
    diary = ResearchDiary()
    triager = CrashTriager(diary)
    n = triager.triage_all()
    _log(f"Triaged {n} crash(es).")


# ── Main ─────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    BASE_DIR.mkdir(exist_ok=True)

    if "--diary" in sys.argv:
        cat = None
        idx = sys.argv.index("--diary")
        if idx + 1 < len(sys.argv):
            cat = sys.argv[idx + 1]
        cmd_diary(cat)
    elif "--status" in sys.argv:
        cmd_status()
    elif "--triage" in sys.argv:
        cmd_triage()
    elif "--help" in sys.argv or "-h" in sys.argv:
        print(__doc__)
    else:
        orch = Orchestrator()
        orch.run()
