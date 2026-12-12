#!/bin/bash
# Structure-aware OSUnserializeBinary fuzzer — build and launch
# Run this on the MacBook Pro (M1 Max)
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORK_DIR="/tmp/binary_mutator_fuzz"
LLVM="/opt/homebrew/opt/llvm/bin/clang"

echo "=== OSUnserializeBinary Structure-Aware Fuzzer ==="
echo "Build dir: $WORK_DIR"
echo "Source: $SCRIPT_DIR/osunserialize_binary_mutator.c"

mkdir -p "$WORK_DIR/seeds" "$WORK_DIR/corpus" "$WORK_DIR/crashes"

# Check for Homebrew LLVM (has fuzzer runtime, unlike Xcode's clang)
if [ ! -x "$LLVM" ]; then
    echo "ERROR: Homebrew LLVM not found at $LLVM"
    echo "Install: brew install llvm"
    exit 1
fi

# Build with ASan + coverage + fuzzer
echo ""
echo "--- Building with ASan + libFuzzer ---"
"$LLVM" -g -O1 \
    -fsanitize=fuzzer,address \
    -framework IOSurface -framework CoreFoundation -framework IOKit \
    -o "$WORK_DIR/binary_mutator_fuzz_asan" \
    "$SCRIPT_DIR/osunserialize_binary_mutator.c"
echo "  Built: $WORK_DIR/binary_mutator_fuzz_asan"

# Build without ASan for speed (catches crashes, not memory errors)
echo ""
echo "--- Building without ASan (speed) ---"
"$LLVM" -g -O2 \
    -fsanitize=fuzzer \
    -framework IOSurface -framework CoreFoundation -framework IOKit \
    -o "$WORK_DIR/binary_mutator_fuzz_fast" \
    "$SCRIPT_DIR/osunserialize_binary_mutator.c"
echo "  Built: $WORK_DIR/binary_mutator_fuzz_fast"

# Generate seed corpus
echo ""
echo "--- Generating seed corpus ---"
"$WORK_DIR/binary_mutator_fuzz_fast" --generate-seeds "$WORK_DIR/seeds"

# Count existing corpus entries
corpus_count=$(find "$WORK_DIR/corpus" -type f 2>/dev/null | wc -l | tr -d ' ')
echo ""
echo "Existing corpus entries: $corpus_count"

# Launch ASan fuzzer (1 job, foreground for crash visibility)
echo ""
echo "--- Launching ASan fuzzer ---"
echo "Logs: $WORK_DIR/fuzz_asan.log"
echo "Crashes: $WORK_DIR/crashes/"
echo ""

nohup "$WORK_DIR/binary_mutator_fuzz_asan" \
    "$WORK_DIR/seeds" "$WORK_DIR/corpus" \
    -artifact_prefix="$WORK_DIR/crashes/" \
    -max_len=4096 \
    -timeout=5 \
    -rss_limit_mb=2048 \
    -jobs=2 \
    -workers=2 \
    > "$WORK_DIR/fuzz_asan.log" 2>&1 &
ASAN_PID=$!
echo "ASan fuzzer PID: $ASAN_PID"

# Launch fast fuzzer (more throughput, catches panics)
nohup "$WORK_DIR/binary_mutator_fuzz_fast" \
    "$WORK_DIR/seeds" "$WORK_DIR/corpus" \
    -artifact_prefix="$WORK_DIR/crashes/" \
    -max_len=4096 \
    -timeout=5 \
    -jobs=2 \
    -workers=2 \
    > "$WORK_DIR/fuzz_fast.log" 2>&1 &
FAST_PID=$!
echo "Fast fuzzer PID: $FAST_PID"

echo ""
echo "=== Fuzzers running ==="
echo "Monitor: tail -f $WORK_DIR/fuzz_asan.log"
echo "Crashes: ls $WORK_DIR/crashes/"
echo "Status:  ps aux | grep binary_mutator"
echo ""
echo "To stop: kill $ASAN_PID $FAST_PID"
