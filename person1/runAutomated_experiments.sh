
#!/bin/bash
set -euo pipefail

# Move to the project root
cd "$(dirname "$0")/.."

# File paths
SOURCE="person1/victimScript.c"
EXECUTABLE="person1/victim"
RESULTS="person1/results"

# Number of repetitions per mode
RUNS="${1:-5}"

# Validate number of runs
if ! [[ "$RUNS" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: Enter a positive number of runs."
    exit 1
fi

# Create results directory
mkdir -p "$RESULTS"

# Create the shared target if it does not exist
TARGET="victim/shared_target.bin"

mkdir -p "$(dirname "$TARGET")"

if [ ! -f "$TARGET" ]; then
    truncate -s 4096 "$TARGET"
    echo "Created shared memory target."
fi

# Compile victim program
echo "Compiling victim application..."
gcc -O0 -Wall -Wextra "$SOURCE" -o "$EXECUTABLE"

# Create unique results folder
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
OUTPUT="$RESULTS/$TIMESTAMP"
mkdir -p "$OUTPUT"

# Save experiment configuration
{
    echo "Setting,Value"
    echo "Repetitions_per_mode,$RUNS"
    echo "Modes,active_and_idle"
    echo "Start_timestamp,$TIMESTAMP"
} > "$OUTPUT/config.csv"

# Create experiment results summary
echo "run,mode,duration_seconds,exit_status,log_file" \
    > "$OUTPUT/results.csv"

# Run experiments
for MODE in active idle
do
    for ((i=1; i<=RUNS; i++))
    do
        echo "Running $MODE experiment $i"

        LOG="$OUTPUT/${MODE}_${i}.txt"

        # Record start time in nanoseconds
        START=$(date +%s%N)

        # Run victim and capture exit status
        if "$EXECUTABLE" "$MODE" > "$LOG" 2>&1; then
            STATUS=0
        else
            STATUS=$?
        fi

        # Record end time
        END=$(date +%s%N)

        # Calculate execution duration
        DURATION=$(awk -v start="$START" -v end="$END" \
            'BEGIN {printf "%.3f", (end-start)/1000000000}')

        # Save experiment result
        echo "$i,$MODE,$DURATION,$STATUS,$LOG" \
            >> "$OUTPUT/results.csv"

        echo "Completed: $MODE run $i (${DURATION}s, exit=$STATUS)"
    done
done

echo "All experiments completed."
echo "Results saved in: $OUTPUT"
