# Person 1 — Victim Application and Experiment Automation

## 1. Overview

My responsibility for the Cache-Timing Side Channel + Detector project is to develop the victim application and automate the experiments.

The victim application creates controlled memory-access activity that Person 2 can observe during the cache-timing experiment.

The automation script handles compiling the victim, running repeated tests, recording execution times, and saving results. This makes the experiments easier to repeat without manually restarting the program.

## 2. Project Files

```text
Comp755FinalProject/
├── person1/
│   ├── victimScript.c
│   ├── victim
│   ├── runAutomated_experiments.sh
│   ├── results/
│   └── README.md
├── victim/
│   └── shared_target.bin
├── person2/
├── person3/
├── person4/
└── README.md
```

| File | Purpose |
|---|---|
| `victimScript.c` | Source code for the victim application |
| `victim` | Executable created after compilation |
| `runAutomated_experiments.sh` | Script that compiles and runs experiments |
| `shared_target.bin` | 4 KB file mapped into memory by the victim |
| `results/` | Contains saved experiment logs and CSV files |
| `README.md` | Documents my implementation and testing |

## 3. Victim Application

### Purpose

The victim application simulates memory activity so our team can observe how different access patterns affect CPU cache behavior.

The program uses a shared file called `shared_target.bin`. It opens this file and maps it into memory using `mmap()`.

This allows the victim and Person 2's attacker to map the same file during the experiment.

### Operating Modes

The victim supports two modes:

**Active Mode**

The victim repeatedly accesses a memory location in the shared target.

```bash
./person1/victim active
```

Expected output:

```text
Victim started in active mode
Total memory accesses: 5000
```

**Idle Mode**

The victim runs without intentionally accessing the shared memory target.

```bash
./person1/victim idle
```

Expected output:

```text
Victim started in idle mode
Total memory accesses: 0
```

These two modes provide different behaviors for comparison.

### How the Victim Works

1. Opens `victim/shared_target.bin`.
2. Maps the file into memory using `mmap()`.
3. Determines whether the selected mode is active or idle.
4. Performs the corresponding behavior.
5. Displays the total number of target memory accesses.
6. Releases the memory mapping and exits.

The current victim runs 5,000 iterations with a short delay between iterations.

## 4. Experiment Automation

### Purpose

Running every experiment manually would take more time and could cause inconsistencies.

I created `runAutomated_experiments.sh` to automatically compile the victim and repeat experiments using the same procedure.

### How the Script Works

**Step 1 — Set file paths**

The script identifies the victim source code, executable, and results directory.

**Step 2 — Choose repetitions**

The script accepts a number indicating how many times each mode should run.

If no number is provided, the default is five repetitions per mode.

**Step 3 — Check the shared target**

The script checks whether `victim/shared_target.bin` exists. If it is missing, the script creates a 4 KB file.

**Step 4 — Compile the victim**

GCC compiles `victimScript.c` into an executable.

**Step 5 — Create a results directory**

The script creates a timestamped directory so each batch has its own output files.

**Step 6 — Run the experiments**

The script runs the victim in active mode and idle mode, repeating each mode the requested number of times.

**Step 7 — Record results**

For each run, the script records the execution duration, exit status, operating mode, and log-file location.

**Step 8 — Finish**

After completing all experiments, the script displays the directory containing the results.

## 5. How to Run the Automation

Open Ubuntu WSL and navigate to the project:

```bash
cd ~/Comp755FinalProject
```

Give the script permission to execute:

```bash
chmod +x person1/runAutomated_experiments.sh
```

Run three experiments per mode:

```bash
./person1/runAutomated_experiments.sh 3
```

This performs six experiments total.

To use the default of five repetitions per mode:

```bash
./person1/runAutomated_experiments.sh
```

The script compiles the victim automatically, so no separate compilation command is needed.

## 6. Experiment Configuration and Results

The script creates a separate folder for each experiment batch.

Example:

```text
person1/results/
└── 20261201_084315/
    ├── config.csv
    ├── results.csv
    ├── active_1.txt
    └── idle_1.txt
```

### Configuration File

`config.csv` records the experiment settings.

Example:

```csv
Setting,Value
Repetitions_per_mode,1
Modes,active_and_idle
Start_timestamp,20261201_084315
```

This helps us identify which settings were used for each experiment batch.

### Results File

`results.csv` records information from each individual run.

| Column | Meaning |
|---|---|
| `run` | Experiment repetition number |
| `mode` | Active or idle |
| `duration_seconds` | Time required to complete the run |
| `exit_status` | Program termination status |
| `log_file` | Location of the program's output |

An exit status of `0` indicates the program completed successfully. A nonzero exit status indicates an error.

### Verified Test Results

On December 1, 2026, I tested the script with one repetition per mode.

| Mode | Duration | Exit Status |
|---|---:|---:|
| Active | 6.105 seconds | 0 |
| Idle | 6.196 seconds | 0 |

Both experiments completed successfully.

I also tested what happens when the shared target file is missing. The script successfully created the file and completed both experiments.

These tests confirm that the victim application and experiment automation work for the current standalone configuration.

They do not establish cache-attack success or detector accuracy.

## 7. Integration Preparation

The automation currently runs Person 1's victim application. Later, it will coordinate the programs developed by the other team members.

Each person remains responsible for implementing their own component.

### Person 2 — Attacker

Person 2 develops the Flush+Reload attacker.

My automation will eventually launch the victim and attacker at the appropriate times so their execution overlaps.

Person 2 remains responsible for cache flushing, timing measurements, and attack behavior.

### Person 3 — Performance Monitoring

Person 3 develops the performance-counter monitoring component.

My automation will launch Person 3's existing monitoring script and save its output alongside the experiment results.

Person 3 remains responsible for hardware counter selection, measurements, data processing, and performance analysis.

### Person 4 — Detector

Person 4 develops the detector.

After performance measurements are available, my automation will invoke Person 4's detector using the agreed-upon input format.

Person 4 remains responsible for detection rules, classification, threshold tuning, and evaluation.

### Planned Integration Workflow

```text
Person 1: Experiment Automation
              |
              v
       Start victim
              |
              v
       Start attacker
       (overlapping)
              |
              v
    Coordinate monitoring
              |
              v
       Save measurements
              |
              v
        Run detector
              |
              v
        Save predictions
              |
              v
       Repeat experiments
```

The workflow above describes the planned integration, not functionality that has already been implemented.

### Required Agreements Before Integration

Before connecting the programs, the team needs to agree on:

- Executable names and file paths.
- Command-line arguments for each program.
- Shared target file and memory offset.
- Experiment duration and startup coordination.
- Monitoring output format.
- Detector input and output format.
- How processes should be stopped after each run.

These interfaces allow me to integrate the components without modifying my teammates' algorithms.

## 8. Current Limitations

The current automation only runs the victim application.

It does not yet run the attacker, monitor hardware performance counters, or invoke the detector.

The victim has only two basic operating modes, and additional coordination may be necessary for reliable cache-timing measurements.

The current tests were conducted in Ubuntu WSL2. Final hardware-counter experiments must be verified in the course-approved Linux environment because WSL2 may not expose the required performance counters.

## 9. Completed Work and Next Steps

**Completed**

- Developed and tested the victim application.
- Implemented active and idle modes.
- Created experiment automation.
- Added automatic compilation.
- Added shared-target file creation.
- Added repeated experiment execution.
- Added execution-duration and exit-status recording.
- Saved experiment configuration and logs.
- Verified successful experiment execution.
- Pushed the automation script to the Person 1 GitHub branch.

**Remaining**

- Agree on integration interfaces with Persons 2, 3, and 4.
- Extend the runner to launch the completed team components.
- Test the complete experiment workflow.
- Verify results and reproducibility in the approved environment.
- Document final integration results.

## 10. Conclusion

My contribution provides the victim application and an automated process for running repeatable experiments.

The victim generates controlled memory activity, while the automation script compiles the program, executes repeated tests, and saves the results.

Once the remaining components are integrated, the same automation framework will help the team run and evaluate the complete Cache-Timing Side Channel + Detector project.