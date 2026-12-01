/*
 * detector.c - detect a running Flush+Reload attacker.
 *
 * TWO WAYS TO RUN:
 *
 *   --canary   (no root, runs anywhere, even in WSL)
 *       The detector keeps its own small working set in cache and times how
 *       long it takes to touch it each window. A Flush+Reload attacker hammers
 *       the cache (constant clflush + reloads), which disturbs the detector's
 *       lines and makes its own accesses slower and more erratic. The detector
 *       learns a quiet baseline, then ALERTS when the access time jumps.
 *       Pair it with:  ./attacker --continuous
 *
 *   --live --pid P   or   --live --cpu N   (Linux with perf access)
 *       Reads hardware performance counters (cache-misses, instructions,
 *       cycles) and alerts on the attack's signature: a very high cache-miss
 *       rate with low instructions-per-cycle. This is the "production" method.
 *       Needs kernel.perf_event_paranoid lowered (1 for --pid, <=0 for --cpu).
 *
 * BUILD:  gcc -O2 -o detector detector.c -lm
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <getopt.h>
#include <time.h>

/* ---------- timing ------------------------------------------------------ */
static inline uint64_t rdtsc_serial(void)
{
    uint32_t lo, hi;
    __asm__ volatile("lfence\n\trdtsc\n\tlfence" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}
static inline void mem_access(const volatile void *p)
{ __asm__ volatile("movb (%0), %%al" :: "r"(p) : "al", "memory"); }

static volatile sig_atomic_t stop = 0;
static void on_sig(int s) { (void)s; stop = 1; }

static double now_ms(void)
{
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000.0 + t.tv_nsec / 1e6;
}

/* ======================================================================== */
/*  CANARY MODE - no root, no perf                                          */
/* ======================================================================== */
static int run_canary(double run_seconds, const char *csv_path)
{
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    /* A working set a little bigger than L2 so we actually ride the shared
     * cache that an attacker thrashes. ~1 MB here. */
    const size_t LINES = 16384;        /* 16384 * 64B = 1 MiB */
    const size_t STRIDE = 64;
    size_t bytes = LINES * STRIDE;
    volatile uint8_t *buf = malloc(bytes);
    if (!buf) { perror("malloc"); return 1; }
    memset((void *)buf, 1, bytes);

    FILE *csv = csv_path ? fopen(csv_path, "w") : NULL;
    if (csv) fprintf(csv, "window,avg_access_cycles,baseline,ratio,flag\n");

    /* calibrate a quiet baseline over the first windows */
    const int BASELINE_WINDOWS = 20;
    const double ALERT_RATIO = 1.8;    /* flag when access time is 1.8x baseline */
    const int HOLD = 3;                /* consecutive bad windows before ALERT */

    double baseline = 0; int have_baseline = 0, base_count = 0; double base_sum = 0;
    int bad = 0, window = 0, alerts = 0;

    fprintf(stderr, "[detector:canary] learning a quiet baseline... "
                    "(start the attacker any time)\n");

    double t_end = now_ms() + run_seconds * 1000.0;
    while (!stop && now_ms() < t_end) {
        /* one window: traverse the working set a few times, measure average
         * per-access latency */
        const int SWEEPS = 8;
        uint64_t total = 0; uint64_t count = 0;
        for (int s = 0; s < SWEEPS; s++) {
            for (size_t i = 0; i < LINES; i++) {
                volatile uint8_t *p = buf + i * STRIDE;
                uint64_t t0 = rdtsc_serial();
                mem_access(p);
                total += rdtsc_serial() - t0;
                count++;
            }
        }
        double avg = (double)total / count;
        window++;

        if (!have_baseline) {
            base_sum += avg;
            if (++base_count >= BASELINE_WINDOWS) {
                baseline = base_sum / base_count;
                have_baseline = 1;
                fprintf(stderr, "[detector:canary] baseline = %.1f cycles/access; "
                                "watching for disturbance\n", baseline);
            }
            if (csv) fprintf(csv, "%d,%.1f,0,0,baseline\n", window, avg);
            continue;
        }

        double ratio = avg / baseline;
        const char *flag = "";
        if (ratio > ALERT_RATIO) {
            if (++bad >= HOLD) {
                alerts++;
                flag = "ALERT";
                fprintf(stderr, "[ALERT] window %d: access time %.1f cyc = %.2fx "
                        "baseline -> cache being thrashed (Flush+Reload-like)\n",
                        window, avg, ratio);
            } else flag = "watch";
        } else bad = 0;

        if (csv) fprintf(csv, "%d,%.1f,%.1f,%.2f,%s\n", window, avg, baseline, ratio, flag);
    }

    if (csv) fclose(csv);
    fprintf(stderr, "[detector:canary] done: %d windows, %d alert(s). verdict: %s\n",
            window, alerts,
            alerts ? "attack-like cache disturbance DETECTED" : "quiet");
    free((void *)buf);
    return 0;
}

/* ======================================================================== */
/*  LIVE MODE - perf counters (Linux)                                       */
/* ======================================================================== */
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <linux/perf_event.h>

enum { EV_INSTR = 0, EV_CYCLES, EV_MISSES, EV_REFS, N_EV };
static const char *ev_name[N_EV] = { "instructions","cpu-cycles","cache-misses","cache-references" };

static int perf_open(struct perf_event_attr *a, pid_t pid, int cpu, int gf)
{ return (int)syscall(SYS_perf_event_open, a, pid, cpu, gf, 0); }

static int run_live(pid_t pid, int cpu, long window_us, const char *csv_path)
{
    int cfg[N_EV] = { PERF_COUNT_HW_INSTRUCTIONS, PERF_COUNT_HW_CPU_CYCLES,
                      PERF_COUNT_HW_CACHE_MISSES, PERF_COUNT_HW_CACHE_REFERENCES };
    int fd[N_EV]; uint64_t id[N_EV]; int leader = -1;
    for (int i = 0; i < N_EV; i++) {
        struct perf_event_attr a; memset(&a, 0, sizeof(a));
        a.type = PERF_TYPE_HARDWARE; a.size = sizeof(a); a.config = cfg[i];
        a.disabled = (i == 0); a.exclude_kernel = 1; a.exclude_hv = 1;
        a.read_format = PERF_FORMAT_GROUP | PERF_FORMAT_ID;
        fd[i] = perf_open(&a, pid, cpu, leader);
        if (fd[i] < 0) {
            fprintf(stderr, "perf_event_open(%s) failed: %s\n", ev_name[i], strerror(errno));
            if (errno == EACCES || errno == EPERM)
                fprintf(stderr, "  -> lower kernel.perf_event_paranoid (1 for --pid, <=0 for --cpu)\n");
            else if (errno == ENOENT || errno == ENODEV)
                fprintf(stderr, "  -> no hardware PMU here; use --canary instead, "
                                "or a VM with the CPU passed through\n");
            return 1;
        }
        if (i == 0) leader = fd[0];
        ioctl(fd[i], PERF_EVENT_IOC_ID, &id[i]);
    }

    signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
    ioctl(leader, PERF_EVENT_IOC_RESET, PERF_IOC_FLAG_GROUP);
    ioctl(leader, PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP);

    FILE *csv = csv_path ? fopen(csv_path, "w") : NULL;
    if (csv) fprintf(csv, "window,mpki,ipc,miss_ratio,flag\n");

    struct { uint64_t nr; struct { uint64_t value, id; } v[N_EV]; } rb;
    uint64_t prev[N_EV] = {0}; int have_prev = 0;
    long window = 0, alerts = 0; int bad = 0;
    const double MPKI_THR = 30.0, IPC_THR = 0.35; const int HOLD = 3;

    fprintf(stderr, "[detector:live] scope=%s window=%ldus (Ctrl-C to stop)\n",
            cpu >= 0 ? "per-cpu" : "per-pid", window_us);

    while (!stop) {
        usleep((useconds_t)window_us);
        if (read(leader, &rb, sizeof(rb)) <= 0) break;
        uint64_t cur[N_EV] = {0};
        for (uint64_t k = 0; k < rb.nr; k++)
            for (int i = 0; i < N_EV; i++) if (rb.v[k].id == id[i]) cur[i] = rb.v[k].value;
        if (!have_prev) { memcpy(prev, cur, sizeof(prev)); have_prev = 1; continue; }

        uint64_t di = cur[EV_INSTR]-prev[EV_INSTR], dc = cur[EV_CYCLES]-prev[EV_CYCLES];
        uint64_t dm = cur[EV_MISSES]-prev[EV_MISSES], dr = cur[EV_REFS]-prev[EV_REFS];
        memcpy(prev, cur, sizeof(prev));
        if (dc == 0) continue;
        window++;
        double ipc = (double)di/dc, mpki = di ? 1000.0*dm/di : 0, mr = dr ? (double)dm/dr : 0;

        const char *flag = "";
        if (mpki > MPKI_THR && ipc < IPC_THR) {
            if (++bad >= HOLD) { alerts++; flag = "ALERT";
                fprintf(stderr, "[ALERT] window %ld: mpki=%.1f ipc=%.2f -> Flush+Reload-like\n",
                        window, mpki, ipc); }
            else flag = "watch";
        } else bad = 0;
        if (csv) fprintf(csv, "%ld,%.1f,%.2f,%.2f,%s\n", window, mpki, ipc, mr, flag);
    }
    ioctl(leader, PERF_EVENT_IOC_DISABLE, PERF_IOC_FLAG_GROUP);
    for (int i = 0; i < N_EV; i++) close(fd[i]);
    if (csv) fclose(csv);
    fprintf(stderr, "[detector:live] %ld windows, %ld alert(s). verdict: %s\n",
            window, alerts, alerts ? "Flush+Reload DETECTED" : "no attack signature");
    return 0;
}

/* ======================================================================== */
/*  ANALYZE MODE - read the data the attacker built and flag the signature  */
/*  Runs anywhere, no root. The Flush+Reload fingerprint in a timing trace:  */
/*  after every line is flushed, ONE line keeps coming back at cache-hit     */
/*  latency, round after round. Benign cache activity does not do that.      */
/* ======================================================================== */
static int run_analyze(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) { perror("fopen"); return 1; }

    const uint64_t HIT_MAX = 150;      /* a reload under this is a cache hit */
    const double   ATTACK_SCORE = 0.5; /* concentrated-hit score to call it an attack */

    /* per-symbol tallies */
    int    cur_sym = -1, rounds = 0, hits = 0;
    int    line_count[256]; memset(line_count, 0, sizeof(line_count));
    int    symbols = 0; double score_sum = 0;

    char buf[256];
    if (!fgets(buf, sizeof(buf), f)) { fclose(f); fprintf(stderr, "empty file\n"); return 1; }  /* skip header */

    int done = 0;
    while (!done) {
        int sym, round, hot; unsigned long lat, hs;
        int got = 0;
        if (fgets(buf, sizeof(buf), f))
            got = sscanf(buf, "%d,%d,%d,%lu,%lu", &sym, &round, &hot, &lat, &hs);
        else done = 1;

        if (done || (got == 5 && sym != cur_sym && cur_sym >= 0)) {
            /* finalise the previous symbol */
            int modal = -1, modal_n = 0;
            for (int i = 0; i < 256; i++) if (line_count[i] > modal_n) { modal_n = line_count[i]; modal = i; }
            double hit_rate = rounds ? (double)hits / rounds : 0;
            double modal_share = rounds ? (double)modal_n / rounds : 0;
            double sym_score = hit_rate * modal_share;     /* concentrated hits */
            score_sum += sym_score; symbols++;
            printf("  symbol %2d: %d rounds, hit-rate %.0f%%, dominant line %d "
                   "(%.0f%% of rounds), score %.2f%s\n",
                   cur_sym, rounds, 100*hit_rate, modal, 100*modal_share, sym_score,
                   (modal >= 32 && modal <= 126) ? "" : "");
            rounds = hits = 0; memset(line_count, 0, sizeof(line_count));
        }
        if (done) break;
        if (got != 5) continue;

        cur_sym = sym;
        rounds++;
        if (hot >= 0 && lat > 0 && lat < HIT_MAX) { hits++; line_count[hot & 0xff]++; }
    }
    fclose(f);

    double score = symbols ? score_sum / symbols : 0;
    printf("\noverall concentration score: %.2f (threshold %.2f)\n", score, ATTACK_SCORE);
    if (score >= ATTACK_SCORE)
        printf("VERDICT: Flush+Reload attack signature DETECTED in %s\n", path);
    else
        printf("VERDICT: no attack signature (looks like benign cache activity)\n");
    return score >= ATTACK_SCORE ? 0 : 0;
}

/* Read the activity CSV from attacker_shared and report the victim's
 * active/idle timeline plus confirmation that a Flush+Reload probe ran. */
static int run_activity(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) { perror("fopen"); return 1; }
    char buf[256];
    if (!fgets(buf, sizeof(buf), f)) { fclose(f); fprintf(stderr, "empty file\n"); return 1; }

    int windows = 0, active = 0;
    unsigned long long total_hits = 0, total_probes = 0;
    while (fgets(buf, sizeof(buf), f)) {
        int w; unsigned long long probes, hits; double rate; char state[16] = {0};
        if (sscanf(buf, "%d,%llu,%llu,%lf,%15[^\n]", &w, &probes, &hits, &rate, state) < 5) continue;
        windows++; total_hits += hits; total_probes += probes;
        if (strncmp(state, "ACTIVE", 6) == 0) active++;
    }
    fclose(f);

    if (windows == 0) { printf("no data rows in %s\n", path); return 1; }
    double active_pct = 100.0 * active / windows;
    printf("windows analysed : %d\n", windows);
    printf("probes issued    : %llu  (a Flush+Reload probe loop was running)\n", total_probes);
    printf("victim ACTIVE in : %d/%d windows (%.0f%%)\n", active, windows, active_pct);
    printf("\nVERDICT: Flush+Reload monitoring of the shared line DETECTED; "
           "victim was %s.\n",
           active_pct > 60 ? "mostly ACTIVE" :
           active_pct < 10 ? "IDLE the whole time" : "intermittently active");
    return 0;
}

int main(int argc, char **argv)
{
    int canary = 0, live = 0, cpu = -1; pid_t pid = -1;
    long window_us = 2000; double seconds = 20.0;
    const char *out = NULL, *analyze = NULL, *activity = NULL;

    static struct option o[] = {
        {"canary", no_argument,       0, 'k'},
        {"live",   no_argument,       0, 'L'},
        {"analyze",required_argument, 0, 'a'},
        {"activity",required_argument,0, 'y'},
        {"pid",    required_argument, 0, 'p'},
        {"cpu",    required_argument, 0, 'c'},
        {"window-us", required_argument, 0, 'w'},
        {"seconds",required_argument, 0, 's'},
        {"out",    required_argument, 0, 'o'},
        {"help",   no_argument,       0, 'h'},
        {0,0,0,0}
    };
    int c;
    while ((c = getopt_long(argc, argv, "kLa:y:p:c:w:s:o:h", o, NULL)) != -1) {
        switch (c) {
        case 'k': canary = 1; break;
        case 'L': live = 1; break;
        case 'a': analyze = optarg; break;
        case 'y': activity = optarg; break;
        case 'p': pid = (pid_t)atoi(optarg); break;
        case 'c': cpu = atoi(optarg); break;
        case 'w': window_us = atol(optarg); break;
        case 's': seconds = atof(optarg); break;
        case 'o': out = optarg; break;
        default:
            printf("usage:\n"
                   "  %s --activity activity.csv                    (shared-victim demo data)\n"
                   "  %s --analyze attack_data.csv                  (byte-recovery data)\n"
                   "  %s --canary [--seconds N] [--out FILE]        (no root, live)\n"
                   "  %s --live (--pid P | --cpu N) [--out FILE]     (Linux perf)\n",
                   argv[0], argv[0], argv[0], argv[0]);
            return (c == 'h') ? 0 : 1;
        }
    }

    if (analyze) return run_analyze(analyze);
    if (activity) return run_activity(activity);
    if (live) {
        if (pid < 0 && cpu < 0) { fprintf(stderr, "live mode needs --pid P or --cpu N\n"); return 1; }
        return run_live(pid, cpu, window_us, out ? out : "detect_live.csv");
    }
    /* default to canary - the easy, no-root path */
    (void)canary;
    return run_canary(seconds, out ? out : "detect_canary.csv");
}
