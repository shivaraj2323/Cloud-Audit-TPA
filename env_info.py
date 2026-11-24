"""Record hardware / software environment used for timings -> results/env_info.json"""
import json, os, platform, sys, datetime


def collect():
    cpu = "unknown"
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    cpu = line.split(":", 1)[1].strip(); break
    except OSError:
        cpu = platform.processor() or "unknown"
    mem = None
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal"):
                    mem = round(int(line.split()[1]) / 1024 / 1024, 2); break
    except OSError:
        pass
    libs = {}
    for name in ("numpy", "matplotlib", "scipy"):
        try:
            libs[name] = __import__(name).__version__
        except Exception:
            libs[name] = None
    return {
        "date_utc": datetime.datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "cpu_model": cpu,
        "logical_cpus": os.cpu_count(),
        "threads_used_by_experiments": 1,
        "ram_gib": mem,
        "os": f"{platform.system()} {platform.release()}",
        "python": sys.version.split()[0],
        "python_implementation": platform.python_implementation(),
        "python_int_digit_bits": sys.int_info.bits_per_digit,
        "modular_arithmetic": "CPython built-in pow(base, exp, mod) on arbitrary-precision ints (no GMP/gmpy2, not constant-time)",
        "hash": "SHA-256 (hashlib), counter-mode expansion to |N|+64 bits (full-domain hash)",
        "timer": "time.perf_counter() (wall clock)",
        "libraries": libs,
    }


if __name__ == "__main__":
    os.makedirs("results", exist_ok=True)
    info = collect()
    json.dump(info, open("results/env_info.json", "w"), indent=2)
    print(json.dumps(info, indent=2))
