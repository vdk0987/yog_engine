
import sys
from pathlib import Path
import pytest
import importlib.util
from unittest.mock import patch, Mock

# Make benchmark adapter accessible.
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "benchmarks" / "adapters"))

from stats import (
    percentile,
    summarize,
    summarize_runs,
    bootstrap_ci,
    sample_runs,
)


def test_percentile():
    samples = [100, 200, 300, 400, 500]

    assert percentile(samples, 0.50) == 300
    assert percentile(samples, 0.95) == 500


def test_summarize():
    samples = [1000, 2000, 3000]
    result = summarize(samples)

    assert result["samples"] == 3
    assert result["mean_us"] == 2.0
    assert result["p50_us"] == 2.0
    assert result["max_us"] == 3.0


def test_summarize_runs():
    runs = [
        [1000, 2000, 3000],
        [2000, 3000, 4000],
        [3000, 4000, 5000],
    ]

    result = summarize_runs(runs)

    assert result["runs"] == 3
    assert result["p50_us"] == 3.0
    assert len(result["run_p50_us"]) == 3
    assert result["ci_low_us"] <= result["ci_high_us"]


def test_bootstrap_ci_is_deterministic():
    samples = [1000, 2000, 3000, 4000, 5000]

    first = bootstrap_ci(samples)
    second = bootstrap_ci(samples)

    assert first == second
    assert first[0] <= first[1]


def test_bootstrap_ci_empty_samples():
    assert bootstrap_ci([]) == (0.0, 0.0)


def test_sample_runs_rejects_invalid_iterations():
    with pytest.raises(ValueError):
        sample_runs(lambda: True, iterations=0, warmup=1, runs=2)


def test_sample_runs_rejects_invalid_runs():
    with pytest.raises(ValueError):
        sample_runs(lambda: True, iterations=5, warmup=1, runs=0)


def test_c_benchmark_failure_reports_stderr():
    spec = importlib.util.spec_from_file_location(
        "compare",
        ROOT / "benchmarks" / "compare.py",
    )
    compare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compare)

    failed_process = Mock()
    failed_process.returncode = 1
    failed_process.stderr = "simulated C benchmark failure"

    rows = [{
        "label": "test-request",
        "actor": "alice",
        "action": "read",
        "resource": "document",
        "expected": "ALLOW",
    }]

    with patch.object(compare.subprocess, "run", return_value=failed_process):
        with pytest.raises(SystemExit, match="simulated C benchmark failure"):
            compare.bench_c_table(
                Path("fake-bench"),
                Path("fake-policy"),
                rows,
                runs=1,
                iterations=10,
            )
