"""Regression checks for the local benchmark's measured outcomes."""

from pathlib import Path

from benchmarks.run_benchmarks import run_benchmarks


def test_benchmark_metrics_count_redaction_and_containment_separately(
    tmp_path: Path,
) -> None:
    results = run_benchmarks(output_path=tmp_path / "results.json")
    metrics = results["metrics"]

    assert metrics["total_cases"] == 28
    assert metrics["true_positives"] == 18
    assert metrics["false_negatives"] == 0
    assert metrics["false_positives"] == 0
    assert metrics["sanitization_accuracy"] == 0.9444
    assert metrics["mitigation_accuracy"] == 1.0
    assert (tmp_path / "results.json").is_file()
