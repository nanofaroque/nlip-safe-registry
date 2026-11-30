import sys

import pytest

from bench import run_bench
from safereg.benchmark import load_results


def test_offline_benchmark_fails_on_missing_input(tmp_path, monkeypatch):
    monkeypatch.setattr(run_bench, "CACHE", tmp_path)
    with pytest.raises(FileNotFoundError, match="Offline"):
        run_bench.fetch("text_attack_test.json", offline=True)


def test_benchmark_does_not_silently_skip_missing_inputs_or_dependencies(tmp_path, monkeypatch):
    monkeypatch.setattr(run_bench, "ROOT", tmp_path)
    with pytest.raises(FileNotFoundError):
        run_bench.heldout_samples()
    monkeypatch.setitem(sys.modules, "pyarrow.parquet", None)
    with pytest.raises(RuntimeError, match="requires pyarrow"):
        run_bench.deepset_samples("test")
    with pytest.raises(ValueError, match="empty"):
        run_bench.evaluate([])


def test_packaged_benchmark_is_available_independent_of_working_directory(client, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    response = client.get("/api/benchmarks")
    assert response.status_code == 200
    result = response.json()
    assert result["n"] == sum(row["pos"] + row["neg"] for row in result["by_dataset"].values())
    assert result["metadata"]["evaluation"] == "detector-regression"
    assert result["detector_matches"] is True
    monkeypatch.setattr("safereg.benchmark.detector_fingerprints", lambda: {})
    assert load_results()["detector_matches"] is False
