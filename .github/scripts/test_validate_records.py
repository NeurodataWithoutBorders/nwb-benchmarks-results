"""Tests of validate_records.py on small record trees. Run with: python3 .github/scripts/test_validate_records.py"""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import validate_records

TIMESTAMP = "2026-12-01-10-20-30"
LATER_TIMESTAMP = "2026-12-02-10-20-30"
NO_ID = "0" * 40
PYNWB = {"name": "pynwb", "version": "3.1.2", "build": "pypi_0", "channel": "pypi"}
CONDA = {"name": "conda", "version": "25.1.1", "build": "py310_0", "channel": "conda-forge"}
TRACKED = "network_tracking_remote_slicing.HDF5PyNWBROS3ContinuousSliceBenchmark.track_network_during_slice"
FILE_READING = "network_tracking_remote_file_reading"


class ValidateRecordsTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        self.root = Path(temporary_directory.name)
        for folder in ("results", "machines", "environments"):
            (self.root / folder).mkdir()

        # A minimal valid tree: one machine, one environment and one results file that refers to them
        self.environment_id = self.add_environment([PYNWB])
        self.machine_id = self.add_machine()
        self.results_path = self.add_results()

    # --- Building records ---

    def write(self, path: str, content: Any) -> str:
        text = content if isinstance(content, str) else json.dumps(content, indent=1)
        (self.root / path).write_text(text, encoding="utf-8")
        return path

    def add_environment(self, packages: list[dict[str, str]], **runtime: Any) -> str:
        environment = {"runtime": {"conda_available": True, **runtime}, "3.13.0 | packaged by conda-forge": packages}
        environment_id = validate_records.compute_id(environment)
        self.write(f"environments/environment-{environment_id}.json", environment)
        return environment_id

    def add_machine(self, name: str = "bench", cpu_count: int = 8) -> str:
        machine = {"name": name, "version": "1.4.1", "os": {"cpu_count": cpu_count}}
        machine_id = validate_records.compute_id({**machine, "name": ""})
        self.write(f"machines/machine-{machine_id}.json", machine)
        return machine_id

    def results_record(self, **changes: Any) -> dict[str, Any]:
        record = {
            "database_version": "5.0.0",
            "timestamp": TIMESTAMP,
            "commit_hash": "abc1234",
            "environment_id": self.environment_id,
            "machine_id": self.machine_id,
            "results": {"time_remote_slicing.Benchmark.time_slice": {"{'name': 'Case'}": [1.5, 1.6]}},
        }
        return {**record, **changes}

    def add_results(self, **changes: Any) -> str:
        """Add a results file whose name fits its content."""
        record = self.results_record(**changes)
        name = (
            f"timestamp-{record['timestamp']}_environment-{record['environment_id']}"
            f"_machine-{record['machine_id']}_results.json"
        )
        return self.write(f"results/{name}", record)

    def add_tracking(self, packet_counts: list[int], benchmark: str = TRACKED, **changes: Any) -> str:
        cases = {
            f"{{'name': 'Case{index}'}}": {"total_traffic_in_number_of_web_packets": packet_count}
            for index, packet_count in enumerate(packet_counts)
        }
        return self.add_results(results={benchmark: cases}, **changes)

    # --- Running the check ---

    def run_check(self, **environment_variables: str) -> tuple[int, list[str]]:
        """The exit code and the lines printed, apart from the environment variables of the run these tests are in."""
        variables = {name: value for name, value in os.environ.items() if not name.startswith("GITHUB_")}
        output = io.StringIO()
        with mock.patch.dict(os.environ, {**variables, **environment_variables}, clear=True):
            with contextlib.redirect_stdout(output):
                exit_code = validate_records.main([str(self.root)])
        return exit_code, output.getvalue().splitlines()

    def assert_passes(self) -> list[str]:
        exit_code, lines = self.run_check()
        self.assertEqual([line for line in lines if line.startswith("error")], [])
        self.assertEqual(exit_code, 0)
        return lines

    def assert_errors(self, *expected: tuple[str, str]) -> None:
        """The check fails with exactly these errors, each given as the file it names and a part of its reason."""
        exit_code, lines = self.run_check()
        errors = [line for line in lines if line.startswith("error")]
        self.assertEqual(len(errors), len(expected), errors)
        for path, reason in expected:
            matching = [error for error in errors if error.startswith(f"error: {path}: ") and reason in error]
            self.assertEqual(len(matching), 1, f"{path}: {reason} not in {errors}")
        self.assertEqual(exit_code, 1)
        self.assertIn(f"{len(expected)} error(s)", lines[-1])

    # --- Tests ---

    def test_valid_tree_passes(self) -> None:
        lines = self.assert_passes()
        self.assertEqual(
            lines[-1],
            "Checked 1 results files, 1 machine files and 1 environment files: 0 error(s), 0 warning(s).",
        )

    def test_id_follows_the_rule_of_nwb_benchmarks(self) -> None:
        # The SHA-1 of {"a": {"d": 1, "c": 2}, "b": "\u00e9"}, which is sorted at the top level only
        content = {"b": "é", "a": {"d": 1, "c": 2}}
        self.assertEqual(validate_records.compute_id(content), "8d656ad9b3944d8957c67324fba5e18ffcbbbf97")

    def test_missing_folder_fails(self) -> None:
        (self.root / self.results_path).unlink()
        (self.root / "results").rmdir()
        self.assert_errors(("results", "does not exist"))

    # Strict JSON

    def test_malformed_json_fails_in_every_folder(self) -> None:
        self.assert_errors(
            *[
                (self.write(path, text), "is not valid JSON")
                for path, text in {
                    "results/truncated.json": '{"database_version": "5.0.0", ',
                    "results/empty.json": "",
                    "machines/broken.json": "{'version': '1.4.1'}",
                    "environments/broken.json": "<<<<<<< HEAD",
                }.items()
            ]
        )

    def test_constants_that_json_does_not_have_fail(self) -> None:
        for constant in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(constant):
                self.write(self.results_path, f'{{"database_version": "2.0.0", "results": [{constant}]}}')
                self.assert_errors((self.results_path, f"{constant} is not allowed"))

    def test_file_that_is_not_utf_8_fails(self) -> None:
        (self.root / "machines/latin.json").write_bytes(b'{"name": "caf\xe9"}')
        self.assert_errors(("machines/latin.json", "is not valid JSON"))

    def test_other_entries_fail(self) -> None:
        self.write("results/notes.txt", "{}")
        (self.root / "machines/more").mkdir()
        self.write("environments/list.json", "[]")
        self.assert_errors(
            ("results/notes.txt", "is not a .json file"),
            ("machines/more", "is not a .json file"),
            ("environments/list.json", "is not a JSON object"),
        )

    def test_unreadable_file_that_results_refer_to_is_reported_once(self) -> None:
        environment_path = self.write(f"environments/environment-{self.environment_id}.json", "{")
        self.assert_errors((environment_path, "is not valid JSON"))

    # File names

    def test_file_name_of_another_form_fails(self) -> None:
        for path in (
            self.results_path,
            f"machines/machine-{self.machine_id}.json",
            f"environments/environment-{self.environment_id}.json",
        ):
            with self.subTest(path):
                copy = path.replace(".json", " (1).json")
                self.write(copy, (self.root / path).read_text(encoding="utf-8"))
                self.assert_errors((copy, "the file name does not match"))
                (self.root / copy).unlink()

    # Keys and values of a results file

    def test_missing_keys_fail(self) -> None:
        record = self.results_record()
        del record["commit_hash"], record["machine_id"]
        self.write(self.results_path, record)
        self.assert_errors((self.results_path, "lacks commit_hash, machine_id"))

    def test_values_that_differ_from_the_file_name_fail(self) -> None:
        other_ids = {
            "timestamp": LATER_TIMESTAMP,
            "environment_id": self.add_environment([PYNWB, CONDA]),
            "machine_id": self.add_machine(cpu_count=16),
        }
        for key, value in other_ids.items():
            with self.subTest(key):
                self.write(self.results_path, self.results_record(**{key: value}))
                self.assert_errors((self.results_path, f"the {key} is '{value}', but the file name says"))

    def test_empty_results_fail(self) -> None:
        self.write(self.results_path, self.results_record(results={}))
        self.assert_errors((self.results_path, "holds no results"))

    def test_missing_or_unreadable_versions_fail(self) -> None:
        results_path = self.write("results/no_version.json", {"timestamp": TIMESTAMP})
        self.write(self.results_path, self.results_record(database_version=5))
        machine_path = self.write("machines/no_version.json", {"name": "bench"})
        self.assert_errors(
            (results_path, "has neither a database_version nor a version"),
            (self.results_path, "the database_version is 5"),
            (machine_path, "the version is None"),
        )

    # References

    def test_missing_environment_and_machine_files_fail(self) -> None:
        path = self.add_results(environment_id=NO_ID, machine_id=NO_ID)
        self.assert_errors(
            (path, f"refers to environments/environment-{NO_ID}.json, which does not exist"),
            (path, f"refers to machines/machine-{NO_ID}.json, which does not exist"),
        )

    def test_machine_without_results_passes(self) -> None:
        self.add_machine(cpu_count=16)
        self.assert_passes()

    # IDs

    def test_content_that_does_not_fit_the_id_fails(self) -> None:
        for path in (
            f"machines/machine-{self.machine_id}.json",
            f"environments/environment-{self.environment_id}.json",
        ):
            with self.subTest(path):
                original = (self.root / path).read_text(encoding="utf-8")
                self.write(path, {**json.loads(original), "runtime": "edited"})
                self.assert_errors((path, "is not the checksum of the content"))
                self.write(path, original)

    def test_renamed_machine_passes(self) -> None:
        self.assertEqual(self.add_machine(name="another name"), self.machine_id)
        self.assert_passes()

    # pynwb

    def test_environment_without_pynwb_fails_once(self) -> None:
        environment_id = self.add_environment([CONDA])
        self.add_results(environment_id=environment_id)
        self.add_results(environment_id=environment_id, timestamp=LATER_TIMESTAMP)
        self.assert_errors((f"environments/environment-{environment_id}.json", "does not list pynwb"))

    def test_virtual_environment_on_top_of_conda_passes(self) -> None:
        environment_id = self.add_environment([CONDA], python_distributions=[{"name": "pynwb", "version": "3.1.2"}])
        self.add_results(environment_id=environment_id)
        self.assert_passes()

    def test_environment_without_pynwb_in_either_list_fails(self) -> None:
        environment_id = self.add_environment([CONDA], python_distributions=[{"name": "h5py", "version": "3.12.1"}])
        self.add_results(environment_id=environment_id)
        self.assert_errors((f"environments/environment-{environment_id}.json", "does not list pynwb"))

    def test_environment_without_pynwb_that_no_results_refer_to_passes(self) -> None:
        self.add_environment([CONDA])
        self.assert_passes()

    # Older records

    def test_older_records_only_have_to_be_json(self) -> None:
        environment_id = self.add_environment([CONDA])
        self.write(
            "results/oldest.json",
            {"version": 2, "timestamp": TIMESTAMP, "environment_hash": environment_id, "machine_hash": NO_ID},
        )
        self.write(
            "results/old.json",
            self.results_record(database_version="2.10.0", environment_id=environment_id, machine_id=NO_ID, results={}),
        )
        self.write("machines/old.json", {"name": "bench", "version": "1.3.0"})
        lines = self.assert_passes()
        self.assertIn(
            "Older records, only checked for valid JSON and, in results from version 1.0.0 on, for missing keys: "
            "2 of 3 results files and 1 of 2 machine files.",
            lines,
        )

    def test_older_results_that_the_analysis_loads_need_every_key(self) -> None:
        record = self.results_record(database_version="1.0.0")
        del record["machine_id"]
        self.write("results/loaded.json", record)
        self.write("results/not_loaded.json", {**record, "database_version": "0.9.0"})
        self.assert_errors(("results/loaded.json", "lacks machine_id"))

    def test_versions_are_compared_as_numbers(self) -> None:
        self.write("results/new.json", self.results_record(database_version="10.0.0"))
        self.write("machines/new.json", {"name": "bench", "version": "1.10.0"})
        self.assert_errors(
            ("results/new.json", "the file name does not match"), ("machines/new.json", "the file name does not match")
        )

    # Failed packet captures

    def test_capture_without_packets_warns_and_passes(self) -> None:
        paths = [self.add_tracking([0, 0]), self.add_tracking([0], timestamp=LATER_TIMESTAMP)]
        self.add_tracking([0, 12], timestamp="2026-12-03-10-20-30")
        lines = self.assert_passes()
        self.assertEqual(
            [line for line in lines if line.startswith("warning")],
            [
                f"warning: bench ({self.machine_id[:8]}): failed packet captures, with no packets recorded, "
                "in 2 of 3 results files that should have recorded packets"
            ],
        )
        self.assertEqual([line for line in lines if TRACKED in line], [f"  - `{path}`: `{TRACKED}`" for path in paths])
        self.assertIn("1 warning(s)", lines[-1])

    def test_capture_that_may_be_empty_does_not_warn(self) -> None:
        slices = "network_tracking_remote_slicing"
        for packet_counts, benchmark in (
            ([0, 12], TRACKED),
            ([12, 12], f"{FILE_READING}.HDF5H5pyFileReadBenchmark.track_network_read_hdf5_h5py_ros3"),
            ([0, 0], f"{slices}.HDF5PyNWBRemfilePreloadedWithCacheContinuousSliceBenchmark.track_network_during_slice"),
            ([0, 0], f"{slices}.HDF5PyNWBRemfilePreloadedNoCacheContinuousSliceBenchmark.track_network_during_slice"),
            ([0, 0], f"{slices}.HDF5PyNWBROS3PreloadedContinuousSliceBenchmark.track_network_during_slice"),
            ([0, 0], f"{FILE_READING}.LindiLocalJSONFileReadBenchmark.track_network_read_lindi_h5py"),
            ([0, 12], f"{FILE_READING}.LindiLocalJSONFileReadBenchmark.track_network_read_lindi_pynwb"),
            ([0, 12], f"{FILE_READING}.HDF5PyNWBRos3PreloadedFileReadBenchmark.track_network_read_hdf5_pynwb_ros3"),
        ):
            with self.subTest(benchmark):
                self.add_tracking(packet_counts, benchmark=benchmark)
                self.assertIn("0 warning(s)", self.assert_passes()[-1])

    def test_empty_capture_of_lindi_or_preloaded_benchmark_that_reads_remotely_warns(self) -> None:
        for benchmark in (
            "network_tracking_remote_slicing.LindiLocalJSONContinuousSliceBenchmark.track_network_during_slice",
            "network_tracking_remote_slicing.ZarrPyNWBS3PreloadedContinuousSliceBenchmark.track_network_during_slice",
            f"{FILE_READING}.HDF5PyNWBRos3PreloadedFileReadBenchmark.track_network_read_hdf5_pynwb_ros3",
        ):
            with self.subTest(benchmark):
                path = self.add_tracking([0, 0], benchmark=benchmark)
                lines = self.assert_passes()
                self.assertIn(f"  - `{path}`: `{benchmark}`", lines)
                self.assertIn("1 warning(s)", lines[-1])

    def test_opening_a_remote_file_once_without_packets_warns(self) -> None:
        benchmark = f"{FILE_READING}.HDF5H5pyFileReadBenchmark.track_network_read_hdf5_h5py_ros3"
        path = self.add_tracking([12, 0, 12], benchmark=benchmark)
        lines = self.assert_passes()
        self.assertIn(f"  - `{path}`: `{benchmark}` (only `{{'name': 'Case1'}}`)", lines)
        self.assertIn("1 warning(s)", lines[-1])

    def test_older_capture_does_not_warn(self) -> None:
        self.add_tracking([0], database_version="2.2.0")
        self.assertIn("0 warning(s)", self.assert_passes()[-1])

    # Output under GitHub Actions

    def test_github_annotations_and_summary(self) -> None:
        tracking_path = self.add_tracking([0])
        self.write("results/odd,\n::name.json", "")
        summary_path = self.root / "summary.md"
        exit_code, lines = self.run_check(GITHUB_ACTIONS="true", GITHUB_STEP_SUMMARY=str(summary_path))
        self.assertEqual(exit_code, 1)
        self.assertEqual(len(lines), 4, lines)
        self.assertTrue(
            lines[0].startswith(
                "::error file=results/odd%2C%0A%3A%3Aname.json::results/odd,%0A::name.json: is not valid JSON"
            ),
            lines[0],
        )
        self.assertTrue(lines[1].startswith(f"::warning::bench ({self.machine_id[:8]}): failed packet captures"))
        self.assertIn(f"- `{tracking_path}`: `{TRACKED}`", summary_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
