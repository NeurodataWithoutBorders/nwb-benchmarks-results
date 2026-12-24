"""Check the recorded benchmark files of this repository. Nothing is changed, moved or deleted.

Usage: python3 .github/scripts/validate_records.py [repository root]

Broken records are errors, and any error makes the exit code 1. Network tracking that captured no
packets is only a warning. Needs nothing but the Python standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple, Optional

# The oldest versions the analysis reads by default: `BenchmarkDatabase.create_database` in nwb-benchmarks,
# src/nwb_benchmarks/database/_processing.py. Older records only have to be valid JSON, except that the analysis first
# loads all results from version 1.0.0 on (`Results.safe_load_from_json`, _models.py), and stops at a missing key.
# Environment files have no version, so all of them are checked.
MINIMUM_RESULTS_VERSION = (3, 0, 0)
MINIMUM_LOADED_RESULTS_VERSION = (1, 0, 0)
MINIMUM_MACHINES_VERSION = (1, 4, 0)

RESULTS_KEYS = ("database_version", "timestamp", "commit_hash", "environment_id", "machine_id", "results")

RESULTS_FILE_NAME = re.compile(
    r"timestamp-(?P<timestamp>[0-9]{4}(-[0-9]{2}){5})"
    r"_environment-(?P<environment_id>[0-9a-f]{40})"
    r"_machine-(?P<machine_id>[0-9a-f]{40})_results\.json"
)
ENVIRONMENT_FILE_NAME = re.compile(r"environment-(?P<id>[0-9a-f]{40})\.json")
MACHINE_FILE_NAME = re.compile(r"machine-(?P<id>[0-9a-f]{40})\.json")

NETWORK_TRACKING_PREFIX = "network_tracking"
PACKET_COUNT = "total_traffic_in_number_of_web_packets"
# A working capture can find no packets for these: the data is already in memory or in a cache on disk, or only the
# local Lindi JSON file is read.
MAY_SEND_NOTHING = (
    "PreloadedWithCache",
    "RemfilePreloadedNoCacheContinuousSlice",
    "ROS3PreloadedContinuousSlice",
    "track_network_read_lindi_h5py",
)
# Opening a remote file always needs packets, unless a part of it was loaded before or the index is a local Lindi file.
FILE_READING_PREFIX = "network_tracking_remote_file_reading"
MAY_OPEN_WITHOUT_PACKETS = ("Preloaded", "Lindi")

# The parsed files of one folder by file name. None stands for a file that could not be read, which is already
# reported, so that later checks skip its content but still know that it exists.
# (`Optional` because Python 3.9 cannot evaluate `X | None`.)
Records = dict[str, Optional[dict[str, Any]]]


class Error(NamedTuple):
    path: str
    reason: str


@dataclass
class MachineCaptures:
    """The network tracking results of one machine, without the benchmarks that may send nothing."""

    tracked_files: int = 0
    failed_benchmarks: dict[str, list[str]] = field(default_factory=dict)  # in Markdown, by results file


@dataclass
class Report:
    results: Records
    machines: Records
    environments: Records
    errors: list[Error]
    old_results: int = 0
    old_machines: int = 0
    captures: dict[str, MachineCaptures] = field(default_factory=dict)  # by machine ID

    @property
    def failed_captures(self) -> dict[str, MachineCaptures]:
        return {machine_id: captures for machine_id, captures in self.captures.items() if captures.failed_benchmarks}


# --- Reading ----------------------------------------------------------------------------------------------------------


def reject_constant(name: str) -> None:
    """Python writes and reads NaN and Infinity, but they are not JSON and the dashboard's `JSON.parse` rejects them."""
    raise ValueError(f"{name} is not allowed")


def read_folder(root: Path, folder: str, errors: list[Error]) -> Records:
    """Parse every entry of a data folder, as nwb-benchmarks does, and report those that are not strict JSON."""
    if not (root / folder).is_dir():
        errors.append(Error(folder, "the folder does not exist"))
        return {}

    records: Records = {}
    for path in sorted((root / folder).iterdir()):
        location = f"{folder}/{path.name}"
        records[path.name] = None
        if path.suffix != ".json":
            errors.append(Error(location, "is not a .json file, and nwb-benchmarks reads everything in this folder"))
            continue
        try:
            content = json.loads(path.read_text(encoding="utf-8"), parse_constant=reject_constant)
        except (OSError, ValueError, RecursionError) as error:
            errors.append(Error(location, f"is not valid JSON: {error}"))
            continue
        if not isinstance(content, dict):
            errors.append(Error(location, "is not a JSON object"))
            continue
        records[path.name] = content
    return records


def parse_version(version: Any) -> tuple[int, ...] | None:
    if isinstance(version, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        return tuple(int(part) for part in version.split("."))
    return None


# --- Machines and environments ----------------------------------------------------------------------------------------


def compute_id(content: dict[str, Any]) -> str:
    """The ID of an environment or machine file.

    This repeats `get_dictionary_checksum` of nwb-benchmarks, src/nwb_benchmarks/utils/_checksums.py: only the
    top-level keys are sorted. https://github.com/NeurodataWithoutBorders/nwb-benchmarks/issues/238 proposes another
    rule for environments and a migration of the records; change this function along with it.
    """
    return hashlib.sha1(json.dumps(dict(sorted(content.items()))).encode("utf-8")).hexdigest()


def check_id(location: str, file_name_pattern: re.Pattern[str], computed_id: str, errors: list[Error]) -> None:
    match = file_name_pattern.fullmatch(location.rpartition("/")[2])
    if match is None:
        errors.append(Error(location, f"the file name does not match {file_name_pattern.pattern}"))
    elif match["id"] != computed_id:
        errors.append(Error(location, f"the ID in the file name is not the checksum of the content, {computed_id}"))


def check_machines(report: Report) -> None:
    for name, machine in report.machines.items():
        if machine is None:
            continue
        location = f"machines/{name}"
        version = parse_version(machine.get("version"))
        if version is None:
            report.errors.append(Error(location, f"the version is {machine.get('version')!r}, not like '1.4.1'"))
        elif version < MINIMUM_MACHINES_VERSION:
            report.old_machines += 1
        else:
            # The name is left out of the ID: `get_machine_file_checksum` of nwb-benchmarks,
            # src/nwb_benchmarks/setup/_configure_machine.py.
            check_id(location, MACHINE_FILE_NAME, compute_id({**machine, "name": ""}), report.errors)


def check_environments(report: Report) -> None:
    for name, environment in report.environments.items():
        if environment is not None:
            check_id(f"environments/{name}", ENVIRONMENT_FILE_NAME, compute_id(environment), report.errors)


def lists_pynwb(environment: dict[str, Any]) -> bool:
    """Whether `pynwb` is in the package list, which is under the one top-level key that is not `runtime`.

    For a virtual environment on top of conda, that list describes the conda base, and only the distributions under
    `runtime` describe the interpreter that ran the benchmarks. The analysis reads both.
    """
    package_lists = [value for key, value in environment.items() if key != "runtime"]
    if len(package_lists) != 1 or not isinstance(package_lists[0], list):
        return False
    runtime = environment.get("runtime")
    distributions = runtime.get("python_distributions") if isinstance(runtime, dict) else None
    packages = package_lists[0] + (distributions if isinstance(distributions, list) else [])
    return any(isinstance(package, dict) and package.get("name") == "pynwb" for package in packages)


# --- Results ----------------------------------------------------------------------------------------------------------


def check_results(report: Report) -> None:
    environment_users: dict[str, int] = {}
    for name, record in report.results.items():
        if record is None:
            continue
        location = f"results/{name}"
        if "database_version" not in record:
            if "version" in record:  # The oldest files, with `environment_hash` and `machine_hash`
                report.old_results += 1
            else:
                report.errors.append(Error(location, "has neither a database_version nor a version"))
            continue
        version = parse_version(record["database_version"])
        if version is None:
            reason = f"the database_version is {record['database_version']!r}, not like '5.0.0'"
            report.errors.append(Error(location, reason))
            continue
        if version >= MINIMUM_LOADED_RESULTS_VERSION:
            check_results_keys(location, record, report.errors)
        if version < MINIMUM_RESULTS_VERSION:
            report.old_results += 1
            continue

        check_results_content(name, record, report.errors)
        check_references(location, record, report)
        if "environment_id" in record:
            environment = f"environment-{record['environment_id']}.json"
            environment_users[environment] = environment_users.get(environment, 0) + 1
        record_captures(location, record, report)

    for name, users in environment_users.items():
        environment = report.environments.get(name)
        if environment is not None and not lists_pynwb(environment):
            reason = (
                "does not list pynwb among its packages, so it is not the environment the benchmarks ran in "
                f"(number of results files that refer to it: {users})"
            )
            report.errors.append(Error(f"environments/{name}", reason))


def check_results_keys(location: str, record: dict[str, Any], errors: list[Error]) -> None:
    missing_keys = [key for key in RESULTS_KEYS if key not in record]
    if missing_keys:
        errors.append(Error(location, f"lacks {', '.join(missing_keys)}"))


def check_results_content(name: str, record: dict[str, Any], errors: list[Error]) -> None:
    location = f"results/{name}"
    if "results" in record and not (isinstance(record["results"], dict) and record["results"]):
        errors.append(Error(location, "holds no results"))

    match = RESULTS_FILE_NAME.fullmatch(name)
    if match is None:
        errors.append(Error(location, f"the file name does not match {RESULTS_FILE_NAME.pattern}"))
        return
    for key, value in match.groupdict().items():
        if key in record and record[key] != value:
            errors.append(Error(location, f"the {key} is {record[key]!r}, but the file name says {value!r}"))


def check_references(location: str, record: dict[str, Any], report: Report) -> None:
    for key, folder, prefix, records in (
        ("environment_id", "environments", "environment", report.environments),
        ("machine_id", "machines", "machine", report.machines),
    ):
        if key in record and f"{prefix}-{record[key]}.json" not in records:
            reason = f"refers to {folder}/{prefix}-{record[key]}.json, which does not exist"
            report.errors.append(Error(location, reason))


def always_needs_packets(benchmark: str) -> bool:
    return benchmark.startswith(FILE_READING_PREFIX) and not any(word in benchmark for word in MAY_OPEN_WITHOUT_PACKETS)


def record_captures(location: str, record: dict[str, Any], report: Report) -> None:
    """Note the network tracking benchmarks of a results file whose captures failed.

    A benchmark failed when all of its cases counted zero packets. A single zero is common and often right, such as
    for a slice that was already read, so it only counts as failed for the opening of a remote file.
    """
    if not isinstance(record.get("results"), dict):
        return
    tracked = {
        benchmark: cases
        for benchmark, cases in record["results"].items()
        if benchmark.startswith(NETWORK_TRACKING_PREFIX)
        and not any(word in benchmark for word in MAY_SEND_NOTHING)
        and isinstance(cases, dict)
        and cases
    }
    if not tracked:
        return
    captures = report.captures.setdefault(str(record.get("machine_id")), MachineCaptures())
    captures.tracked_files += 1
    failed_benchmarks = []
    for benchmark, cases in tracked.items():
        empty_cases = [name for name, case in cases.items() if isinstance(case, dict) and case.get(PACKET_COUNT) == 0]
        if len(empty_cases) == len(cases):
            failed_benchmarks.append(f"`{benchmark}`")
        elif empty_cases and always_needs_packets(benchmark):
            failed_benchmarks.append(f"`{benchmark}` (only {', '.join(f'`{name}`' for name in empty_cases)})")
    if failed_benchmarks:
        captures.failed_benchmarks[location] = failed_benchmarks


def validate(root: Path) -> Report:
    errors: list[Error] = []
    report = Report(
        results=read_folder(root, "results", errors),
        machines=read_folder(root, "machines", errors),
        environments=read_folder(root, "environments", errors),
        errors=errors,
    )
    check_machines(report)
    check_environments(report)
    check_results(report)
    return report


# --- Output -----------------------------------------------------------------------------------------------------------


def escape(text: str) -> str:
    """Escape the message of a GitHub workflow command. A file name from a pull request can hold anything."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(text: str) -> str:
    return escape(text).replace(":", "%3A").replace(",", "%2C")


def describe_captures(machine_id: str, captures: MachineCaptures, machines: Records) -> str:
    machine = machines.get(f"machine-{machine_id}.json") or {}
    name = machine.get("name") or "unnamed machine"
    return (
        f"{name} ({machine_id[:8]}): failed packet captures, with no packets recorded, in "
        f"{len(captures.failed_benchmarks)} of {captures.tracked_files} results files that should have recorded packets"
    )


def print_report(report: Report) -> None:
    on_github = os.environ.get("GITHUB_ACTIONS") == "true"
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")

    for path, reason in report.errors:
        # The log of a run leaves out the `file` of an error, so the message names it too
        if on_github:
            print(f"::error file={escape_property(path)}::{escape(f'{path}: {reason}')}")
        else:
            print(f"error: {path}: {reason}")

    summary = []
    for machine_id, captures in report.failed_captures.items():
        description = describe_captures(machine_id, captures, report.machines)
        print(f"::warning::{escape(description)}" if on_github else f"warning: {description}")
        lines = [f"- `{path}`: {', '.join(benchmarks)}" for path, benchmarks in captures.failed_benchmarks.items()]
        if summary_path:
            summary += [f"### {description}", "", *lines, ""]
        else:
            print("\n".join(f"  {escape(line)}" for line in lines))
    if summary_path and summary:
        with open(summary_path, mode="a", encoding="utf-8") as summary_file:
            summary_file.write("\n".join(["## Failed packet captures", "", *summary]) + "\n")

    print(
        "Older records, only checked for valid JSON and, in results from version 1.0.0 on, for missing keys: "
        f"{report.old_results} of {len(report.results)} results files and "
        f"{report.old_machines} of {len(report.machines)} machine files."
    )
    print(
        f"Checked {len(report.results)} results files, {len(report.machines)} machine files and "
        f"{len(report.environments)} environment files: "
        f"{len(report.errors)} error(s), {len(report.failed_captures)} warning(s)."
    )


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the recorded benchmark files, without changing them.")
    parser.add_argument("root", nargs="?", type=Path, default=Path("."), help="repository root (default: here)")
    report = validate(parser.parse_args(arguments).root)
    print_report(report)
    return 1 if report.errors else 0


if __name__ == "__main__":
    sys.exit(main())
