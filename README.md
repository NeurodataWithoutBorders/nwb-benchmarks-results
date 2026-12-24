# NWB Benchmarks Results

Database for consolidating anonymous results from runs of the [NWB Benchmarks](https://nwb-benchmarks.readthedocs.io/en/latest/).

## Validation

Every pull request, and every push to `dev` that touches the records or the check itself, checks that the files are strict JSON, that their names, keys and IDs fit together, and that the environments the results refer to list `pynwb`. Records older than the versions the analysis reads only have to be valid JSON, and results from version 1.0.0 on also need every key. Network tracking that recorded no packets is only a warning. To run the same check locally, without installing anything:

```
python3 .github/scripts/validate_records.py
```
