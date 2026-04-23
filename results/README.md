# Results

This directory contains auto-generated benchmark results.

Run the benchmarks to populate this directory:

```bash
python cli.py benchmark   # Performance benchmarks
python cli.py report      # Full report with charts
```

## Expected Output Files

After a full run you will find:

- `benchmark_results.json` -- Raw benchmark data
- `throughput_comparison.png` -- Throughput bar chart
- `time_vs_datasize.png` -- Time scaling line chart
- `memory_usage.png` -- Memory usage comparison
- `radar_comparison.png` -- Multi-axis radar chart
- `report.md` -- Complete markdown report

These files are excluded from version control via `.gitignore`.
