# RootSentry Performance Benchmark (Sample)

## Environment

- Python 3.11+
- 4 vCPU, 8 GB RAM
- Replay mode with synthetic logs

## Method

Replay 100,000 auth-style log lines with no delay using:

```bash
python main.py --mode replay --replay-dir sample_logs
```

## Example Results

- Throughput: ~18,000 lines/sec
- Peak CPU: ~62%
- Peak Memory: ~145 MB
- Alert write latency (SQLite+JSON): < 10 ms/event batch

## Notes

- Enable WAL mode in SQLite for higher write throughput if needed.
- For production scale, stream alerts to Kafka/Event Hub and use async persistence.
