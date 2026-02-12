from __future__ import annotations

import queue
import signal
import threading
import time
from pathlib import Path
from typing import Iterable, Optional

from rootsentry.alert_manager import AlertManager
from rootsentry.anomaly_detector import AnomalyDetector
from rootsentry.config import AppConfig
from rootsentry.log_parser import LogParser
from rootsentry.log_watcher import LogWatcher, RawLogLine
from rootsentry.metrics import MetricsCollector
from rootsentry.rule_engine import RuleEngine


class SocEngine:
    def __init__(self, config: AppConfig):
        self.config = config
        self.queue: queue.Queue[RawLogLine] = queue.Queue(maxsize=config.runtime.max_queue_size)
        self.parser = LogParser()
        self.rule_engine = RuleEngine(config.rules)
        self.anomaly_detector = AnomalyDetector(config.statistical)
        self.alert_manager = AlertManager(config.runtime.json_alert_output, config.runtime.sqlite_path)
        self.metrics = MetricsCollector()
        self.log_watcher = LogWatcher(
            config.runtime.watch_files,
            self.queue,
            poll_interval=config.runtime.poll_interval_seconds,
        )
        self._stop_event = threading.Event()

    def run_live(self) -> None:
        self._register_signal_handlers()
        self.log_watcher.start()
        reporter = threading.Thread(target=self._summary_loop, daemon=True, name="SummaryReporter")
        reporter.start()

        while not self._stop_event.is_set():
            try:
                raw_log = self.queue.get(timeout=1.0)
            except queue.Empty:
                continue
            self._process_line(raw_log.source_file, raw_log.line)

        self.log_watcher.stop()

    def run_replay(self, files: Iterable[str], delay_seconds: float = 0.0) -> None:
        self._register_signal_handlers()
        reporter = threading.Thread(target=self._summary_loop, daemon=True, name="SummaryReporter")
        reporter.start()

        for path in files:
            file_path = Path(path)
            if not file_path.exists():
                continue
            with file_path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    if self._stop_event.is_set():
                        break
                    self._process_line(str(file_path), line.rstrip("\n"))
                    if delay_seconds > 0:
                        time.sleep(delay_seconds)

        self._stop_event.set()

    def stop(self) -> None:
        self._stop_event.set()

    def _process_line(self, source_file: str, line: str) -> None:
        event = self.parser.parse(source_file, line)
        self.metrics.record_event(event)

        alerts = []
        alerts.extend(self.rule_engine.evaluate(event))
        alerts.extend(self.anomaly_detector.evaluate(event))
        if alerts:
            self.alert_manager.write_alerts(alerts)
            self.metrics.record_alerts(alerts)

    def _summary_loop(self) -> None:
        interval = self.config.runtime.summary_interval_seconds
        while not self._stop_event.is_set():
            time.sleep(interval)
            snapshot = self.metrics.snapshot()
            print(
                "[SUMMARY]"
                f" logs={snapshot['total_logs_processed']}"
                f" alerts={snapshot['alerts_generated']}"
                f" fail/min={snapshot['failed_logins_per_minute']}"
                f" top_ips={snapshot['top_suspicious_ips']}"
                f" cpu={snapshot['cpu_percent']}%"
                f" mem={snapshot['memory_percent']}%"
            )

    def _register_signal_handlers(self) -> None:
        def _handle(_sig, _frame):
            self.stop()

        signal.signal(signal.SIGINT, _handle)
        signal.signal(signal.SIGTERM, _handle)
