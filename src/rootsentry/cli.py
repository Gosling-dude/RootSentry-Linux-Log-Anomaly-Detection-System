from __future__ import annotations

import argparse
from pathlib import Path

from rootsentry.api import create_app
from rootsentry.config import load_config
from rootsentry.soc_engine import SocEngine


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="RootSentry SOC pipeline")
    parser.add_argument("--config", default="config/settings.yaml", help="Path to config YAML")
    parser.add_argument(
        "--mode",
        choices=["live", "replay"],
        default="replay",
        help="Live tails system logs; replay reads sample logs",
    )
    parser.add_argument(
        "--replay-dir",
        default="sample_logs",
        help="Directory for replay mode log files",
    )
    parser.add_argument("--replay-delay", type=float, default=0.0, help="Delay between replay lines")
    parser.add_argument("--serve-api", action="store_true", help="Run alerts REST API")
    parser.add_argument("--api-host", default="127.0.0.1")
    parser.add_argument("--api-port", type=int, default=8000)
    return parser


def run() -> None:
    parser = build_parser()
    args = parser.parse_args()
    config = load_config(args.config)

    if args.mode == "live":
        engine = SocEngine(config)
        engine.run_live()
    else:
        replay_dir = Path(args.replay_dir)
        replay_files = sorted(str(path) for path in replay_dir.glob("*.log"))
        engine = SocEngine(config)
        engine.run_replay(replay_files, delay_seconds=args.replay_delay)

    if args.serve_api:
        import uvicorn

        app = create_app(config.runtime.sqlite_path)
        uvicorn.run(app, host=args.api_host, port=args.api_port)


if __name__ == "__main__":
    run()
