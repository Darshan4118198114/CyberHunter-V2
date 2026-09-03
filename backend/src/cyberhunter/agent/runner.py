"""CyberHunter Port Monitor Agent Daemon.

Continuously monitors local host sockets and attack surface exposure,
evaluating state transitions, baseline compliance, and alert generation.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import time

from cyberhunter.core.config import Settings, get_settings
from cyberhunter.core.logging import configure_logging
from cyberhunter.infrastructure.database import SessionLocal
from cyberhunter.services.port_service import PortService

logger = logging.getLogger("cyberhunter.agent")


class PortMonitorAgent:
    """Continuous polling agent for host-level port exposure intelligence."""

    def __init__(self, settings: Settings | None = None, interval: int | None = None):
        self.settings = settings or get_settings()
        self.interval = interval or self.settings.port_monitor_interval_seconds
        self._running = False

    def start(self) -> None:
        self._running = True
        logger.info("Port Monitor Agent started (polling interval: %d seconds)", self.interval)

        while self._running:
            try:
                self.run_once()
            except Exception:
                logger.exception("Port monitor scan cycle encountered an unexpected error")

            # Sleep in 1-second chunks to allow responsive shutdown
            for _ in range(self.interval):
                if not self._running:
                    break
                time.sleep(1)

        logger.info("Port Monitor Agent stopped cleanly")

    def stop(self) -> None:
        self._running = False

    def run_once(self) -> None:
        logger.debug("Executing host port discovery scan...")
        with SessionLocal() as db:
            service = PortService(db, self.settings)
            result = service.execute_local_scan()
            logger.info(
                "Scan complete for '%s': %d sockets scanned, %d active, %d new, %d closed, %d alerts",
                result.hostname,
                result.scanned_sockets_count,
                result.active_ports_count,
                result.new_ports_detected,
                result.closed_ports_detected,
                result.alerts_generated,
            )


def run_agent() -> None:
    parser = argparse.ArgumentParser(description="CyberHunter Port Intelligence Host Agent")
    parser.add_argument(
        "--interval",
        type=int,
        default=None,
        help="Polling interval in seconds (overrides CH_PORT_MONITOR_INTERVAL_SECONDS)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single scan cycle and exit",
    )
    args = parser.parse_args()

    settings = get_settings()
    configure_logging(settings.log_level)

    agent = PortMonitorAgent(settings, interval=args.interval)

    def sig_handler(signum, frame):
        logger.info("Received termination signal %s, shutting down...", signum)
        agent.stop()

    signal.signal(signal.SIGINT, sig_handler)
    signal.signal(signal.SIGTERM, sig_handler)

    if args.once:
        agent.run_once()
    else:
        agent.start()


if __name__ == "__main__":
    run_agent()
