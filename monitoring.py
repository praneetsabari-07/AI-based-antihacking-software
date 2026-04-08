"""monitoring.py
Prometheus metrics exporter + configurable kill-switch for the stress test.

Usage:
  python monitoring.py

Environment variables:
  MONITOR_PORT          - port to expose Prometheus metrics (default: 8000)
  MAX_CPU_PERCENT       - CPU percent threshold to trigger kill-switch (default: 90)
  MAX_MEM_PERCENT       - Memory percent threshold to trigger kill-switch (default: 90)
  PROCESS_NAME          - process name to target for termination (default: stress_test.py)
  CHECK_INTERVAL_SEC    - monitoring loop interval in seconds (default: 1)

This script is safe to run locally and will attempt to gracefully terminate any
process whose command line contains `PROCESS_NAME` when thresholds are exceeded.
"""
from __future__ import annotations

import logging
import os
import sys
import threading
import time
from typing import List, Any

# Optional imports: provide safe fallbacks when packages are not installed
try:
    import psutil
    _HAVE_PSUTIL = True
except Exception:
    psutil = None
    _HAVE_PSUTIL = False

try:
    from prometheus_client import Gauge, start_http_server
    _HAVE_PROM = True
except Exception:
    # Minimal no-op metric implementations to avoid runtime import errors
    _HAVE_PROM = False

    class _NoopMetric:
        def __init__(self, *args, **kwargs):
            pass

        def set(self, v):
            return None

        def inc(self, v=1):
            return None

        def labels(self, *args, **kwargs):
            return self

        def observe(self, v):
            return None

    Gauge = _NoopMetric  # type: ignore

    def start_http_server(port: int):
        # Prometheus client not installed — metrics endpoint disabled
        print(f"prometheus_client not installed; metrics endpoint not started (port {port})")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("zenith.monitor")

# Prometheus metrics
CPU_GAUGE = Gauge("zenith_cpu_percent", "System CPU percent")
MEM_GAUGE = Gauge("zenith_memory_percent", "System memory percent")
PROCESS_COUNT = Gauge("zenith_target_process_count", "Count of matching stress test processes")
KILL_SWITCH = Gauge("zenith_kill_switch_triggered", "1 if kill-switch triggered, 0 otherwise")


class Monitor:
    """Monitors system metrics and triggers a kill-switch when thresholds exceed limits.

    The kill-switch attempts to gracefully terminate processes whose command line
    contains the configured `process_name`.
    """

    def __init__(self,
                 process_name: str = "stress_test.py",
                 max_cpu: float = 90.0,
                 max_mem: float = 90.0,
                 check_interval: float = 1.0):
        self.process_name = process_name
        self.max_cpu = float(max_cpu)
        self.max_mem = float(max_mem)
        self.check_interval = float(check_interval)
        self._stop_event = threading.Event()

    def start(self) -> None:
        logger.info("Starting monitor for process '%s'", self.process_name)
        t = threading.Thread(target=self._run_loop, daemon=True)
        t.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _find_target_processes(self) -> List[Any]:
        procs: List[Any] = []
        for p in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                info = p.info
                name = info.get("name") or ""
                cmdline = info.get("cmdline") or []
                cmd = " ".join(cmdline)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            if self.process_name in name or self.process_name in cmd:
                procs.append(p)
        return procs

    def _terminate_process(self, p: Any) -> None:
        try:
            logger.warning("Terminating process pid=%s cmdline=%s", p.pid, p.cmdline())
            p.terminate()
            try:
                p.wait(timeout=5)
                logger.info("Process pid=%s terminated", p.pid)
            except psutil.TimeoutExpired:
                logger.warning("Process pid=%s did not terminate; killing", p.pid)
                p.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            logger.warning("Failed to terminate process pid=%s: %s", getattr(p, "pid", "?"), e)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            cpu = psutil.cpu_percent(interval=None)
            mem = psutil.virtual_memory().percent

            CPU_GAUGE.set(cpu)
            MEM_GAUGE.set(mem)

            procs = self._find_target_processes()
            PROCESS_COUNT.set(len(procs))

            logger.debug("cpu=%.1f mem=%.1f procs=%d", cpu, mem, len(procs))

            if cpu >= self.max_cpu or mem >= self.max_mem:
                logger.critical("Threshold exceeded (cpu=%.1f%% mem=%.1f%%) — triggering kill-switch", cpu, mem)
                KILL_SWITCH.set(1)
                for p in procs:
                    self._terminate_process(p)
                # keep kill switch metric set briefly
                time.sleep(1)
                KILL_SWITCH.set(0)

            time.sleep(self.check_interval)


def _getenv_float(key: str, default: float) -> float:
    val = os.getenv(key)
    if val is None:
        return default
    try:
        return float(val)
    except ValueError:
        logger.warning("Invalid float for %s: %s; using default %s", key, val, default)
        return default


def main() -> None:
    port = int(os.getenv("MONITOR_PORT", "8000"))
    max_cpu = _getenv_float("MAX_CPU_PERCENT", 90.0)
    max_mem = _getenv_float("MAX_MEM_PERCENT", 90.0)
    process_name = os.getenv("PROCESS_NAME", "stress_test.py")
    check_interval = _getenv_float("CHECK_INTERVAL_SEC", 1.0)

    # Start Prometheus metrics endpoint
    start_http_server(port)
    logger.info("Prometheus metrics exposed on http://0.0.0.0:%d/", port)

    monitor = Monitor(process_name=process_name, max_cpu=max_cpu, max_mem=max_mem, check_interval=check_interval)
    monitor.start()

    try:
        # Keep main thread alive to serve metrics and monitor
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("Shutting down monitor")
        monitor.stop()


if __name__ == "__main__":
    if sys.platform.startswith("win"):
        logger.info("Running on Windows — process termination uses psutil terminate()/kill().")
    main()
"""
Production Monitoring Integration with Prometheus Metrics
Real-time monitoring of threat detection, performance, and system health.
"""

import logging
from datetime import datetime
from typing import Dict, Any, Optional
try:
    from prometheus_client import Counter, Gauge, Histogram, start_http_server  # type: ignore
except Exception:
    class _NoopMetric:
        def __init__(self, *args, **kwargs): pass
        def set(self, *args, **kwargs): pass
        def inc(self, *args, **kwargs): pass
        def labels(self, *args, **kwargs): return self
        def observe(self, *args, **kwargs): pass

    Counter = _NoopMetric  # type: ignore
    Gauge = _NoopMetric  # type: ignore
    Histogram = _NoopMetric  # type: ignore
    def start_http_server(port, *args, **kwargs): pass
import json

logger = logging.getLogger(__name__)


class PrometheusMonitoring:
    """Prometheus metrics for production monitoring."""
    
    def __init__(self, port: int = 8000):
        """Initialize Prometheus metrics."""
        self.port = port
        
        # Counters
        self.packets_analyzed_total = Counter(
            'zenith_packets_analyzed_total',
            'Total packets analyzed',
            ['protocol', 'action']
        )
        
        self.threats_detected_total = Counter(
            'zenith_threats_detected_total',
            'Total threats detected',
            ['severity', 'threat_type']
        )
        
        self.packets_blocked_total = Counter(
            'zenith_packets_blocked_total',
            'Total packets blocked',
            ['reason']
        )
        
        # Gauges
        self.queue_depth = Gauge(
            'zenith_queue_depth',
            'Current packet queue depth'
        )
        
        self.active_workers = Gauge(
            'zenith_active_workers',
            'Active worker threads'
        )
        
        self.memory_usage_mb = Gauge(
            'zenith_memory_usage_mb',
            'Memory usage in MB'
        )
        
        # Histograms
        self.processing_latency = Histogram(
            'zenith_processing_latency_ms',
            'Packet processing latency in milliseconds',
            buckets=(10, 50, 100, 250, 500, 1000)
        )
        
        self.gemini_response_time = Histogram(
            'zenith_gemini_api_response_time_ms',
            'Gemini API response time in milliseconds',
            buckets=(100, 500, 1000, 2000, 5000)
        )
    
    def start_metrics_server(self):
        """Start Prometheus metrics HTTP server."""
        try:
            start_http_server(self.port)
            logger.info(f"Prometheus metrics server started on port {self.port}")
        except Exception as e:
            logger.error(f"Failed to start metrics server: {e}")
    
    def record_packet_analyzed(self, protocol: str, action: str):
        """Record packet analysis."""
        self.packets_analyzed_total.labels(
            protocol=protocol,
            action=action
        ).inc()
    
    def record_threat(self, severity: str, threat_type: str):
        """Record detected threat."""
        self.threats_detected_total.labels(
            severity=severity,
            threat_type=threat_type
        ).inc()
    
    def record_packet_blocked(self, reason: str):
        """Record blocked packet."""
        self.packets_blocked_total.labels(reason=reason).inc()
    
    def set_queue_depth(self, depth: int):
        """Update queue depth metric."""
        self.queue_depth.set(depth)
    
    def set_active_workers(self, count: int):
        """Update active workers metric."""
        self.active_workers.set(count)
    
    def set_memory_usage(self, mb: float):
        """Update memory usage metric."""
        self.memory_usage_mb.set(mb)
    
    def record_latency(self, latency_ms: float):
        """Record processing latency."""
        self.processing_latency.observe(latency_ms)
    
    def record_gemini_latency(self, latency_ms: float):
        """Record Gemini API latency."""
        self.gemini_response_time.observe(latency_ms)


class StructuredLogger:
    """Structured logging in JSON format for ELK stack."""
    
    def __init__(self, logger_name: str = 'zenith'):
        """Initialize structured logger."""
        self.logger = logging.getLogger(logger_name)
    
    def log_detection(
        self,
        detection_result: Dict[str, Any],
        packet: Dict[str, Any],
        source: str = 'hybrid_engine'
    ):
        """Log threat detection in structured format."""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'source': source,
            'event_type': 'threat_detection',
            'severity': detection_result.get('threat_level'),
            'action': detection_result.get('action'),
            'confidence': detection_result.get('confidence'),
            'src_ip': packet.get('src_ip'),
            'dst_ip': packet.get('dst_ip'),
            'dst_port': packet.get('dst_port'),
            'protocol': packet.get('protocol'),
            'signature_match': detection_result.get('signature_match'),
            'cve_ids': detection_result.get('cve_ids', []),
            'reason': detection_result.get('reason'),
        }
        
        self.logger.info(json.dumps(log_entry))
    
    def log_performance_metric(
        self,
        metric_name: str,
        value: float,
        unit: str = '',
        source: str = 'packet_processor'
    ):
        """Log performance metric."""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'source': source,
            'event_type': 'performance_metric',
            'metric_name': metric_name,
            'value': value,
            'unit': unit,
        }
        
        self.logger.info(json.dumps(log_entry))
    
    def log_error(
        self,
        error_message: str,
        error_type: str,
        context: Dict[str, Any] = None
    ):
        """Log error with context."""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'event_type': 'error',
            'error_type': error_type,
            'message': error_message,
            'context': context or {},
        }
        
        self.logger.error(json.dumps(log_entry))


class AlertManager:
    """
    Multi-channel alert management.
    Supports: Email, Slack, PagerDuty, local logging.
    """
    
    def __init__(
        self,
        email_enabled: bool = False,
        slack_enabled: bool = False,
        pagerduty_enabled: bool = False,
    ):
        """Initialize alert manager."""
        self.email_enabled = email_enabled
        self.slack_enabled = slack_enabled
        self.pagerduty_enabled = pagerduty_enabled
        self.alert_log = []
    
    def send_alert(
        self,
        severity: str,
        title: str,
        details: Dict[str, Any],
        channels: Optional[list] = None
    ) -> bool:
        """
        Send alert through configured channels.
        
        Args:
            severity: CRITICAL, HIGH, MEDIUM
            title: Alert title
            details: Alert details
            channels: Override channels for this alert
        
        Returns:
            True if sent successfully
        """
        if channels is None:
            channels = self._get_default_channels(severity)
        
        alert_entry = {
            'timestamp': datetime.now().isoformat(),
            'severity': severity,
            'title': title,
            'details': details,
            'channels': channels,
        }
        
        self.alert_log.append(alert_entry)
        
        try:
            for channel in channels:
                if channel == 'email' and self.email_enabled:
                    self._send_email_alert(severity, title, details)
                
                elif channel == 'slack' and self.slack_enabled:
                    self._send_slack_alert(severity, title, details)
                
                elif channel == 'pagerduty' and self.pagerduty_enabled:
                    self._send_pagerduty_alert(severity, title, details)
                
                elif channel == 'log':
                    logger.warning(f"ALERT [{severity}] {title}: {details}")
            
            return True
        except Exception as e:
            logger.error(f"Failed to send alert: {e}")
            return False
    
    def _get_default_channels(self, severity: str) -> list:
        """Get default alert channels based on severity."""
        if severity == 'CRITICAL':
            return ['log', 'slack', 'email', 'pagerduty']
        elif severity == 'HIGH':
            return ['log', 'slack', 'email']
        else:
            return ['log']
    
    def _send_email_alert(self, severity: str, title: str, details: Dict[str, Any]):
        """Send email alert (stub)."""
        logger.info(f"[EMAIL] {severity}: {title}")
    
    def _send_slack_alert(self, severity: str, title: str, details: Dict[str, Any]):
        """Send Slack alert (stub)."""
        logger.info(f"[SLACK] {severity}: {title}")
    
    def _send_pagerduty_alert(self, severity: str, title: str, details: Dict[str, Any]):
        """Send PagerDuty alert (stub)."""
        logger.info(f"[PAGERDUTY] {severity}: {title}")
    
    def get_alert_history(self, limit: int = 100) -> list:
        """Get recent alert history."""
        return self.alert_log[-limit:]


# Global instances
monitoring = PrometheusMonitoring(port=8000)
logger_structured = StructuredLogger('zenith')
alert_manager = AlertManager(
    email_enabled=False,
    slack_enabled=False,
    pagerduty_enabled=False,
)


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    
    # Test monitoring
    monitoring.start_metrics_server()
    
    # Simulate metrics
    monitoring.record_packet_analyzed('tcp', 'allow')
    monitoring.record_threat('HIGH', 'port_scan')
    monitoring.set_queue_depth(150)
    monitoring.set_active_workers(5)
    monitoring.set_memory_usage(256.5)
    
    # Test structured logging
    detection = {
        'threat_level': 'HIGH',
        'action': 'block',
        'confidence': 0.92,
        'reason': 'SYN flood detected',
    }
    packet = {
        'src_ip': '192.168.1.100',
        'dst_ip': '8.8.8.8',
        'dst_port': 53,
        'protocol': 'udp',
    }
    
    logger_structured.log_detection(detection, packet)
    
    # Test alerts
    alert_manager.send_alert(
        severity='HIGH',
        title='DDoS Attack Detected',
        details={
            'src_ip': '192.168.1.100',
            'packet_rate': '1000 pps',
            'protocol': 'tcp',
        }
    )
    
    print("Monitoring and alerting system initialized")
