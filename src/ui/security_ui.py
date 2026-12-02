"""
Security Tester UI Module
PyQt6 interface for security testing tool
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTabWidget, QPushButton,
    QLabel, QLineEdit, QComboBox, QTextEdit, QSpinBox, QMessageBox,
    QTableWidget, QTableWidgetItem, QProgressBar, QApplication
)
from PyQt6.QtCore import QObject, QRunnable, Qt, QThreadPool, pyqtSignal
from threading import Event
import socket
from src.tools import SecurityTester


class _TaskSignals(QObject):
    """Signals emitted by a background security check."""

    progress = pyqtSignal(int, int, str)
    finished = pyqtSignal(object, object)


class _BackgroundTask(QRunnable):
    """Run a callable outside the GUI thread and return its result via signals."""

    def __init__(self, task):
        super().__init__()
        self.task = task
        self.cancel_event = Event()
        self.signals = _TaskSignals()
        # The UI keeps a reference until the finished signal is handled.
        self.setAutoDelete(False)

    def cancel(self):
        self.cancel_event.set()

    def run(self):
        try:
            result = self.task(self.cancel_event, self.signals.progress.emit)
            self.signals.finished.emit(result, None)
        except Exception as exc:
            self.signals.finished.emit(None, exc)


class SecurityTesterUI(QWidget):
    """Security Tester UI Component"""

    def __init__(self):
        super().__init__()
        self.tester = SecurityTester()
        self._thread_pool = QThreadPool(self)
        self._thread_pool.setMaxThreadCount(1)
        self._active_task = None
        self._active_success_handler = None
        self._network_buttons = []
        self.init_ui()
        app = QApplication.instance()
        if app is not None:
            app.aboutToQuit.connect(self._stop_active_task)

    def init_ui(self):
        """Initialize UI components"""
        layout = QVBoxLayout()

        # Title
        title = QLabel("Security Testing Tool")
        title.setStyleSheet("font-size: 16px; font-weight: bold;")
        layout.addWidget(title)

        task_layout = QHBoxLayout()
        self.task_status = QLabel("Ready")
        self.task_status.setAccessibleName("Security check status")
        task_layout.addWidget(self.task_status, 1)
        self.task_progress = QProgressBar()
        self.task_progress.setRange(0, 100)
        self.task_progress.setValue(0)
        self.task_progress.setAccessibleName("Security check progress")
        task_layout.addWidget(self.task_progress, 2)
        self.cancel_task_button = QPushButton("Cancel")
        self.cancel_task_button.setEnabled(False)
        self.cancel_task_button.clicked.connect(self._cancel_active_task)
        task_layout.addWidget(self.cancel_task_button)
        layout.addLayout(task_layout)

        # Create tabs
        tabs = QTabWidget()
        tabs.addTab(self._create_port_scan_tab(), "Port Scan")
        tabs.addTab(self._create_hash_tab(), "Hash Tools")
        tabs.addTab(self._create_password_tab(), "Password Check")
        tabs.addTab(self._create_ssl_tab(), "SSL/TLS Check")
        tabs.addTab(self._create_security_headers_tab(), "Security Headers")

        layout.addWidget(tabs)
        self.setLayout(layout)

    def _create_port_scan_tab(self):
        """Create port scan tab"""
        widget = QWidget()
        layout = QVBoxLayout()

        # Target host
        host_layout = QHBoxLayout()
        host_layout.addWidget(QLabel("Target Host:"))
        self.scan_host = QLineEdit()
        self.scan_host.setPlaceholderText("e.g., 127.0.0.1 or example.com")
        host_layout.addWidget(self.scan_host)
        layout.addLayout(host_layout)

        # Port range
        port_layout = QHBoxLayout()
        port_layout.addWidget(QLabel("Port Range:"))
        self.port_start = QSpinBox()
        self.port_start.setMinimum(1)
        self.port_start.setValue(1)
        self.port_start.setMaximum(65535)
        port_layout.addWidget(self.port_start)
        port_layout.addWidget(QLabel("to"))
        self.port_end = QSpinBox()
        self.port_end.setMinimum(1)
        self.port_end.setValue(1024)
        self.port_end.setMaximum(65535)
        port_layout.addWidget(self.port_end)
        layout.addLayout(port_layout)

        # Buttons
        btn_layout = QHBoxLayout()
        self.scan_ports_button = QPushButton("Scan Ports")
        self.scan_ports_button.clicked.connect(self._scan_ports)
        btn_layout.addWidget(self.scan_ports_button)
        self._network_buttons.append(self.scan_ports_button)

        self.scan_common_button = QPushButton("Scan Common Ports")
        self.scan_common_button.clicked.connect(self._scan_common_ports)
        btn_layout.addWidget(self.scan_common_button)
        self._network_buttons.append(self.scan_common_button)
        layout.addLayout(btn_layout)

        # Results
        layout.addWidget(QLabel("Results:"))
        self.scan_results = QTextEdit()
        self.scan_results.setReadOnly(True)
        layout.addWidget(self.scan_results)

        layout.addStretch()
        widget.setLayout(layout)
        return widget

    def _create_hash_tab(self):
        """Create hash tools tab"""
        widget = QWidget()
        layout = QVBoxLayout()

        # Hash generation
        layout.addWidget(QLabel("Generate Hash:"))

        text_layout = QHBoxLayout()
        text_layout.addWidget(QLabel("Text:"))
        self.hash_text = QLineEdit()
        text_layout.addWidget(self.hash_text)
        layout.addLayout(text_layout)

        algo_layout = QHBoxLayout()
        algo_layout.addWidget(QLabel("Algorithm:"))
        self.hash_algo = QComboBox()
        self.hash_algo.addItems(["MD5", "SHA1", "SHA256", "SHA512"])
        algo_layout.addWidget(self.hash_algo)
        layout.addLayout(algo_layout)

        gen_btn = QPushButton("Generate")
        gen_btn.clicked.connect(self._generate_hash)
        layout.addWidget(gen_btn)

        layout.addWidget(QLabel("Hash Result:"))
        self.hash_result = QTextEdit()
        self.hash_result.setReadOnly(True)
        self.hash_result.setMaximumHeight(100)
        layout.addWidget(self.hash_result)

        # Hash verification
        layout.addWidget(QLabel("Verify Hash:"))

        verify_layout = QHBoxLayout()
        verify_layout.addWidget(QLabel("Hash Value:"))
        self.verify_hash = QLineEdit()
        verify_layout.addWidget(self.verify_hash)
        layout.addLayout(verify_layout)

        verify_btn = QPushButton("Verify")
        verify_btn.clicked.connect(self._verify_hash)
        layout.addWidget(verify_btn)

        self.verify_result = QTextEdit()
        self.verify_result.setReadOnly(True)
        layout.addWidget(self.verify_result)

        layout.addStretch()
        widget.setLayout(layout)
        return widget

    def _create_password_tab(self):
        """Create password check tab"""
        widget = QWidget()
        layout = QVBoxLayout()

        # Password input
        pwd_layout = QHBoxLayout()
        pwd_layout.addWidget(QLabel("Password:"))
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        pwd_layout.addWidget(self.password_input)
        layout.addLayout(pwd_layout)

        # Check buttons
        btn_layout = QHBoxLayout()
        strength_btn = QPushButton("Check Strength")
        strength_btn.clicked.connect(self._check_password_strength)
        btn_layout.addWidget(strength_btn)

        common_btn = QPushButton("Check Common")
        common_btn.clicked.connect(self._check_common_password)
        btn_layout.addWidget(common_btn)
        layout.addLayout(btn_layout)

        # Results
        layout.addWidget(QLabel("Results:"))
        self.password_result = QTextEdit()
        self.password_result.setReadOnly(True)
        layout.addWidget(self.password_result)

        layout.addStretch()
        widget.setLayout(layout)
        return widget

    def _create_ssl_tab(self):
        """Create SSL/TLS check tab"""
        widget = QWidget()
        layout = QVBoxLayout()

        # Target
        host_layout = QHBoxLayout()
        host_layout.addWidget(QLabel("Host:"))
        self.ssl_host = QLineEdit()
        self.ssl_host.setPlaceholderText("e.g., example.com")
        host_layout.addWidget(self.ssl_host)
        layout.addLayout(host_layout)

        # Port
        port_layout = QHBoxLayout()
        port_layout.addWidget(QLabel("Port:"))
        self.ssl_port = QSpinBox()
        self.ssl_port.setValue(443)
        self.ssl_port.setMaximum(65535)
        port_layout.addWidget(self.ssl_port)
        layout.addLayout(port_layout)

        # Check button
        self.check_ssl_button = QPushButton("Check Certificate")
        self.check_ssl_button.clicked.connect(self._check_ssl)
        layout.addWidget(self.check_ssl_button)
        self._network_buttons.append(self.check_ssl_button)

        # Results
        layout.addWidget(QLabel("Certificate Info:"))
        self.ssl_result = QTextEdit()
        self.ssl_result.setReadOnly(True)
        layout.addWidget(self.ssl_result)

        layout.addStretch()
        widget.setLayout(layout)
        return widget

    def _create_security_headers_tab(self):
        """Create security headers tab"""
        widget = QWidget()
        layout = QVBoxLayout()

        # URL input
        url_layout = QHBoxLayout()
        url_layout.addWidget(QLabel("URL:"))
        self.headers_url = QLineEdit()
        self.headers_url.setPlaceholderText("e.g., https://example.com")
        url_layout.addWidget(self.headers_url)
        layout.addLayout(url_layout)

        # Check button
        self.check_headers_button = QPushButton("Check Headers")
        self.check_headers_button.clicked.connect(self._check_headers)
        layout.addWidget(self.check_headers_button)
        self._network_buttons.append(self.check_headers_button)

        # Results
        layout.addWidget(QLabel("Headers:"))
        self.headers_table = QTableWidget()
        self.headers_table.setColumnCount(2)
        self.headers_table.setHorizontalHeaderLabels(["Header", "Value"])
        layout.addWidget(self.headers_table)

        layout.addStretch()
        widget.setLayout(layout)
        return widget

    def _scan_ports(self):
        """Scan ports"""
        host = self.scan_host.text().strip()
        if not host:
            QMessageBox.warning(self, "Error", "Please enter target host")
            return
        start_port = self.port_start.value()
        end_port = self.port_end.value()
        if start_port > end_port:
            QMessageBox.warning(self, "Invalid range", "The start port must be less than or equal to the end port.")
            return

        def scan(cancel_event, progress):
            total = end_port - start_port + 1
            results = {}
            scanned = 0
            # Resolve the host once in the worker, so invalid names produce a
            # useful error instead of looking like a host with all ports closed.
            socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            for port in range(start_port, end_port + 1):
                if cancel_event.is_set():
                    break
                try:
                    with socket.create_connection((host, port), timeout=1):
                        results[port] = True
                except OSError:
                    results[port] = False
                scanned += 1
                progress(scanned, total, f"Scanning {host}: {scanned}/{total} ports (checking {port})")
            return {
                "host": host,
                "results": results,
                "scanned": scanned,
                "total": total,
                "cancelled": cancel_event.is_set(),
            }

        def show_results(result):
            open_ports = [port for port, is_open in result["results"].items() if is_open]
            state = "Stopped" if result["cancelled"] else "Completed"
            self.scan_results.setText(
                f"{state} port scan for {result['host']}:\n\n"
                f"Open ports: {open_ports if open_ports else 'None'}\n\n"
                f"Ports checked: {result['scanned']}/{result['total']}"
            )

        self._start_background_task("Starting port scan...", scan, show_results, cancellable=True)

    def _scan_common_ports(self):
        """Scan common ports"""
        host = self.scan_host.text().strip()
        if not host:
            QMessageBox.warning(self, "Error", "Please enter target host")
            return

        common_ports = {
            21: "FTP", 22: "SSH", 80: "HTTP", 443: "HTTPS", 3306: "MySQL",
            5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 3389: "RDP", 5900: "VNC",
        }

        def scan(cancel_event, progress):
            results = {}
            ports = list(common_ports.items())
            socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            for index, (port, service) in enumerate(ports, start=1):
                if cancel_event.is_set():
                    break
                try:
                    with socket.create_connection((host, port), timeout=1):
                        results[port] = service
                except OSError:
                    results[port] = "Closed"
                progress(index, len(ports), f"Checking common ports on {host}: {index}/{len(ports)}")
            return {
                "host": host,
                "results": results,
                "total": len(ports),
                "cancelled": cancel_event.is_set(),
            }

        def show_results(result):
            state = "Stopped" if result["cancelled"] else "Completed"
            text = f"{state} common port scan for {result['host']}:\n\n"
            for port, service in result["results"].items():
                text += f"Port {port:5d} ({service:15s}): {'OPEN' if service != 'Closed' else 'Closed'}\n"
            text += f"\nPorts checked: {len(result['results'])}/{result['total']}"
            self.scan_results.setText(text)

        self._start_background_task("Starting common port scan...", scan, show_results, cancellable=True)

    def _generate_hash(self):
        """Generate hash"""
        text = self.hash_text.text()
        algo = self.hash_algo.currentText().lower()

        if not text:
            QMessageBox.warning(self, "Error", "Please enter text")
            return

        try:
            hash_value = self.tester.generate_hash(text, algo)
            self.hash_result.setText(f"{algo.upper()}:\n{hash_value}")
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))

    def _verify_hash(self):
        """Verify hash"""
        text = self.hash_text.text()
        hash_value = self.verify_hash.text()

        if not text or not hash_value:
            QMessageBox.warning(self, "Error", "Please enter text and hash")
            return

        try:
            results = self.tester.verify_hash(text, hash_value)

            text_result = "Verification Results:\n\n"
            for algo, is_match in results.items():
                text_result += f"{algo.upper()}: {'MATCH' if is_match else 'NO MATCH'}\n"

            self.verify_result.setText(text_result)
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))

    def _check_password_strength(self):
        """Check password strength"""
        pwd = self.password_input.text()
        if not pwd:
            QMessageBox.warning(self, "Error", "Please enter password")
            return

        try:
            result = self.tester.check_password_strength(pwd)

            text = f"Password Strength: {result['strength']}\n"
            text += f"Score: {result['score']}/{result['max_score']}\n\n"

            if result['issues']:
                text += "Issues:\n"
                for issue in result['issues']:
                    text += f"- {issue}\n"
            else:
                text += "No issues found!"

            self.password_result.setText(text)
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))

    def _check_common_password(self):
        """Check if password is common"""
        pwd = self.password_input.text()
        if not pwd:
            QMessageBox.warning(self, "Error", "Please enter password")
            return

        try:
            is_common = self.tester.check_common_passwords(pwd)

            if is_common:
                self.password_result.setText("WARNING: This password is in the common passwords list!")
            else:
                self.password_result.setText("This password is NOT in the common passwords list.")
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))

    def _check_ssl(self):
        """Check SSL certificate"""
        host = self.ssl_host.text().strip()
        if not host:
            QMessageBox.warning(self, "Error", "Please enter host")
            return

        port = self.ssl_port.value()

        def check(cancel_event, progress):
            progress(0, 0, f"Checking TLS certificate for {host}:{port}...")
            result = self.tester.check_ssl_certificate(host, port)
            progress(1, 1, "TLS certificate check complete")
            return result

        def show_result(result):
            if result.get('valid'):
                text = "SSL Certificate Information:\n\n"
                for key, value in result.items():
                    if key != 'valid':
                        text += f"{key}: {value}\n"
            else:
                text = f"Error: {result.get('error', 'Unknown error')}"
            self.ssl_result.setText(text)

        self._start_background_task(f"Checking TLS certificate for {host}...", check, show_result)

    def _check_headers(self):
        """Check security headers"""
        url = self.headers_url.text().strip()
        if not url:
            QMessageBox.warning(self, "Error", "Please enter URL")
            return

        def check(cancel_event, progress):
            progress(0, 0, f"Checking response headers for {url}...")
            result = self.tester.check_security_headers(url)
            progress(1, 1, "Security header check complete")
            return result

        def show_result(result):
            self.headers_table.setRowCount(len(result))
            for row, (header, value) in enumerate(result.items()):
                self.headers_table.setItem(row, 0, QTableWidgetItem(header))
                self.headers_table.setItem(row, 1, QTableWidgetItem(str(value) if value else "Not set"))

        self._start_background_task(f"Checking headers for {url}...", check, show_result)

    def _start_background_task(self, message, task, success_handler, cancellable=False):
        """Start one background check and keep all widget updates on the UI thread."""
        if self._active_task is not None:
            return

        worker = _BackgroundTask(task)
        worker.signals.progress.connect(self._update_task_progress)
        worker.signals.finished.connect(self._finish_background_task)
        self._active_task = worker
        self._active_success_handler = success_handler
        for button in self._network_buttons:
            button.setEnabled(False)
        self.cancel_task_button.setEnabled(cancellable)
        self.task_status.setText(message)
        self.task_progress.setRange(0, 0)
        self._thread_pool.start(worker)

    def _update_task_progress(self, current, total, message):
        if total > 0:
            self.task_progress.setRange(0, total)
            self.task_progress.setValue(min(current, total))
        else:
            self.task_progress.setRange(0, 0)
        if message:
            self.task_status.setText(message)

    def _finish_background_task(self, result, error):
        worker = self._active_task
        success_handler = self._active_success_handler
        self._active_task = None
        self._active_success_handler = None
        for button in self._network_buttons:
            button.setEnabled(True)
        self.cancel_task_button.setEnabled(False)
        self.task_progress.setRange(0, 100)
        self.task_progress.setValue(100 if error is None else 0)

        if error is not None:
            self.task_status.setText("Check failed")
            QMessageBox.critical(self, "Security check failed", str(error))
            return

        was_cancelled = worker is not None and worker.cancel_event.is_set()
        self.task_status.setText("Scan stopped" if was_cancelled else "Complete")
        if success_handler is not None:
            success_handler(result)

    def _cancel_active_task(self):
        if self._active_task is None:
            return
        self._active_task.cancel()
        self.cancel_task_button.setEnabled(False)
        self.task_status.setText("Stopping after the current connection attempt...")

    def _stop_active_task(self):
        """Cancel outstanding scans before the application shuts down."""
        if self._active_task is not None:
            self._active_task.cancel()
            self._thread_pool.waitForDone(6000)
