"""
Dork Scanner UI Module
PyQt6 interface for Google dork scanning and SQL injection testing
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTabWidget, QPushButton,
    QLabel, QLineEdit, QComboBox, QTextEdit, QFileDialog, QMessageBox,
    QTableWidget, QTableWidgetItem, QListWidget, QListWidgetItem, QSpinBox,
    QInputDialog, QProgressBar, QApplication, QMenu
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer
from src.tools import DorkScanner, FastScanner
from datetime import datetime
import threading
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed


class NetworkOperationThread(QThread):
    """Execute one blocking network operation without freezing the GUI."""
    succeeded = pyqtSignal(object)
    failed = pyqtSignal(str)
    progress = pyqtSignal(int, int, str)

    def __init__(self, operation, cancellable=False):
        super().__init__()
        self.operation = operation
        self.cancellable = cancellable
        self.cancel_event = threading.Event()

    def run(self):
        try:
            if self.cancellable:
                self.succeeded.emit(self.operation(self.cancel_event, self.progress.emit))
            else:
                self.succeeded.emit(self.operation())
        except Exception as exc:
            self.failed.emit(str(exc))

    def cancel(self):
        self.cancel_event.set()


class ScanWorkerThread(QThread):
    """Worker thread for dork scanning"""
    progress_updated = pyqtSignal(int)
    scan_complete = pyqtSignal(dict)
    scan_stopped = pyqtSignal(dict)  # Emitted when scan is stopped
    error_occurred = pyqtSignal(str)
    urls_updated = pyqtSignal(list)  # Emit URLs in real-time
    
    def __init__(self, scanner, dorks, max_results):
        super().__init__()
        self.scanner = scanner
        self.dorks = dorks
        self.max_results = max_results
        self.running = True
    
    def run(self):
        """Run scan in background thread"""
        try:
            # Start scanning but check running flag
            results = {}
            for i, dork in enumerate(self.dorks):
                if not self.running:
                    # Scan was stopped - emit partial results
                    results['stopped'] = True
                    results['scanned_count'] = i
                    results['total_count'] = len(self.dorks)
                    self.scan_stopped.emit(results)
                    return
                
                # Scan single dork (this will update scanner's collected_urls)
                try:
                    urls = self.scanner.scan_single_dork(dork, self.max_results)
                    results[dork] = urls
                    
                    # Emit collected URLs in real-time
                    current_urls = list(self.scanner.get_collected_urls())
                    if current_urls:
                        self.urls_updated.emit(current_urls)
                    
                except:
                    results[dork] = []
            
            # Completed successfully
            self.scan_complete.emit(results)
        except Exception as e:
            self.error_occurred.emit(str(e))
    
    def stop(self):
        """Stop scanning"""
        self.running = False


class SingleDorkWorkerThread(QThread):
    """Worker thread for single dork scanning"""
    scan_complete = pyqtSignal(list)
    error_occurred = pyqtSignal(str)
    
    def __init__(self, scanner, dork, max_results):
        super().__init__()
        self.scanner = scanner
        self.dork = dork
        self.max_results = max_results
    
    def run(self):
        """Run scan in background thread"""
        try:
            urls = self.scanner.scan_single_dork(self.dork, self.max_results)
            self.scan_complete.emit(urls)
        except Exception as e:
            self.error_occurred.emit(str(e))


class SQLiScannerThread(QThread):
    """Worker thread for SQL injection scanning"""
    url_scanned = pyqtSignal(dict)  # Emits result dict
    scan_complete = pyqtSignal()
    error_occurred = pyqtSignal(str)
    progress_update = pyqtSignal(int, int)  # current, total
    
    def __init__(self, scanner, urls):
        super().__init__()
        self.scanner = scanner
        self.urls = urls
        self.running = True
    
    def run(self):
        """Run SQL injection scanning in background thread"""
        try:
            for idx, url in enumerate(self.urls):
                if not self.running:
                    break
                
                try:
                    # Perform all checks
                    pattern_result = self.scanner.detect_sql_injection_patterns(url)
                    payload_result = self.scanner.test_sql_injection_payloads(url)
                    error_result = self.scanner.check_sql_errors(url)
                    
                    # Emit result
                    result = {
                        'url': url,
                        'pattern_result': pattern_result,
                        'payload_result': payload_result,
                        'error_result': error_result
                    }
                    self.url_scanned.emit(result)
                    self.progress_update.emit(idx + 1, len(self.urls))
                    
                except Exception as e:
                    self.error_occurred.emit(f"Error scanning {url}: {str(e)}")
            
            self.scan_complete.emit()
        except Exception as e:
            self.error_occurred.emit(str(e))
    
    def stop(self):
        """Stop scanning"""
        self.running = False


class URLScannerThread(QThread):
    """Worker thread for scanning URLs for vulnerabilities"""
    progress_update = pyqtSignal(str)
    vulnerable_found = pyqtSignal(dict)  # Confirmed result with evidence
    potential_found = pyqtSignal(dict)  # Potential/indeterminate result for review
    clean_found = pyqtSignal(str)  # Emit individual clean URL
    scan_complete = pyqtSignal(dict)
    error_occurred = pyqtSignal(str)
    
    def __init__(self, scanner, urls):
        super().__init__()
        self.scanner = scanner
        self.urls = urls
        self.running = True
        self.vulnerable_urls = []
        self.potential_results = []
        self.clean_urls = []
        self.batch_size = 50  # Process in batches to prevent memory issues
    
    def run(self):
        """Run URL vulnerability scanning in background thread with optimized concurrent requests"""
        try:
            total = len(self.urls)
            
            # Process in larger batches with concurrent requests
            for batch_start in range(0, total, self.batch_size):
                if not self.running:
                    break
                
                batch_end = min(batch_start + self.batch_size, total)
                batch_urls = self.urls[batch_start:batch_end]
                
                # Process URLs concurrently within batch
                with ThreadPoolExecutor(max_workers=5) as executor:
                    futures = {}
                    for idx, url in enumerate(batch_urls):
                        if not self.running:
                            break
                        
                        url_num = batch_start + idx + 1
                        future = executor.submit(self._scan_single_url, url, url_num, total)
                        futures[future] = (url, url_num)
                    
                    # Collect results as they complete
                    for future in as_completed(futures):
                        if not self.running:
                            break
                        
                        try:
                            finding = future.result()
                            url, url_num = futures[future]
                            finding['url'] = url

                            if finding['status'] == 'confirmed':
                                self.vulnerable_urls.append(url)
                                self.vulnerable_found.emit(finding)
                                status = "CONFIRMED"
                            elif finding['status'] == 'not_detected':
                                self.clean_urls.append(url)
                                self.clean_found.emit(url)
                                status = "NO FINDING"
                            else:
                                self.potential_results.append(finding)
                                self.potential_found.emit(finding)
                                status = finding['status'].upper()
                            
                            percentage = int((url_num / total) * 100)
                            progress_msg = f"[{percentage}%] ({url_num}/{total}) {status}: {url[:50]}"
                            self.progress_update.emit(progress_msg)
                            
                        except Exception as e:
                            url, url_num = futures[future]
                            percentage = int((url_num / total) * 100)
                            self.progress_update.emit(f"[{percentage}%] ({url_num}/{total}) ERROR: {url[:40]}")
                            finding = {
                                'url': url, 'status': 'inconclusive', 'confidence': 'none',
                                'evidence': [], 'error': str(e),
                            }
                            self.potential_results.append(finding)
                            self.potential_found.emit(finding)
                
                # More sleep between batches for UI responsiveness
                if batch_end < total and self.running:
                    self.msleep(50)
            
            # Emit complete results
            results = {
                'vulnerable': self.vulnerable_urls,
                'potential': self.potential_results,
                'clean': self.clean_urls,
                'total': total
            }
            self.scan_complete.emit(results)
        
        except Exception as e:
            self.error_occurred.emit(f"Scan error: {str(e)}")
    
    def _scan_single_url(self, url: str, url_num: int, total: int) -> dict:
        """Return a tri-state result with confidence and evidence."""
        try:
            pattern_result = self.scanner.detect_sql_injection_patterns(url)
            risk_level = pattern_result.get('risk_level', 'Very Low')
            payload_result = self.scanner.test_sql_injection_payloads(url)
            evidence = list(payload_result.get('evidence', []))
            status = payload_result.get('status', 'not_testable')
            confidence = payload_result.get('confidence', 'none')

            if status not in {
                'confirmed', 'potential', 'inconclusive', 'not_testable', 'not_detected'
            }:
                if pattern_result.get('issues'):
                    status = 'indication'
                    confidence = 'low'
                    evidence.append({'type': 'url_pattern', 'details': pattern_result['issues']})
                else:
                    status = 'not_detected'

            if status in {'not_testable', 'not_detected'} and pattern_result.get('issues'):
                status = 'indication'
                confidence = 'low'
                evidence.append({'type': 'url_pattern', 'details': pattern_result['issues']})

            if risk_level == 'High' and status not in {'confirmed', 'potential'}:
                error_result = self.scanner.check_sql_errors(url)
                if error_result.get('has_sql_errors'):
                    if status == 'not_detected':
                        status = 'indication'
                        confidence = 'low'
                    evidence.extend(error_result.get('evidence', []))

            return {
                'url': url,
                'status': status,
                'confidence': confidence,
                'evidence': evidence,
            }
        except Exception as exc:
            return {
                'url': url, 'status': 'inconclusive', 'confidence': 'none',
                'evidence': [], 'error': str(exc),
            }
    
    def stop(self):
        """Stop scanning"""
        self.running = False


class FileLoaderThread(QThread):
    """Worker thread for loading URLs from file in background"""
    progress_update = pyqtSignal(str)
    urls_loaded = pyqtSignal(list)
    error_occurred = pyqtSignal(str)
    
    def __init__(self, file_path):
        super().__init__()
        self.file_path = file_path
        self.running = True
    
    def run(self):
        """Load URLs from file in background thread"""
        try:
            # First pass: count total lines
            total_lines = 0
            try:
                with open(self.file_path, 'r', encoding='utf-8') as f:
                    for _ in f:
                        total_lines += 1
            except Exception as e:
                self.error_occurred.emit(f"Failed to read file: {str(e)}")
                return
            
            if total_lines == 0:
                self.error_occurred.emit("File is empty")
                return
            
            # Second pass: load URLs with progress tracking
            urls = []
            current_line = 0
            
            with open(self.file_path, 'r', encoding='utf-8') as f:
                for line in f:
                    if not self.running:
                        return
                    
                    current_line += 1
                    line = line.strip()
                    
                    # Skip empty lines and comments
                    if line and not line.startswith('#'):
                        urls.append(line)
                    
                    # Progress update every 100 lines
                    if current_line % 100 == 0 or current_line == total_lines:
                        percentage = int((current_line / total_lines) * 100)
                        progress_msg = f"Loading... {current_line}/{total_lines} lines ({percentage}%) - Found {len(urls)} URLs"
                        self.progress_update.emit(progress_msg)
                        self.msleep(5)  # Allow UI to update
            
            if urls:
                self.urls_loaded.emit(urls)
            else:
                self.error_occurred.emit("No valid URLs found in file")
        
        except Exception as e:
            self.error_occurred.emit(f"Error loading file: {str(e)}")
    
    def stop(self):
        """Stop loading"""
        self.running = False


class DorkScannerUI(QWidget):
    """Dork Scanner UI Component"""
    
    def __init__(self):
        super().__init__()
        self.scanner = DorkScanner()
        self.fast_scanner = FastScanner(max_workers=10, timeout=5)  # Fast parallel scanner
        self.parent_tabs = None
        self.scan_thread = None
        self.single_dork_thread = None
        self.sqli_scan_thread = None
        self.url_scan_thread = None
        self.file_loader_thread = None  # Thread for loading URLs from file
        self.loaded_urls = []  # Store loaded URLs from file
        self.current_vulnerable_urls = []  # Store current vulnerable results
        self.current_potential_urls = []
        self.current_clean_urls = []  # Store current clean results
        self._network_operation_worker = None
        self._setup_logger_callbacks()
        self.init_ui()
    
    def _setup_logger_callbacks(self):
        """Setup logger callbacks"""
        def on_log(log_entry):
            # Update will happen in UI thread
            pass
        
        def on_progress(progress, current, total):
            # Update will happen in UI thread
            pass
        
        def on_complete():
            # Update will happen in UI thread
            pass
        
        self.scanner.logger.on_log = on_log
        self.scanner.logger.on_progress = on_progress
        self.scanner.logger.on_complete = on_complete

    def _run_network_operation(self, operation, on_success, on_error, cancellable=False):
        """Run one network operation in a retained Qt worker."""
        if self._network_operation_worker and self._network_operation_worker.isRunning():
            QMessageBox.information(self, "Operation in progress", "Wait for the current network check to finish.")
            return
        worker = NetworkOperationThread(operation, cancellable=cancellable)
        self._network_operation_worker = worker
        worker.succeeded.connect(on_success)
        worker.failed.connect(on_error)
        worker.progress.connect(self._update_network_progress)
        worker.finished.connect(lambda: setattr(self, "_network_operation_worker", None))
        worker.finished.connect(lambda: self.fast_cancel_button.setEnabled(False)
                                if hasattr(self, 'fast_cancel_button') else None)
        if hasattr(self, 'fast_cancel_button'):
            self.fast_cancel_button.setEnabled(cancellable)
        worker.start()

    def _update_network_progress(self, current, total, message):
        if hasattr(self, 'fast_stats_label') and message:
            self.fast_stats_label.setText(f"Status: {message}")

    def _cancel_network_operation(self):
        worker = self._network_operation_worker
        if worker is None or not worker.isRunning():
            return
        worker.cancel()
        if hasattr(self, 'fast_cancel_button'):
            self.fast_cancel_button.setEnabled(False)
        if hasattr(self, 'fast_stats_label'):
            self.fast_stats_label.setText("Status: Stopping after active requests finish...")

    def _on_fast_network_error(self, error):
        self._log_fast(f"ERROR: {error}")
        self.fast_stats_label.setText("Status: Error")
        QMessageBox.critical(self, "Network operation failed", error)
    
    def init_ui(self):
        """Initialize UI components"""
        layout = QVBoxLayout()
        
        # Title
        title = QLabel("Dork Scanner & SQL Injection Finder")
        title.setStyleSheet("font-size: 16px; font-weight: bold;")
        layout.addWidget(title)
        
        # Create tabs
        self.main_tabs = QTabWidget()
        self.main_tabs.addTab(self._create_dork_list_tab(), "Dork List")
        self.main_tabs.addTab(self._create_google_dorking_tab(), "Google Dorking")
        self.main_tabs.addTab(self._create_fast_scanner_tab(), "⚡ Fast Scanner")
        self.main_tabs.addTab(self._create_url_scanner_tab(), "URL Scanner")
        self.sql_injection_tab = self._create_sql_injection_tab()
        self.main_tabs.addTab(self.sql_injection_tab, "SQL Injection")
        self.main_tabs.addTab(self._create_database_dumper_tab(), "Dump SQL")
        self.main_tabs.addTab(self._create_vulnerable_urls_tab(), "Vulnerable URLs")
        
        layout.addWidget(self.main_tabs)
        self.setLayout(layout)
    def _create_dork_list_tab(self):
        """Create dork list management tab"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # File operations
        file_layout = QHBoxLayout()
        
        load_btn = QPushButton("Load Dork File")
        load_btn.clicked.connect(self._load_dork_file)
        file_layout.addWidget(load_btn)
        
        default_btn = QPushButton("Load Default Dorks")
        default_btn.clicked.connect(self._load_default_dorks)
        file_layout.addWidget(default_btn)
        
        clear_btn = QPushButton("Clear List")
        clear_btn.clicked.connect(self._clear_dork_list)
        file_layout.addWidget(clear_btn)
        
        layout.addLayout(file_layout)
        
        # Add single dork
        add_layout = QHBoxLayout()
        add_layout.addWidget(QLabel("Add Dork:"))
        self.dork_input = QLineEdit()
        self.dork_input.setPlaceholderText("e.g., inurl:.php?id=")
        add_layout.addWidget(self.dork_input)
        
        add_dork_btn = QPushButton("Add")
        add_dork_btn.clicked.connect(self._add_single_dork)
        add_layout.addWidget(add_dork_btn)
        layout.addLayout(add_layout)
        
        # Dork list display
        layout.addWidget(QLabel("Current Dork List:"))
        self.dork_list_widget = QListWidget()
        layout.addWidget(self.dork_list_widget)
        
        # Statistics
        layout.addWidget(QLabel("Statistics:"))
        self.dork_stats = QTextEdit()
        self.dork_stats.setReadOnly(True)
        self.dork_stats.setMaximumHeight(150)
        layout.addWidget(self.dork_stats)
        
        # Action buttons
        action_layout = QHBoxLayout()
        
        analyze_btn = QPushButton("Analyze Dork List")
        analyze_btn.clicked.connect(self._analyze_dork_list)
        action_layout.addWidget(analyze_btn)
        
        # Start scanning button (prominent)
        start_btn = QPushButton("▶ START SCANNING URLs")
        start_btn.setStyleSheet("""
            QPushButton {
                background-color: #2ecc71;
                color: white;
                font-weight: bold;
                padding: 10px;
                font-size: 12px;
            }
            QPushButton:hover {
                background-color: #27ae60;
            }
        """)
        start_btn.clicked.connect(self._switch_to_scan_tab)
        action_layout.addWidget(start_btn)
        
        layout.addLayout(action_layout)
        
        layout.addStretch()
        widget.setLayout(layout)
        return widget
    
    def _create_google_dorking_tab(self):
        """Create Google dorking tab"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Scan options
        layout.addWidget(QLabel("Google Dorking - Collect URLs from Search Results"))
        layout.addWidget(QLabel("-" * 60))
        
        # Results limit
        results_layout = QHBoxLayout()
        results_layout.addWidget(QLabel("URLs per Dork:"))
        self.results_per_dork = QSpinBox()
        self.results_per_dork.setValue(5)
        self.results_per_dork.setMinimum(1)
        self.results_per_dork.setMaximum(50)
        results_layout.addWidget(self.results_per_dork)
        layout.addLayout(results_layout)
        
        # Search engine selection
        engine_layout = QHBoxLayout()
        engine_layout.addWidget(QLabel("Search Engine:"))
        self.search_engine_combo = QComboBox()
        self.search_engine_combo.addItems(["DuckDuckGo", "Bing", "Both (DuckDuckGo + Bing)"])
        self.search_engine_combo.currentTextChanged.connect(self._on_search_engine_changed)
        engine_layout.addWidget(self.search_engine_combo)
        engine_layout.addStretch()
        layout.addLayout(engine_layout)
        
        # Proxy settings
        proxy_layout = QHBoxLayout()
        proxy_layout.addWidget(QLabel("HTTP Proxy:"))
        self.http_proxy_input = QLineEdit()
        self.http_proxy_input.setPlaceholderText("host:port or host:port:user:pass")
        proxy_layout.addWidget(self.http_proxy_input)
        proxy_layout.addWidget(QLabel("HTTPS Proxy:"))
        self.https_proxy_input = QLineEdit()
        self.https_proxy_input.setPlaceholderText("host:port or host:port:user:pass")
        proxy_layout.addWidget(self.https_proxy_input)
        apply_proxy_btn = QPushButton("Apply Proxy")
        apply_proxy_btn.clicked.connect(self._apply_proxy_settings)
        proxy_layout.addWidget(apply_proxy_btn)
        layout.addLayout(proxy_layout)
        
        self.proxy_status = QLabel("Proxy: direct connection")
        self.proxy_status.setStyleSheet("color: #7f8c8d;")
        layout.addWidget(self.proxy_status)
        
        # Main scanning buttons
        btn_layout = QHBoxLayout()
        
        # START SCANNING button (prominent)
        start_scan_btn = QPushButton("🔍 START SCANNING DORKS")
        start_scan_btn.setStyleSheet("""
            QPushButton {
                background-color: #e74c3c;
                color: white;
                font-weight: bold;
                padding: 15px;
                font-size: 13px;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #c0392b;
            }
        """)
        start_scan_btn.clicked.connect(self._start_dork_scanning)
        btn_layout.addWidget(start_scan_btn)
        
        # STOP SCANNING button
        self.stop_scan_btn = QPushButton("⏹ STOP SCANNING")
        self.stop_scan_btn.setStyleSheet("""
            QPushButton {
                background-color: #95a5a6;
                color: white;
                font-weight: bold;
                padding: 15px;
                font-size: 13px;
                border-radius: 5px;
                border: none;
            }
            QPushButton:hover {
                background-color: #7f8c8d;
            }
            QPushButton:pressed {
                background-color: #34495e;
            }
        """)
        self.stop_scan_btn.clicked.connect(self._stop_dork_scanning)
        self.stop_scan_btn.setEnabled(False)
        self._update_stop_button_style(False)  # Initial style
        btn_layout.addWidget(self.stop_scan_btn)
        
        # Single dork scan
        single_btn = QPushButton("Scan Single Dork")
        single_btn.clicked.connect(self._scan_single_dork)
        btn_layout.addWidget(single_btn)
        
        # Clear collected
        clear_btn = QPushButton("Clear Collected URLs")
        clear_btn.clicked.connect(self._clear_collected_urls)
        btn_layout.addWidget(clear_btn)
        
        layout.addLayout(btn_layout)
        
        # Status
        self.dork_status = QLabel("Ready to scan. Load dorks first!")
        self.dork_status.setStyleSheet("color: #3498db; font-weight: bold;")
        layout.addWidget(self.dork_status)
        
        # Progress bar
        self.scan_progress = QProgressBar()
        self.scan_progress.setValue(0)
        layout.addWidget(self.scan_progress)
        
        # Logs display
        layout.addWidget(QLabel("Scan Progress Logs:"))
        self.scan_logs = QTextEdit()
        self.scan_logs.setReadOnly(True)
        self.scan_logs.setMaximumHeight(150)
        layout.addWidget(self.scan_logs)
        
        # Collected URLs
        layout.addWidget(QLabel("Collected URLs:"))
        self.collected_urls_widget = QListWidget()
        layout.addWidget(self.collected_urls_widget)
        
        # Export buttons
        export_layout = QHBoxLayout()
        export_txt_btn = QPushButton("Export URLs (TXT)")
        export_txt_btn.clicked.connect(lambda: self._export_collected_urls('txt'))
        export_layout.addWidget(export_txt_btn)
        
        export_csv_btn = QPushButton("Export URLs (CSV)")
        export_csv_btn.clicked.connect(lambda: self._export_collected_urls('csv'))
        export_layout.addWidget(export_csv_btn)
        
        layout.addLayout(export_layout)
        
        # Info
        info_text = QTextEdit()
        info_text.setReadOnly(True)
        info_text.setMaximumHeight(100)
        info_text.setText(
            "ℹ️ TIPS:\n"
            "• Load Default Dorks atau Custom Dorks dari 'Dork List' tab\n"
            "• Klik 'START SCANNING DORKS' untuk scan semua dorks\n"
            "• URLs akan dikumpulkan dari DuckDuckGo search results\n"
            "• Lihat progress logs di bagian 'Scan Progress Logs'\n"
            "• Berikutnya Anda bisa scan URLs untuk SQL Injection"
        )
        layout.addWidget(info_text)
        
        layout.addStretch()
        widget.setLayout(layout)
        return widget
    
    def _create_url_scanner_tab(self):
        """Create URL scanner tab"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Load URLs from file
        layout.addWidget(QLabel("Load URLs from File:"))
        file_layout = QHBoxLayout()
        
        load_btn = QPushButton("Load URLs from TXT File")
        load_btn.setStyleSheet("""
            QPushButton {
                background-color: #3498db;
                color: white;
                font-weight: bold;
                padding: 10px;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #2980b9;
            }
        """)
        load_btn.clicked.connect(self._load_urls_from_file)
        file_layout.addWidget(load_btn)
        
        clear_file_btn = QPushButton("Clear URLs")
        clear_file_btn.clicked.connect(self._clear_scanner_urls)
        file_layout.addWidget(clear_file_btn)
        
        file_layout.addStretch()
        layout.addLayout(file_layout)
        
        # URL list display
        layout.addWidget(QLabel("URLs to Scan:"))
        self.url_list_display = QTextEdit()
        self.url_list_display.setReadOnly(True)
        self.url_list_display.setPlaceholderText("URLs will be loaded here after selecting a file")
        self.url_list_display.setMaximumHeight(100)
        layout.addWidget(self.url_list_display)
        
        # Single URL test (deprecated, kept for backward compatibility)
        layout.addWidget(QLabel("Or Test Single URL:"))
        
        url_layout = QHBoxLayout()
        url_layout.addWidget(QLabel("URL:"))
        self.test_url = QLineEdit()
        self.test_url.setPlaceholderText("e.g., http://example.com/product.php?id=1")
        url_layout.addWidget(self.test_url)
        layout.addLayout(url_layout)
        
        # Test buttons
        btn_layout = QHBoxLayout()
        
        detect_btn = QPushButton("Detect Patterns")
        detect_btn.clicked.connect(self._detect_sql_patterns)
        btn_layout.addWidget(detect_btn)
        
        test_payload_btn = QPushButton("Test Payloads")
        test_payload_btn.clicked.connect(self._test_payloads)
        btn_layout.addWidget(test_payload_btn)
        
        check_errors_btn = QPushButton("Check SQL Errors")
        check_errors_btn.clicked.connect(self._check_sql_errors)
        btn_layout.addWidget(check_errors_btn)
        
        # Scan all URLs button
        scan_all_btn = QPushButton("Scan All Loaded URLs")
        scan_all_btn.setStyleSheet("""
            QPushButton {
                background-color: #e74c3c;
                color: white;
                font-weight: bold;
                padding: 10px;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #c0392b;
            }
        """)
        scan_all_btn.clicked.connect(self._scan_all_urls_vulnerabilities)
        btn_layout.addWidget(scan_all_btn)

        self.stop_loaded_scan_btn = QPushButton("Stop URL Scan")
        self.stop_loaded_scan_btn.setEnabled(False)
        self.stop_loaded_scan_btn.clicked.connect(self._stop_loaded_url_scan)
        btn_layout.addWidget(self.stop_loaded_scan_btn)
        self.url_scan_status = QLabel("Ready")
        btn_layout.addWidget(self.url_scan_status, 1)
        
        layout.addLayout(btn_layout)
        
        # Results - separate confirmed findings from results needing review
        results_splitter = QHBoxLayout()
        
        # Vulnerable URLs section
        vulnerable_layout = QVBoxLayout()
        vulnerable_header = QHBoxLayout()
        vulnerable_header.addWidget(QLabel("🔴 CONFIRMED:"))
        
        copy_vulnerable_btn = QPushButton("📋 Copy Vulnerable")
        copy_vulnerable_btn.setStyleSheet("""
            QPushButton {
                background-color: #e74c3c;
                color: white;
                font-weight: bold;
                padding: 5px 10px;
                border-radius: 3px;
            }
            QPushButton:hover {
                background-color: #c0392b;
            }
        """)
        copy_vulnerable_btn.clicked.connect(self._copy_vulnerable_urls)
        vulnerable_header.addWidget(copy_vulnerable_btn)
        vulnerable_header.addStretch()
        vulnerable_layout.addLayout(vulnerable_header)
        
        self.vulnerable_results = QTextEdit()
        self.vulnerable_results.setReadOnly(True)
        self.vulnerable_results.setPlaceholderText("Confirmed findings will appear here...")
        vulnerable_layout.addWidget(self.vulnerable_results)

        potential_layout = QVBoxLayout()
        potential_header = QHBoxLayout()
        potential_header.addWidget(QLabel("🟠 NEEDS REVIEW:"))
        copy_potential_btn = QPushButton("Copy Review List")
        copy_potential_btn.clicked.connect(self._copy_potential_urls)
        potential_header.addWidget(copy_potential_btn)
        potential_header.addStretch()
        potential_layout.addLayout(potential_header)
        self.potential_results = QTextEdit()
        self.potential_results.setReadOnly(True)
        self.potential_results.setPlaceholderText("Potential or inconclusive results will appear here...")
        potential_layout.addWidget(self.potential_results)
        
        # Clean URLs section
        clean_layout = QVBoxLayout()
        clean_header = QHBoxLayout()
        clean_header.addWidget(QLabel("🟢 NO FINDING:"))
        
        copy_clean_btn = QPushButton("📋 Copy Clean")
        copy_clean_btn.setStyleSheet("""
            QPushButton {
                background-color: #27ae60;
                color: white;
                font-weight: bold;
                padding: 5px 10px;
                border-radius: 3px;
            }
            QPushButton:hover {
                background-color: #229954;
            }
        """)
        copy_clean_btn.clicked.connect(self._copy_clean_urls)
        clean_header.addWidget(copy_clean_btn)
        clean_header.addStretch()
        clean_layout.addLayout(clean_header)
        
        self.clean_results = QTextEdit()
        self.clean_results.setReadOnly(True)
        self.clean_results.setPlaceholderText("Clean URLs will appear here...")
        clean_layout.addWidget(self.clean_results)
        
        # Keep the three result groups visible together for quick comparison.
        results_splitter.addLayout(vulnerable_layout)
        results_splitter.addLayout(potential_layout)
        results_splitter.addLayout(clean_layout)
        
        layout.addLayout(results_splitter)
        
        # Keep single-result text area hidden for compatibility
        self.scanner_results = QTextEdit()
        self.scanner_results.setReadOnly(True)
        self.scanner_results.setVisible(False)
        layout.addWidget(self.scanner_results)
        
        layout.addStretch()
        widget.setLayout(layout)
        return widget
    
    def _create_sql_injection_tab(self):
        """Create SQL injection testing tab - SQLi Dumper style"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # URL Queue section
        layout.addWidget(QLabel("URL Queue - Automatic SQL Injection Scanner:"))
        
        # URL input
        url_input_layout = QHBoxLayout()
        url_input_layout.addWidget(QLabel("URLs (one per line):"))
        self.bulk_urls = QTextEdit()
        self.bulk_urls.setPlaceholderText("http://example1.com/product.php?id=1\nhttp://example2.com/page.php?cat=1")
        self.bulk_urls.setMaximumHeight(120)
        url_input_layout.addWidget(self.bulk_urls)
        layout.addLayout(url_input_layout)
        
        # Control buttons
        control_layout = QHBoxLayout()
        
        self.start_scan_btn = QPushButton("▶ Start Scanner")
        self.start_scan_btn.setStyleSheet("background-color: #27ae60; color: white; font-weight: bold; padding: 8px;")
        self.start_scan_btn.clicked.connect(self._start_sqli_scanner)
        control_layout.addWidget(self.start_scan_btn)
        
        self.stop_scan_btn = QPushButton("⏸ Stop Scanner")
        self.stop_scan_btn.setEnabled(False)
        self.stop_scan_btn.clicked.connect(self._stop_sqli_scanner)
        control_layout.addWidget(self.stop_scan_btn)
        
        clear_btn = QPushButton("Clear Results")
        clear_btn.clicked.connect(self._clear_sqli_results)
        control_layout.addWidget(clear_btn)
        
        layout.addLayout(control_layout)
        
        # Statistics
        stats_layout = QHBoxLayout()
        self.scan_stats = QLabel("Queue: 0 | Confirmed: 0 | Needs review: 0 | No finding: 0")
        self.scan_stats.setStyleSheet("font-weight: bold; color: #3498db;")
        stats_layout.addWidget(self.scan_stats)
        layout.addLayout(stats_layout)
        
        # Category tabs for results
        self.result_tabs = QTabWidget()
        
        # Exploitables tab
        self.exploitable_table = self._create_result_table()
        self.result_tabs.addTab(self.exploitable_table, "Confirmed (0)")
        
        # Injectables tab
        self.injectable_table = self._create_result_table()
        self.result_tabs.addTab(self.injectable_table, "Needs Review (0)")
        
        # Non-Injectables tab
        self.non_injectable_table = self._create_result_table()
        self.result_tabs.addTab(self.non_injectable_table, "No Finding (0)")
        
        layout.addWidget(self.result_tabs)
        
        # Action buttons for selected URLs
        action_layout = QHBoxLayout()
        self.dump_btn = QPushButton("🗂️ Go to Dumper")
        self.dump_btn.clicked.connect(self._go_to_dumper)
        action_layout.addWidget(self.dump_btn)
        
        export_exploitable_btn = QPushButton("Export Exploitables")
        export_exploitable_btn.clicked.connect(lambda: self._export_results('exploitable'))
        action_layout.addWidget(export_exploitable_btn)
        
        layout.addLayout(action_layout)
        
        # Initialize counters
        self.exploitable_count = 0
        self.injectable_count = 0
        self.non_injectable_count = 0
        
        widget.setLayout(layout)
        return widget
    
    def _create_result_table(self):
        """Create a result table for SQL injection results"""
        table = QTableWidget()
        table.setColumnCount(9)
        table.setHorizontalHeaderLabels([
            "URL", "Method", "SQL Type", "Pattern Risk",
            "Parameters", "HTTP", "Finding", "Confidence", "Evidence"
        ])
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        table.customContextMenuRequested.connect(self._show_result_context_menu)
        return table
    
    def _create_vulnerable_urls_tab(self):
        """Create vulnerable URLs management tab"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Add new vulnerable URL
        add_layout = QVBoxLayout()
        add_layout.addWidget(QLabel("Add Vulnerable URL:"))
        
        url_input_layout = QHBoxLayout()
        url_input_layout.addWidget(QLabel("URL:"))
        self.vuln_url_input = QLineEdit()
        url_input_layout.addWidget(self.vuln_url_input)
        add_layout.addLayout(url_input_layout)
        
        type_layout = QHBoxLayout()
        type_layout.addWidget(QLabel("Type:"))
        self.vuln_type = QComboBox()
        self.vuln_type.addItems(["SQL Injection", "XSS", "LFI", "RFI", "CSRF", "Other"])
        type_layout.addWidget(self.vuln_type)
        
        severity_layout = QHBoxLayout()
        severity_layout.addWidget(QLabel("Severity:"))
        self.vuln_severity = QComboBox()
        self.vuln_severity.addItems(["Critical", "High", "Medium", "Low"])
        severity_layout.addWidget(self.vuln_severity)
        
        type_layout.addLayout(severity_layout)
        add_layout.addLayout(type_layout)
        
        add_btn = QPushButton("Add URL")
        add_btn.clicked.connect(self._add_vulnerable_url)
        add_layout.addWidget(add_btn)
        
        layout.addLayout(add_layout)
        
        # Vulnerable URLs list
        layout.addWidget(QLabel("Collected Vulnerable URLs:"))
        self.vuln_table = QTableWidget()
        self.vuln_table.setColumnCount(7)
        self.vuln_table.setHorizontalHeaderLabels([
            "URL", "Type", "Severity", "Finding", "Confidence", "Risk Level", "Timestamp"
        ])
        layout.addWidget(self.vuln_table)
        
        # Export options
        export_layout = QHBoxLayout()
        
        export_txt_btn = QPushButton("Export as TXT")
        export_txt_btn.clicked.connect(lambda: self._export_urls('txt'))
        export_layout.addWidget(export_txt_btn)
        
        export_csv_btn = QPushButton("Export as CSV")
        export_csv_btn.clicked.connect(lambda: self._export_urls('csv'))
        export_layout.addWidget(export_csv_btn)
        
        clear_btn = QPushButton("Clear All")
        clear_btn.clicked.connect(self._clear_vulnerable_urls)
        export_layout.addWidget(clear_btn)
        
        layout.addLayout(export_layout)
        
        layout.addStretch()
        widget.setLayout(layout)
        return widget
    
    # ==================== Dork List Methods ====================
    def _load_dork_file(self):
        """Load dork file"""
        filepath, _ = QFileDialog.getOpenFileName(
            self, "Select Dork File", "", "Text Files (*.txt);;All Files (*.*)"
        )
        if filepath:
            success, count = self.scanner.load_dork_file(filepath)
            if success:
                self._refresh_dork_list()
                QMessageBox.information(self, "Success", f"Loaded {count} dorks")
            else:
                QMessageBox.critical(self, "Error", "Failed to load file")
    
    def _load_default_dorks(self):
        """Load default dorks"""
        default_dorks = self.scanner.get_default_dorks()
        self.scanner.clear_dork_list()
        
        for category, dorks in default_dorks.items():
            for dork in dorks:
                self.scanner.add_dork(dork)
        
        self._refresh_dork_list()
        QMessageBox.information(
            self, "Success",
            f"Loaded {sum(len(dorks) for dorks in default_dorks.values())} default dorks"
        )
    
    def _add_single_dork(self):
        """Add single dork"""
        dork = self.dork_input.text()
        if dork:
            self.scanner.add_dork(dork)
            self.dork_input.clear()
            self._refresh_dork_list()
        else:
            QMessageBox.warning(self, "Error", "Please enter a dork")
    
    def _clear_dork_list(self):
        """Clear dork list"""
        reply = QMessageBox.question(
            self, "Confirm", "Clear all dorks?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.scanner.clear_dork_list()
            self._refresh_dork_list()
    
    def _refresh_dork_list(self):
        """Refresh dork list display"""
        self.dork_list_widget.clear()
        for dork in self.scanner.get_dork_list():
            self.dork_list_widget.addItem(dork)
    
    def _analyze_dork_list(self):
        """Analyze dork list"""
        analysis = self.scanner.analyze_dork_list()
        
        text = f"Total Dorks: {analysis['total_dorks']}\n\n"
        text += "Breakdown:\n"
        for category, count in analysis['types'].items():
            text += f"  {category}: {count}\n"
        
        if analysis['sample_dorks']:
            text += "\nSample Dorks:\n"
            for dork in analysis['sample_dorks']:
                text += f"  - {dork}\n"
        
        self.dork_stats.setText(text)
    
    def _switch_to_scan_tab(self):
        """Switch to URL Scanner tab"""
        if self.scanner.get_dork_list():
            if self.parent_tabs:
                self.parent_tabs.setCurrentIndex(1)  # SQL Injection tab
            QMessageBox.information(
                self, "Ready",
                "Switched to SQL Injection Scanner.\n\n"
                "You can now:\n"
                "1. Enter URLs to scan\n"
                "2. Detect SQL injection patterns\n"
                "3. Test payloads\n"
                "4. Check for SQL errors"
            )
        else:
            QMessageBox.warning(
                self, "Error",
                "Please load a dork list first!"
            )
    
    # ==================== Google Dorking Methods ====================
    def _apply_proxy_settings(self):
        """Apply proxy settings to scanner"""
        proxies = self.scanner.set_proxies(
            self.http_proxy_input.text(),
            self.https_proxy_input.text()
        )
        if proxies:
            http_desc = proxies.get('http', '—')
            https_desc = proxies.get('https', '—')
            self.proxy_status.setText(f"Proxy enabled (http: {http_desc}, https: {https_desc})")
            self.proxy_status.setStyleSheet("color: #27ae60; font-weight: bold;")
        else:
            self.proxy_status.setText("Proxy: direct connection")
            self.proxy_status.setStyleSheet("color: #7f8c8d;")
    
    def _on_search_engine_changed(self, engine_name: str):
        """Handle search engine selection change"""
        if "Both" in engine_name:
            engine = "both"
            msg = "Search engine set to: Both\n\nDork scanning will use DuckDuckGo + Bing for maximum results."
        else:
            engine = engine_name.lower()
            msg = f"Search engine set to: {engine_name}\n\nDork scanning will now use {engine_name}."
        
        self.scanner.set_search_engine(engine)
        QMessageBox.information(self, "Search Engine Changed", msg)
    
    def _update_stop_button_style(self, is_scanning: bool):
        """Update STOP button style based on scanning state"""
        if is_scanning:
            # Enabled state - Orange color
            self.stop_scan_btn.setStyleSheet("""
                QPushButton {
                    background-color: #e67e22;
                    color: white;
                    font-weight: bold;
                    padding: 15px;
                    font-size: 13px;
                    border-radius: 5px;
                    border: 2px solid #d35400;
                }
                QPushButton:hover {
                    background-color: #d35400;
                }
                QPushButton:pressed {
                    background-color: #c0392b;
                }
            """)
        else:
            # Disabled state - Gray color
            self.stop_scan_btn.setStyleSheet("""
                QPushButton {
                    background-color: #95a5a6;
                    color: #7f8c8d;
                    font-weight: bold;
                    padding: 15px;
                    font-size: 13px;
                    border-radius: 5px;
                    border: none;
                }
                QPushButton:hover {
                    background-color: #7f8c8d;
                }
            """)
    
    def _start_dork_scanning(self):
        """Start scanning all dorks"""
        dorks = self.scanner.get_dork_list()
        
        if not dorks:
            QMessageBox.warning(
                self, "Error",
                "No dorks to scan!\n\n"
                "Please:\n"
                "1. Go to 'Dork List' tab\n"
                "2. Click 'Load Default Dorks' or upload file\n"
                "3. Come back and click 'START SCANNING DORKS'"
            )
            return
        
        # Apply latest proxies before starting
        self._apply_proxy_settings()
        max_results = self.results_per_dork.value()
        
        reply = QMessageBox.question(
            self, "Confirm Scan",
            f"Scan {len(dorks)} dorks?\n"
            f"This will collect up to {len(dorks) * max_results} URLs\n\n"
            "Note: Using DuckDuckGo search engine\n"
            "This may take a few minutes.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.No:
            return
        
        # Clear previous logs and UI
        self.scanner.logger.clear_logs()
        self.scan_logs.clear()
        self.scan_progress.setValue(0)
        
        self.dork_status.setText("⏳ Scanning dorks... Please wait (this may take a few minutes)")
        self.dork_status.setStyleSheet("color: #f39c12; font-weight: bold;")
        
        # Enable stop button
        self.stop_scan_btn.setEnabled(True)
        self._update_stop_button_style(True)  # Update styling to enabled (orange)
        
        # Start scan in background thread
        self.scan_thread = ScanWorkerThread(self.scanner, dorks, max_results)
        self.scan_thread.scan_complete.connect(self._on_scan_complete)
        self.scan_thread.scan_stopped.connect(self._on_scan_stopped)
        self.scan_thread.error_occurred.connect(self._on_scan_error)
        self.scan_thread.urls_updated.connect(self._on_urls_updated)  # Real-time URL update
        self.scan_thread.start()
        
        # Update logs periodically
        self._update_logs_timer = QTimer()
        self._update_logs_timer.timeout.connect(self._update_logs_display)
        self._update_logs_timer.start(500)  # Update every 500ms
    
    def _on_scan_complete(self, results):
        """Handle scan completion"""
        # Disable stop button
        self.stop_scan_btn.setEnabled(False)
        self._update_stop_button_style(False)  # Update styling to disabled (gray)
        
        # Stop log update timer
        if hasattr(self, '_update_logs_timer'):
            self._update_logs_timer.stop()
        
        # Final log update
        self._update_logs_display()
        
        if 'error' in results:
            self.dork_status.setText(f"⚠️ Error: {results['error']}")
            self.dork_status.setStyleSheet("color: #e74c3c; font-weight: bold;")
            QMessageBox.critical(self, "Error", f"Scanning failed: {results['error']}")
            return
        
        # Update progress
        self.scan_progress.setValue(100)
        
        # Display collected URLs
        self._refresh_collected_urls()
        
        collected_count = len(self.scanner.get_collected_urls())
        self.dork_status.setText(f"✅ Scan complete! Collected {collected_count} URLs")
        self.dork_status.setStyleSheet("color: #27ae60; font-weight: bold;")
        
        # Auto-populate SQL Injection tab and navigate
        if collected_count > 0:
            reply = QMessageBox.question(
                self, "Scan Complete",
                f"Successfully scanned {len(self.scanner.get_dork_list())} dorks\n"
                f"Collected {collected_count} URLs\n\n"
                "Auto-navigate to SQL Injection tab and populate URLs for scanning?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            
            if reply == QMessageBox.StandardButton.Yes:
                # Populate bulk URLs in SQL Injection tab
                self._auto_populate_sql_injection_urls()
                # Switch to SQL Injection tab
                self.main_tabs.setCurrentIndex(3)  # Index 3 = SQL Injection tab
                
                # Show confirmation
                QMessageBox.information(
                    self, "Ready",
                    f"URLs populated in SQL Injection tab.\n\n"
                    f"Click 'Scan URLs for Vulnerabilities' to start scanning\n"
                    f"or customize the list before scanning."
                )
            else:
                QMessageBox.information(
                    self, "Scan Complete",
                    f"You can export URLs or manually navigate to SQL Injection tab later."
                )
        else:
            QMessageBox.information(
                self, "Scan Complete",
                "No URLs collected. Try different dorks or adjust settings."
            )
    
    def _stop_dork_scanning(self):
        """Stop the ongoing dork scanning"""
        if hasattr(self, 'scan_thread') and self.scan_thread and self.scan_thread.isRunning():
            reply = QMessageBox.question(
                self, "Stop Scanning",
                "Are you sure you want to stop scanning?\n\n"
                "Collected URLs will be displayed automatically.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            
            if reply == QMessageBox.StandardButton.Yes:
                self.dork_status.setText("⏹ Stopping scan...")
                self.dork_status.setStyleSheet("color: #e67e22; font-weight: bold;")
                self.scan_thread.stop()
    
    def _on_urls_updated(self, urls):
        """Handle real-time URL updates during scanning"""
        self._refresh_collected_urls()
    
    def _on_scan_stopped(self, results):
        """Handle scan stopped by user"""
        # Disable stop button
        self.stop_scan_btn.setEnabled(False)
        self._update_stop_button_style(False)  # Update styling to disabled (gray)
        
        # Stop log update timer
        if hasattr(self, '_update_logs_timer'):
            self._update_logs_timer.stop()
        
        # Final log update
        self._update_logs_display()
        
        # Display collected URLs immediately
        self._refresh_collected_urls()
        
        collected_count = len(self.scanner.get_collected_urls())
        scanned_count = results.get('scanned_count', 0)
        total_count = results.get('total_count', 0)
        
        # Update progress based on scanned dorks
        if total_count > 0:
            progress = int((scanned_count / total_count) * 100)
            self.scan_progress.setValue(progress)
        
        self.dork_status.setText(
            f"⏹ Scan stopped! Scanned {scanned_count}/{total_count} dorks. "
            f"Collected {collected_count} URLs"
        )
        self.dork_status.setStyleSheet("color: #e67e22; font-weight: bold;")
        
        # Show collected URLs message
        if collected_count > 0:
            QMessageBox.information(
                self, "Scan Stopped",
                f"Scanning stopped by user.\n\n"
                f"Scanned: {scanned_count}/{total_count} dorks\n"
                f"Collected: {collected_count} URLs\n\n"
                f"URLs are displayed in 'Collected URLs' section.\n"
                f"You can export them or continue to SQL Injection scan."
            )
        else:
            QMessageBox.information(
                self, "Scan Stopped",
                f"Scanning stopped.\n\n"
                f"Scanned: {scanned_count}/{total_count} dorks\n"
                f"No URLs collected yet."
            )
    
    def _auto_populate_sql_injection_urls(self):
        """Auto-populate SQL Injection tab with collected URLs"""
        urls = self.scanner.get_collected_urls()
        if urls:
            url_text = "\n".join(urls)
            self.bulk_urls.setText(url_text)
    
    
    def _on_scan_error(self, error_msg):
        """Handle scan error"""
        # Disable stop button
        self.stop_scan_btn.setEnabled(False)
        self._update_stop_button_style(False)  # Update styling to disabled (gray)
        
        # Stop log update timer
        if hasattr(self, '_update_logs_timer'):
            self._update_logs_timer.stop()
        
        self.dork_status.setText(f"❌ Error: {error_msg}")
        self.dork_status.setStyleSheet("color: #e74c3c; font-weight: bold;")
        self._update_logs_display()
        QMessageBox.critical(self, "Error", f"Scanning failed: {error_msg}")
    
    def _scan_single_dork(self):
        """Scan single dork"""
        dork, ok = QInputDialog.getText(
            self, "Scan Single Dork",
            "Enter dork to scan:",
            text="inurl:.php?id="
        )
        
        if not ok or not dork:
            return
        
        try:
            # Apply latest proxies and clear logs
            self._apply_proxy_settings()
            self.scanner.logger.clear_logs()
            self.scan_logs.clear()
            
            self.dork_status.setText(f"⏳ Scanning dork: {dork}")
            self.dork_status.setStyleSheet("color: #f39c12; font-weight: bold;")
            QApplication.processEvents()
            
            urls = self.scanner.scan_single_dork(dork, self.results_per_dork.value())
            
            # Update logs
            self._update_logs_display()
            
            if urls:
                self._refresh_collected_urls()
                self.dork_status.setText(f"✅ Found {len(urls)} URLs")
                self.dork_status.setStyleSheet("color: #27ae60; font-weight: bold;")
                QMessageBox.information(self, "Success", f"Found {len(urls)} URLs")
            else:
                self.dork_status.setText("❌ No URLs found")
                self.dork_status.setStyleSheet("color: #e74c3c; font-weight: bold;")
                QMessageBox.warning(self, "No Results", "No URLs found for this dork")
        except Exception as e:
            self.dork_status.setText(f"❌ Error: {str(e)}")
            self._update_logs_display()
            QMessageBox.critical(self, "Error", str(e))
    
    def _update_logs_display(self):
        """Update logs display from logger"""
        logs = self.scanner.logger.get_logs()
        log_text = "\n".join([log['full_text'] for log in logs])
        self.scan_logs.setText(log_text)
        
        # Auto scroll to bottom
        scrollbar = self.scan_logs.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())
    
    def _refresh_collected_urls(self):
        """Refresh collected URLs display"""
        self.collected_urls_widget.clear()
        urls = self.scanner.get_collected_urls()
        
        for url in urls:
            item = QListWidgetItem(url)
            self.collected_urls_widget.addItem(item)
    
    def _clear_collected_urls(self):
        """Clear collected URLs"""
        reply = QMessageBox.question(
            self, "Confirm",
            "Clear all collected URLs?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            self.scanner.clear_collected_urls()
            self._refresh_collected_urls()
            self.dork_status.setText("✓ Cleared")
    
    def _export_collected_urls(self, format_type: str):
        """Export collected URLs"""
        urls = self.scanner.get_collected_urls()
        
        if not urls:
            QMessageBox.warning(self, "Error", "No URLs to export")
            return
        
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Collected URLs",
            f"collected_urls.{format_type}",
            f"{format_type.upper()} Files (*.{format_type});;All Files (*.*)"
        )
        
        if not file_path:
            return
        
        try:
            if format_type == 'txt':
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write("Collected URLs from Google Dorking\n")
                    f.write("=" * 60 + "\n")
                    f.write(f"Total: {len(urls)} URLs\n")
                    f.write(f"Date: {datetime.now().isoformat()}\n")
                    f.write("=" * 60 + "\n\n")
                    for url in urls:
                        f.write(f"{url}\n")
            
            elif format_type == 'csv':
                import csv
                with open(file_path, 'w', newline='', encoding='utf-8') as f:
                    writer = csv.writer(f)
                    writer.writerow(['URL', 'Collected Date'])
                    for url in urls:
                        writer.writerow([url, datetime.now().isoformat()])
            
            QMessageBox.information(self, "Success", f"Exported {len(urls)} URLs to {file_path}")
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))
    
    
    # ==================== URL Scanner Methods ====================
    
    def _load_urls_from_file(self):
        """Load URLs from TXT file using background thread"""
        # Use Qt file dialog with explicit options (read-only, native dialog)
        options = QFileDialog.Option.ReadOnly
        file_path, _ = QFileDialog.getOpenFileName(
            parent=self,
            caption="Load URLs from File",
            directory="",
            filter="Text Files (*.txt);;All Files (*.*)",
            options=options
        )
        
        if not file_path:
            return
        
        # Stop any existing file loader thread
        if self.file_loader_thread and self.file_loader_thread.isRunning():
            self.file_loader_thread.stop()
            self.file_loader_thread.wait()
        
        # Create and start file loader thread
        self.file_loader_thread = FileLoaderThread(file_path)
        
        # Connect signals
        self.file_loader_thread.progress_update.connect(self._on_file_load_progress)
        self.file_loader_thread.urls_loaded.connect(self._on_urls_loaded)
        self.file_loader_thread.error_occurred.connect(self._on_file_load_error)
        
        # Show loading message
        self.url_list_display.setText("Loading file... Please wait...\n\nThis may take a moment for large files.")
        
        # Start loading
        self.file_loader_thread.start()
    
    def _on_file_load_progress(self, message):
        """Handle file load progress updates"""
        self.url_list_display.setText(message)
        QApplication.processEvents()  # Keep UI responsive
    
    def _on_urls_loaded(self, urls):
        """Handle successful URL file load"""
        self.loaded_urls = urls
        
        # Display URLs
        display_text = f"✓ Loaded {len(urls)} URLs from file\n"
        display_text += "=" * 50 + "\n\n"
        for i, url in enumerate(urls[:20], 1):  # Show first 20
            display_text += f"{i}. {url}\n"
        
        if len(urls) > 20:
            display_text += f"\n... and {len(urls) - 20} more URLs"
        
        self.url_list_display.setText(display_text)
        
        QMessageBox.information(
            self, "Success",
            f"Loaded {len(urls)} URLs\n\n"
            f"Click 'Scan All Loaded URLs' to start vulnerability scanning"
        )
    
    def _on_file_load_error(self, error):
        """Handle file load error"""
        self.url_list_display.setText(f"Error: {error}")
        QMessageBox.critical(self, "Error", f"Failed to load file:\n{error}")
    
    def _clear_scanner_urls(self):
        """Clear loaded URLs"""
        # Stop file loader if running
        if self.file_loader_thread and self.file_loader_thread.isRunning():
            self.file_loader_thread.stop()
            self.file_loader_thread.wait()
        
        self.loaded_urls = []
        self.url_list_display.clear()
        self.vulnerable_results.clear()
        self.potential_results.clear()
        self.clean_results.clear()
        self.scanner_results.clear()
        QMessageBox.information(self, "Cleared", "All URLs cleared")
    
    def _scan_all_urls_vulnerabilities(self):
        """Scan all loaded URLs for vulnerabilities"""
        if not hasattr(self, 'loaded_urls') or not self.loaded_urls:
            QMessageBox.warning(self, "Error", "Please load URLs from file first")
            return
        
        reply = QMessageBox.question(
            self, "Confirm Scan",
            f"Scan {len(self.loaded_urls)} URLs for vulnerabilities?\n\n"
            "This may take a few minutes depending on the number of URLs.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.No:
            return
        
        # Apply proxy settings
        self._apply_proxy_settings()
        
        # Clear previous results
        self.vulnerable_results.clear()
        self.clean_results.clear()
        self.scanner_results.clear()
        
        # Reset stored URLs for copy functionality
        self.current_vulnerable_urls = []
        self.current_potential_urls = []
        self.current_clean_urls = []
        
        # Initialize counters
        self.vulnerable_count = 0
        self.potential_count = 0
        self.clean_count = 0
        self.total_urls = len(self.loaded_urls)
        
        # Show scanning headers with progress
        self.vulnerable_results.setText("🔴 CONFIRMED: 0\n" + "="*50 + "\n⏳ Progress: 0%\n")
        self.potential_results.setText("🟠 NEEDS REVIEW: 0\n" + "="*50 + "\n⏳ Progress: 0%\n")
        self.clean_results.setText("🟢 NO FINDING: 0\n" + "="*50 + "\n⏳ Progress: 0%\n")
        
        # Start scanning in background thread
        self.url_scan_thread = URLScannerThread(self.scanner, self.loaded_urls)
        
        # Connect signals (signals are declared on the thread class)
        self.url_scan_thread.progress_update.connect(self._on_url_scan_progress)
        self.url_scan_thread.vulnerable_found.connect(self._on_vulnerable_found)
        self.url_scan_thread.potential_found.connect(self._on_potential_found)
        self.url_scan_thread.clean_found.connect(self._on_clean_found)
        self.url_scan_thread.scan_complete.connect(self._on_url_scan_complete)
        self.url_scan_thread.error_occurred.connect(self._on_url_scan_error)
        self.stop_loaded_scan_btn.setEnabled(True)
        self.url_scan_status.setText(f"Scanning {len(self.loaded_urls)} URLs...")
        
        self.url_scan_thread.start()
        
        # Show initial scanning message in status area
        pass
    
    def _on_vulnerable_found(self, finding: dict):
        """Display a confirmed result and retain its evidence for export."""
        url = finding['url']
        self.vulnerable_count += 1
        self.scanner.record_scan_result(finding)
        scanned = self.vulnerable_count + self.potential_count + self.clean_count
        percentage = int((scanned / self.total_urls) * 100) if self.total_urls > 0 else 0
        
        # Store URL for copy functionality
        if not hasattr(self, 'current_vulnerable_urls'):
            self.current_vulnerable_urls = []
        self.current_vulnerable_urls.append(url)
        
        # Update header with count and progress
        header = f"🔴 CONFIRMED: {self.vulnerable_count}\n"
        header += "="*50 + f"\n⏳ Progress: {percentage}% ({scanned}/{self.total_urls})\n\n"
        
        # Get current URLs (skip header)
        current_text = self.vulnerable_results.toPlainText()
        lines = current_text.split('\n')
        url_lines = [line for line in lines[4:] if line.strip()]  # Skip first 4 lines (header)
        
        # Rebuild text
        summary = f"{self.vulnerable_count}. [high confidence] {url}"
        new_text = header + '\n'.join(url_lines) + f"\n{summary}"
        self.vulnerable_results.setText(new_text)
        self.vulnerable_results.verticalScrollBar().setValue(
            self.vulnerable_results.verticalScrollBar().maximum()
        )

    def _on_potential_found(self, finding: dict):
        """Display potential and inconclusive outcomes separately from confirmed ones."""
        self.potential_count += 1
        self.current_potential_urls.append(finding['url'])
        status = finding.get('status', 'inconclusive').upper()
        confidence = finding.get('confidence', 'none')
        evidence = "; ".join(
            str(item.get('signature') or item.get('type') or item.get('details') or item)
            for item in finding.get('evidence', [])
        )
        self.scanner.record_scan_result(finding)
        scanned = self.vulnerable_count + self.potential_count + self.clean_count
        percentage = int((scanned / self.total_urls) * 100) if self.total_urls else 0
        lines = [line for line in self.potential_results.toPlainText().split('\n')[4:] if line.strip()]
        header = f"🟠 NEEDS REVIEW: {self.potential_count}\n"
        header += "=" * 50 + f"\n⏳ Progress: {percentage}% ({scanned}/{self.total_urls})\n\n"
        detail = f"{self.potential_count}. [{status} / {confidence}] {finding['url']}"
        if evidence:
            detail += f"\n   Evidence: {evidence}"
        if finding.get('error'):
            detail += f"\n   Note: {finding['error']}"
        self.potential_results.setText(header + "\n".join(lines) + "\n" + detail)
    
    def _on_clean_found(self, url: str):
        """Handle when a clean URL is found - add immediately"""
        self.clean_count += 1
        scanned = self.vulnerable_count + self.potential_count + self.clean_count
        percentage = int((scanned / self.total_urls) * 100) if self.total_urls > 0 else 0
        
        # Store URL for copy functionality
        if not hasattr(self, 'current_clean_urls'):
            self.current_clean_urls = []
        self.current_clean_urls.append(url)
        
        # Update header with count and progress
        header = f"🟢 NO FINDING: {self.clean_count}\n"
        header += "="*50 + f"\n⏳ Progress: {percentage}% ({scanned}/{self.total_urls})\n\n"
        
        # Get current URLs (skip header)
        current_text = self.clean_results.toPlainText()
        lines = current_text.split('\n')
        url_lines = [line for line in lines[4:] if line.strip()]  # Skip first 4 lines (header)
        
        # Rebuild text
        new_text = header + '\n'.join(url_lines) + f"\n{self.clean_count}. {url}"
        self.clean_results.setText(new_text)
        self.clean_results.verticalScrollBar().setValue(
            self.clean_results.verticalScrollBar().maximum()
        )
    
    def _on_url_scan_progress(self, message: str):
        """Show scanner progress without touching widgets from the worker thread."""
        self.url_scan_status.setText(message)

    def _stop_loaded_url_scan(self):
        if self.url_scan_thread and self.url_scan_thread.isRunning():
            self.url_scan_thread.stop()
            self.stop_loaded_scan_btn.setEnabled(False)
            self.url_scan_status.setText("Stopping after active requests finish...")
    
    def _on_url_scan_complete(self, results: dict):
        """Handle URL scan completion"""
        vulnerable = results.get('vulnerable', [])
        potential = results.get('potential', [])
        clean = results.get('clean', [])
        total = len(vulnerable) + len(potential) + len(clean)
        
        # Update headers with final counts
        vulnerable_text = f"🔴 CONFIRMED: {len(vulnerable)}\n"
        vulnerable_text += "=" * 50 + "\n\n"
        
        if vulnerable:
            for i, url in enumerate(vulnerable, 1):
                vulnerable_text += f"{i}. {url}\n"
        else:
            vulnerable_text += "No confirmed findings.\n"
        
        self.vulnerable_results.setText(vulnerable_text)
        
        potential_text = f"🟠 NEEDS REVIEW: {len(potential)}\n" + "=" * 50 + "\n\n"
        if potential:
            for i, finding in enumerate(potential, 1):
                evidence = "; ".join(
                    str(item.get('signature') or item.get('type') or item.get('details') or item)
                    for item in finding.get('evidence', [])
                )
                potential_text += (
                    f"{i}. [{finding.get('status', 'inconclusive')} / "
                    f"{finding.get('confidence', 'none')}] {finding['url']}\n"
                )
                if evidence:
                    potential_text += f"   Evidence: {evidence}\n"
        else:
            potential_text += "No results need review.\n"
        self.potential_results.setText(potential_text)

        # Update no-finding results with final counts
        clean_text = f"🟢 NO FINDING: {len(clean)}\n"
        clean_text += "=" * 50 + "\n\n"
        
        if clean:
            for i, url in enumerate(clean, 1):
                clean_text += f"{i}. {url}\n"
        else:
            clean_text += "No clean URLs found.\n"
        
        self.clean_results.setText(clean_text)
        
        # Store for copy functionality
        self.current_vulnerable_urls = vulnerable
        self.current_potential_urls = [finding['url'] for finding in potential]
        self.current_clean_urls = clean
        
        # Show summary popup
        QMessageBox.information(
            self, "Scan Complete",
            f"Scanned {total} URLs\n\n"
            f"Confirmed: {len(vulnerable)}\n"
            f"Needs review: {len(potential)}\n"
            f"No finding: {len(clean)}"
        )
        self._refresh_vulnerable_urls()
        self.stop_loaded_scan_btn.setEnabled(False)
        self.url_scan_status.setText("Scan stopped" if self.url_scan_thread and not self.url_scan_thread.running else "Scan complete")
    
    def _on_url_scan_error(self, error_msg: str):
        """Handle URL scan error"""
        QMessageBox.critical(self, "Scan Error", error_msg)
        self.vulnerable_results.setText(f"Error: {error_msg}")
        self.clean_results.setText(f"Error: {error_msg}")
        self.stop_loaded_scan_btn.setEnabled(False)
        self.url_scan_status.setText("Scan failed")
    
    def _copy_vulnerable_urls(self):
        """Copy vulnerable URLs to clipboard"""
        if not hasattr(self, 'current_vulnerable_urls') or not self.current_vulnerable_urls:
            QMessageBox.warning(self, "No Data", "No vulnerable URLs to copy")
            return
        
        # Copy to clipboard
        clipboard = QApplication.clipboard()
        urls_text = "\n".join(self.current_vulnerable_urls)
        clipboard.setText(urls_text)
        
        QMessageBox.information(
            self, "Copied",
            f"Copied {len(self.current_vulnerable_urls)} vulnerable URLs to clipboard"
        )

    def _copy_potential_urls(self):
        """Copy results that need review."""
        if not self.current_potential_urls:
            QMessageBox.warning(self, "No Data", "No results need review")
            return
        QApplication.clipboard().setText("\n".join(self.current_potential_urls))
        QMessageBox.information(
            self, "Copied",
            f"Copied {len(self.current_potential_urls)} review URLs to clipboard"
        )
    
    def _copy_clean_urls(self):
        """Copy clean URLs to clipboard"""
        if not hasattr(self, 'current_clean_urls') or not self.current_clean_urls:
            QMessageBox.warning(self, "No Data", "No clean URLs to copy")
            return
        
        # Copy to clipboard
        clipboard = QApplication.clipboard()
        urls_text = "\n".join(self.current_clean_urls)
        clipboard.setText(urls_text)
        
        QMessageBox.information(
            self, "Copied",
            f"Copied {len(self.current_clean_urls)} clean URLs to clipboard"
        )
    
    def _detect_sql_patterns(self):
        """Detect SQL injection patterns in URL"""
        url = self.test_url.text()
        if not url:
            QMessageBox.warning(self, "Error", "Please enter a URL")
            return
        
        try:
            result = self.scanner.detect_sql_injection_patterns(url)
            
            text = f"URL Analysis:\n"
            text += f"{'='*50}\n\n"
            text += f"Risk Level: {result['risk_level']}\n"
            text += f"Risk Score: {result['risk_score']}/100\n\n"
            text += f"Issues Found:\n"
            
            if result['issues']:
                for issue in result['issues']:
                    text += f"  • {issue}\n"
            else:
                text += "  No issues found\n"
            
            self.scanner_results.setText(text)
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))
    
    def _test_payloads(self):
        """Test SQL injection payloads"""
        url = self.test_url.text()
        if not url:
            QMessageBox.warning(self, "Error", "Please enter a URL")
            return
        
        try:
            self._apply_proxy_settings()
            self.scanner_results.setText("Testing responses. This may take a few seconds...")

            def show_result(result):
                text = "Payload Testing Results\n" + "=" * 50 + "\n\n"
                text += f"Result: {result.get('status', 'inconclusive')}\n"
                text += f"Confidence: {result.get('confidence', 'none')}\n"
                text += f"Evidence: {result.get('evidence', [])}\n\n"
                for index, probe in enumerate(result.get('tested_payloads', []), 1):
                    text += f"{index}. Parameter: {probe.get('param', 'N/A')}\n"
                    text += f"   HTTP status: {probe.get('status_code', 'N/A')}\n"
                    text += f"   Result: {'confirmed' if probe.get('vulnerable') else 'not confirmed'}\n"
                    if probe.get('reason'):
                        text += f"   Note: {probe['reason']}\n"
                if result.get('error'):
                    text += f"\nError: {result['error']}"
                self.scanner_results.setText(text)

            self._run_network_operation(
                lambda: self.scanner.test_sql_injection_payloads(url),
                show_result,
                lambda error: self.scanner_results.setText(f"Error: {error}"),
            )
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))
    
    def _check_sql_errors(self):
        """Check for SQL error messages"""
        url = self.test_url.text()
        if not url:
            QMessageBox.warning(self, "Error", "Please enter a URL")
            return
        
        try:
            self._apply_proxy_settings()
            self.scanner_results.setText("Checking for database error signatures...")

            def show_result(result):
                text = "Response Error Check\n" + "=" * 50 + "\n\n"
                text += f"Result: {result.get('status', 'inconclusive')}\n"
                text += f"Confidence: {result.get('confidence', 'none')}\n"
                text += "A signature is an indication; it does not confirm exploitability.\n"
                text += f"Response Code: {result.get('response_code', 'N/A')}\n"
                patterns = result.get('error_patterns', [])
                if patterns:
                    text += "Signatures detected:\n" + "\n".join(f"  • {p}" for p in patterns)
                elif result.get('error'):
                    text += f"\nRequest error: {result['error']}"
                else:
                    text += "\nNo specific SQL error signature detected."
                self.scanner_results.setText(text)

            self._run_network_operation(
                lambda: self.scanner.check_sql_errors(url),
                show_result,
                lambda error: self.scanner_results.setText(f"Error: {error}"),
            )
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))
    
    # ==================== Bulk Scan Methods ====================
    def _start_sqli_scanner(self):
        """Start SQL injection scanner - SQLi Dumper style (background thread)"""
        urls_text = self.bulk_urls.toPlainText()
        if not urls_text:
            QMessageBox.warning(self, "Error", "Please enter at least one URL in the queue")
            return
        
        urls = [url.strip() for url in urls_text.split('\n') if url.strip()]
        
        reply = QMessageBox.question(
            self, "Start Scanner",
            f"Start scanning {len(urls)} URLs?\n\n"
            "The scanner will automatically test for SQL injection vulnerabilities.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.No:
            return
        
        # Reset counters
        self.exploitable_count = 0
        self.injectable_count = 0
        self.non_injectable_count = 0
        
        # Clear tables
        self.exploitable_table.setRowCount(0)
        self.injectable_table.setRowCount(0)
        self.non_injectable_table.setRowCount(0)
        
        # Update UI
        self.start_scan_btn.setEnabled(False)
        self.stop_scan_btn.setEnabled(True)
        
        # Apply proxy if configured
        self._apply_proxy_settings()
        
        # Start background thread for scanning
        self.sqli_scan_thread = SQLiScannerThread(self.scanner, urls)
        self.sqli_scan_thread.url_scanned.connect(self._on_url_scanned)
        self.sqli_scan_thread.progress_update.connect(self._on_scan_progress)
        self.sqli_scan_thread.scan_complete.connect(self._on_sqli_scan_complete)
        self.sqli_scan_thread.error_occurred.connect(self._on_sqli_scan_error)
        self.sqli_scan_thread.start()
    
    def _on_url_scanned(self, result):
        """Handle individual URL scan result"""
        url = result['url']
        pattern_result = result['pattern_result']
        payload_result = result.get('payload_result', {})
        error_result = result['error_result']
        risk_level = pattern_result['risk_level']
        has_sql_errors = error_result.get('has_sql_errors', False)

        finding_status = payload_result.get('status', 'not_detected')
        confidence = payload_result.get('confidence', 'none')
        evidence = list(payload_result.get('evidence', []))
        if has_sql_errors and not evidence:
            evidence.extend(error_result.get('evidence', []))
        if not evidence and pattern_result.get('issues'):
            evidence.append({'type': 'url_pattern', 'details': pattern_result['issues']})

        if finding_status in {'confirmed', 'potential'}:
            self.scanner.record_scan_result(payload_result)
        elif finding_status not in {'inconclusive', 'not_testable'} and (
                has_sql_errors or risk_level in {'Medium', 'High'}):
            finding_status = 'indication'
            confidence = 'low'
        elif finding_status not in {'inconclusive', 'not_testable'}:
            finding_status = 'not_detected'
            confidence = 'none'

        # Extract info from URL
        from urllib.parse import urlparse
        parsed = urlparse(url)
        params = parsed.query.split('&') if parsed.query else []
        
        # Determine category
        if finding_status == 'confirmed':
            category = "exploitable"
            self.exploitable_count += 1
        elif finding_status in {'potential', 'indication', 'inconclusive'}:
            category = "injectable"
            self.injectable_count += 1
        else:
            category = "non-injectable"
            self.non_injectable_count += 1
        
        # Add to appropriate table
        self._add_result_to_table(category, {
            'url': url,
            'method': 'GET',
            'sql_type': 'Database error signature' if has_sql_errors else 'Unknown',
            'risk_level': risk_level,
            'parameters': str(len(params)),
            'server': error_result.get('response_code', 'Unknown'),
            'status': finding_status,
            'confidence': confidence,
            'evidence': evidence,
        })
        
        # Update statistics
        self._update_scan_statistics()
    
    def _on_scan_progress(self, current, total):
        """Update progress during scanning"""
        pass  # UI will auto-update from result counts
    
    def _on_sqli_scan_complete(self):
        """Handle SQL injection scan completion"""
        self.start_scan_btn.setEnabled(True)
        self.stop_scan_btn.setEnabled(False)
        
        QMessageBox.information(
            self, "Scan Complete",
            f"Scanning finished!\n\n"
            f"Confirmed: {self.exploitable_count}\n"
            f"Needs review: {self.injectable_count}\n"
            f"No finding: {self.non_injectable_count}"
        )
        self._refresh_vulnerable_urls()
    
    def _on_sqli_scan_error(self, error_msg):
        """Handle SQL injection scan error"""
        self.start_scan_btn.setEnabled(True)
        self.stop_scan_btn.setEnabled(False)
        QMessageBox.critical(self, "Error", f"Scanning error: {error_msg}")
    
    def _stop_sqli_scanner(self):
        """Stop SQL injection scanner"""
        if self.sqli_scan_thread:
            self.sqli_scan_thread.stop()
            self.stop_scan_btn.setEnabled(False)
            self.scan_stats.setText("Stopping after the current request finishes...")
    
    def _add_result_to_table(self, category, data):
        """Add result to appropriate category table"""
        if category == "exploitable":
            table = self.exploitable_table
        elif category == "injectable":
            table = self.injectable_table
        else:
            table = self.non_injectable_table
        
        row = table.rowCount()
        table.insertRow(row)
        
        evidence_text = "; ".join(
            str(item.get('signature') or item.get('type') or item.get('details') or item)
            for item in data.get('evidence', [])
        )
        table.setItem(row, 0, QTableWidgetItem(data['url']))
        table.setItem(row, 1, QTableWidgetItem(data['method']))
        table.setItem(row, 2, QTableWidgetItem(data['sql_type']))
        table.setItem(row, 3, QTableWidgetItem(data['risk_level']))
        table.setItem(row, 4, QTableWidgetItem(data['parameters']))
        table.setItem(row, 5, QTableWidgetItem(str(data['server'])))
        table.setItem(row, 6, QTableWidgetItem(data['status']))
        table.setItem(row, 7, QTableWidgetItem(data.get('confidence', 'none')))
        table.setItem(row, 8, QTableWidgetItem(evidence_text[:500]))
    
    def _update_scan_statistics(self):
        """Update scan statistics display"""
        total = self.exploitable_count + self.injectable_count + self.non_injectable_count
        self.scan_stats.setText(
            f"Queue: {total} | Confirmed: {self.exploitable_count} | "
            f"Needs review: {self.injectable_count} | No finding: {self.non_injectable_count}"
        )
        
        # Update tab titles
        self.result_tabs.setTabText(0, f"Confirmed ({self.exploitable_count})")
        self.result_tabs.setTabText(1, f"Needs Review ({self.injectable_count})")
        self.result_tabs.setTabText(2, f"No Finding ({self.non_injectable_count})")
    
    def _clear_sqli_results(self):
        """Clear all SQL injection scan results"""
        self.exploitable_table.setRowCount(0)
        self.injectable_table.setRowCount(0)
        self.non_injectable_table.setRowCount(0)
        
        self.exploitable_count = 0
        self.injectable_count = 0
        self.non_injectable_count = 0
        
        self._update_scan_statistics()
    
    def _show_result_context_menu(self, position):
        """Show context menu for result table"""
        menu = QMenu()
        
        copy_url_action = menu.addAction("Copy URL")
        go_to_dumper_action = menu.addAction("Go to Dumper")
        reanalyze_action = menu.addAction("Re-Analyze")
        menu.addSeparator()
        delete_action = menu.addAction("Delete")
        
        action = menu.exec(self.sender().mapToGlobal(position))
        
        if action == copy_url_action:
            self._copy_selected_url()
        elif action == go_to_dumper_action:
            self._go_to_dumper()
        elif action == reanalyze_action:
            self._reanalyze_selected()
        elif action == delete_action:
            self._delete_selected_result()
    
    def _copy_selected_url(self):
        """Copy selected URL to clipboard"""
        current_table = self.result_tabs.currentWidget()
        if isinstance(current_table, QTableWidget):
            selected = current_table.selectedItems()
            if selected:
                url = current_table.item(selected[0].row(), 0).text()
                QApplication.clipboard().setText(url)
    
    def _go_to_dumper(self):
        """Navigate to Database Explorer with selected URL"""
        current_table = self.result_tabs.currentWidget()
        if isinstance(current_table, QTableWidget):
            selected = current_table.selectedItems()
            if selected:
                url = current_table.item(selected[0].row(), 0).text()
                QMessageBox.information(
                    self, "Go to Dumper",
                    f"Database dumping feature will be available soon.\n\n"
                    f"Selected URL: {url}\n\n"
                    "This will allow you to:\n"
                    "• Extract database names\n"
                    "• Dump table structures\n"
                    "• Extract data from tables"
                )
    
    def _reanalyze_selected(self):
        """Re-analyze selected URL"""
        current_table = self.result_tabs.currentWidget()
        if isinstance(current_table, QTableWidget):
            selected = current_table.selectedItems()
            if selected:
                url = current_table.item(selected[0].row(), 0).text()
                # Create single URL list and scan
                self.bulk_urls.setText(url)
                self._start_sqli_scanner()
    
    def _delete_selected_result(self):
        """Delete selected result from table"""
        current_table = self.result_tabs.currentWidget()
        if isinstance(current_table, QTableWidget):
            selected = current_table.selectedItems()
            if selected:
                current_table.removeRow(selected[0].row())
                # Update counters based on which table
                if current_table == self.exploitable_table:
                    self.exploitable_count = max(0, self.exploitable_count - 1)
                elif current_table == self.injectable_table:
                    self.injectable_count = max(0, self.injectable_count - 1)
                else:
                    self.non_injectable_count = max(0, self.non_injectable_count - 1)
                self._update_scan_statistics()
    
    def _export_results(self, category):
        """Export results from specific category"""
        if category == 'exploitable':
            table = self.exploitable_table
            title = "Exploitable URLs"
        elif category == 'injectable':
            table = self.injectable_table
            title = "Injectable URLs"
        else:
            table = self.non_injectable_table
            title = "Non-Injectable URLs"
        
        if table.rowCount() == 0:
            QMessageBox.warning(self, "No Data", f"No {category} URLs to export")
            return
        
        file_path, selected_filter = QFileDialog.getSaveFileName(
            self, f"Export {title}",
            f"{category}_urls.txt",
            "Text Files (*.txt);;CSV Files (*.csv);;All Files (*.*)"
        )
        
        if not file_path:
            return
        
        try:
            headers = [table.horizontalHeaderItem(column).text()
                       for column in range(table.columnCount())]
            rows = [[table.item(row, column).text() if table.item(row, column) else ""
                     for column in range(table.columnCount())]
                    for row in range(table.rowCount())]
            if selected_filter.startswith("CSV") or file_path.lower().endswith(".csv"):
                if not file_path.lower().endswith(".csv"):
                    file_path += ".csv"
                with open(file_path, 'w', newline='', encoding='utf-8') as f:
                    writer = csv.writer(f)
                    writer.writerow(headers)
                    writer.writerows(rows)
            else:
                if not file_path.lower().endswith(".txt"):
                    file_path += ".txt"
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(f"{title}\n")
                    f.write("=" * 60 + "\n\n")
                    for values in rows:
                        f.write("\n".join(f"{name}: {value}" for name, value in zip(headers, values)))
                        f.write("\n" + "-" * 60 + "\n")
            
            QMessageBox.information(self, "Success", f"Exported to {file_path}")
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))
    
    def _scan_bulk_urls(self):
        """Legacy method - redirect to new scanner"""
        self._start_sqli_scanner()

    
    # ==================== Vulnerable URLs Methods ====================
    def _add_vulnerable_url(self):
        """Add vulnerable URL"""
        url = self.vuln_url_input.text()
        if not url:
            QMessageBox.warning(self, "Error", "Please enter a URL")
            return
        
        try:
            self.scanner.add_vulnerable_url(
                url,
                self.vuln_type.currentText(),
                self.vuln_severity.currentText()
            )
            self.vuln_url_input.clear()
            self._refresh_vulnerable_urls()
            QMessageBox.information(self, "Success", "URL added")
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))
    
    def _refresh_vulnerable_urls(self):
        """Refresh vulnerable URLs table"""
        urls = self.scanner.get_vulnerable_urls()
        self.vuln_table.setRowCount(len(urls))
        
        for row, record in enumerate(urls):
            self.vuln_table.setItem(row, 0, QTableWidgetItem(record['url']))
            self.vuln_table.setItem(row, 1, QTableWidgetItem(record['type']))
            self.vuln_table.setItem(row, 2, QTableWidgetItem(record['severity']))
            self.vuln_table.setItem(row, 3, QTableWidgetItem(record.get('status', 'user_reported')))
            self.vuln_table.setItem(row, 4, QTableWidgetItem(record.get('confidence', 'unknown')))
            self.vuln_table.setItem(row, 5, QTableWidgetItem(record['analysis']['risk_level']))
            self.vuln_table.setItem(row, 6, QTableWidgetItem(record['timestamp']))
    
    def _export_urls(self, format_type: str):
        """Export vulnerable URLs"""
        if not self.scanner.get_vulnerable_urls():
            QMessageBox.warning(self, "Error", "No vulnerable URLs to export")
            return
        
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Vulnerable URLs",
            f"vulnerable_urls.{format_type}",
            f"{format_type.upper()} Files (*.{format_type});;All Files (*.*)"
        )
        
        if file_path:
            if self.scanner.export_vulnerable_urls(file_path, format_type):
                QMessageBox.information(self, "Success", f"Exported to {file_path}")
            else:
                QMessageBox.critical(self, "Error", "Export failed")
    
    def _clear_vulnerable_urls(self):
        """Clear vulnerable URLs"""
        reply = QMessageBox.question(
            self, "Confirm", "Clear all vulnerable URLs?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.scanner.clear_vulnerable_urls()
            self._refresh_vulnerable_urls()
            QMessageBox.information(self, "Success", "Cleared")
    
    def _create_database_dumper_tab(self):
        """Create database dumper tab"""
        from src.tools import SQLDumper
        
        widget = QWidget()
        layout = QVBoxLayout()
        
        # URL input
        url_layout = QHBoxLayout()
        url_layout.addWidget(QLabel("Target URL:"))
        self.dump_url_input = QLineEdit()
        self.dump_url_input.setPlaceholderText("http://example.com/page.php?id=1")
        url_layout.addWidget(self.dump_url_input)
        layout.addLayout(url_layout)
        
        # Keywords to search
        keyword_layout = QHBoxLayout()
        keyword_layout.addWidget(QLabel("Keywords (comma-separated):"))
        self.dump_keywords_input = QLineEdit()
        self.dump_keywords_input.setText("user,pass,email,password,username,admin,login")
        self.dump_keywords_input.setPlaceholderText("user,pass,email,password")
        keyword_layout.addWidget(self.dump_keywords_input)
        layout.addLayout(keyword_layout)
        
        # Database Info & Schema
        info_layout = QHBoxLayout()
        get_info_btn = QPushButton("Get DB Info & Schema")
        get_info_btn.clicked.connect(self._get_database_info)
        info_layout.addWidget(get_info_btn)
        
        dump_btn = QPushButton("Dump by Keywords")
        dump_btn.clicked.connect(self._start_database_dump)
        dump_btn.setStyleSheet("background-color: #4CAF50; color: white;")
        info_layout.addWidget(dump_btn)
        
        export_btn = QPushButton("Export Results")
        export_btn.clicked.connect(self._export_dump_results)
        info_layout.addWidget(export_btn)
        
        clear_btn = QPushButton("Clear Results")
        clear_btn.clicked.connect(self._clear_dump_results)
        info_layout.addWidget(clear_btn)
        
        layout.addLayout(info_layout)
        
        # Results display - Tab widget for different result types
        self.dump_tabs = QTabWidget()
        
        # Database Info tab
        self.db_info_text = QTextEdit()
        self.db_info_text.setReadOnly(True)
        self.dump_tabs.addTab(self.db_info_text, "Database Info")
        
        # Schema tab
        self.db_schema_text = QTextEdit()
        self.db_schema_text.setReadOnly(True)
        self.dump_tabs.addTab(self.db_schema_text, "Schema")
        
        # Dumped Data tab
        self.dump_results_table = QTableWidget()
        self.dump_results_table.setColumnCount(3)
        self.dump_results_table.setHorizontalHeaderLabels(["Column", "Records", "Data"])
        self.dump_results_table.resizeColumnToContents(0)
        self.dump_tabs.addTab(self.dump_results_table, "Dumped Data")
        
        # Raw Log tab
        self.dump_log_text = QTextEdit()
        self.dump_log_text.setReadOnly(True)
        self.dump_tabs.addTab(self.dump_log_text, "Log")
        
        layout.addWidget(self.dump_tabs)
        
        # Progress label
        self.dump_status_label = QLabel("Ready")
        layout.addWidget(self.dump_status_label)
        
        widget.setLayout(layout)
        self.dumper = SQLDumper()
        self.dump_results = {}
        
        return widget
    
    def _get_database_info(self):
        """Get database information and schema"""
        url = self.dump_url_input.text().strip()
        if not url:
            QMessageBox.warning(self, "Error", "Please enter a target URL")
            return
        
        self.dump_status_label.setText("Fetching database info and schema...")

        def show_result(result):
            info, schema = result
            info_text = "DATABASE INFORMATION\n"
            info_text += "=" * 60 + "\n\n"
            
            if info:
                for key, value in info.items():
                    info_text += f"{key.upper()}: {value or 'Unknown'}\n"
            else:
                info_text += "Could not retrieve database information.\n"
                info_text += "Target may not be vulnerable to SQL injection.\n"
            
            self.db_info_text.setText(info_text)
            
            schema_text = "DATABASE SCHEMA\n"
            schema_text += "=" * 60 + "\n\n"
            
            if schema:
                for table, columns in schema.items():
                    schema_text += f"TABLE: {table}\n"
                    schema_text += f"  Columns: {', '.join(columns)}\n\n"
            else:
                schema_text += "Could not retrieve database schema.\n"
            
            self.db_schema_text.setText(schema_text)
            self.dump_status_label.setText("Database info retrieved successfully")

        def fetch():
            info = self.dumper.get_database_info(url)
            schema = self.dumper.extract_database_schema(url)
            return info, schema

        self._run_network_operation(
            fetch,
            show_result,
            lambda error: self.dump_status_label.setText(f"Error: {error}"),
        )
    
    def _start_database_dump(self):
        """Start database dumping process"""
        url = self.dump_url_input.text().strip()
        keywords_str = self.dump_keywords_input.text().strip()
        
        if not url:
            QMessageBox.warning(self, "Error", "Please enter a target URL")
            return
        
        if not keywords_str:
            QMessageBox.warning(self, "Error", "Please enter keywords to search for")
            return
        
        keywords = [k.strip() for k in keywords_str.split(',') if k.strip()]
        
        self.dump_status_label.setText(f"Dumping database for keywords: {', '.join(keywords)}...")
        self.dump_results_table.setRowCount(0)
        def show_result(dump_results):
            self.dump_results = dump_results
            if not self.dump_results:
                self.dump_status_label.setText("No matching columns found or dump failed")
                return
            
            # Display results
            self.dump_results_table.setRowCount(len(self.dump_results))
            
            for row, (column_name, data) in enumerate(self.dump_results.items()):
                self.dump_results_table.setItem(row, 0, QTableWidgetItem(column_name))
                self.dump_results_table.setItem(row, 1, QTableWidgetItem(str(len(data))))
                
                # Show first 5 values
                preview = " | ".join(data[:5])
                if len(data) > 5:
                    preview += f" ... (+{len(data)-5} more)"
                
                item = QTableWidgetItem(preview)
                item.setToolTip("\n".join(data[:20]))  # Tooltip shows more values
                self.dump_results_table.setItem(row, 2, item)
            
            self.dump_results_table.resizeColumnsToContents()
            self.dump_status_label.setText(f"Successfully dumped {len(self.dump_results)} columns")

        self._run_network_operation(
            lambda: self.dumper.dump_database_by_keyword(url, keywords, limit=50),
            show_result,
            lambda error: self.dump_status_label.setText(f"Error: {error}"),
        )
    
    def _export_dump_results(self):
        """Export dumped data to file"""
        if not self.dump_results:
            QMessageBox.warning(self, "Error", "No dumped data to export")
            return
        
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Dumped Data",
            "database_dump.txt",
            "Text Files (*.txt);;CSV Files (*.csv);;All Files (*.*)"
        )
        
        if file_path:
            format_type = 'csv' if file_path.endswith('.csv') else 'txt'
            if self.dumper.export_dump_to_file(self.dump_results, file_path, format_type):
                QMessageBox.information(self, "Success", f"Dumped data exported to:\n{file_path}")
            else:
                QMessageBox.critical(self, "Error", "Export failed")
    
    def _clear_dump_results(self):
        """Clear dump results"""
        self.dump_results = {}
        self.dump_results_table.setRowCount(0)
        self.db_info_text.clear()
        self.db_schema_text.clear()
        self.dump_log_text.clear()
        self.dump_status_label.setText("Ready")
    
    def _create_fast_scanner_tab(self):
        """Create Fast Scanner tab with parallel processing"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Info banner
        info_label = QLabel("⚡ High-Performance Scanner - Multi-threaded with Connection Pooling")
        info_label.setStyleSheet("background-color: #4CAF50; color: white; padding: 10px; font-weight: bold;")
        layout.addWidget(info_label)
        
        # Configuration section
        config_group = QVBoxLayout()
        
        # Workers configuration
        workers_layout = QHBoxLayout()
        workers_layout.addWidget(QLabel("Max Workers (Threads):"))
        self.fast_workers_spin = QSpinBox()
        self.fast_workers_spin.setRange(1, 50)
        self.fast_workers_spin.setValue(10)
        self.fast_workers_spin.setToolTip("Number of concurrent threads (more = faster, but uses more resources)")
        workers_layout.addWidget(self.fast_workers_spin)
        
        workers_layout.addWidget(QLabel("Timeout (seconds):"))
        self.fast_timeout_spin = QSpinBox()
        self.fast_timeout_spin.setRange(1, 30)
        self.fast_timeout_spin.setValue(5)
        self.fast_timeout_spin.setToolTip("Request timeout in seconds")
        workers_layout.addWidget(self.fast_timeout_spin)
        
        workers_layout.addWidget(QLabel("Batch Size:"))
        self.fast_batch_spin = QSpinBox()
        self.fast_batch_spin.setRange(10, 200)
        self.fast_batch_spin.setValue(50)
        self.fast_batch_spin.setToolTip("Process URLs in batches for memory efficiency")
        workers_layout.addWidget(self.fast_batch_spin)
        
        apply_config_btn = QPushButton("Apply Configuration")
        apply_config_btn.clicked.connect(self._apply_fast_scanner_config)
        workers_layout.addWidget(apply_config_btn)
        workers_layout.addStretch()
        
        config_group.addLayout(workers_layout)
        layout.addLayout(config_group)
        
        # Operation tabs
        operation_tabs = QTabWidget()
        
        # Tab 1: Fast Dork Scanning
        fast_dork_widget = QWidget()
        fast_dork_layout = QVBoxLayout()
        
        fast_dork_layout.addWidget(QLabel("Dork List (one per line):"))
        self.fast_dork_input = QTextEdit()
        self.fast_dork_input.setMaximumHeight(150)
        self.fast_dork_input.setPlaceholderText("inurl:php?id=\ninurl:asp?id=\ninurl:jsp?id=")
        fast_dork_layout.addWidget(self.fast_dork_input)
        
        fast_dork_buttons = QHBoxLayout()
        
        fast_dork_scan_btn = QPushButton("⚡ Parallel Dork Scan")
        fast_dork_scan_btn.setStyleSheet("background-color: #2196F3; color: white; font-weight: bold; padding: 10px;")
        fast_dork_scan_btn.clicked.connect(self._start_fast_dork_scan)
        fast_dork_buttons.addWidget(fast_dork_scan_btn)
        
        load_dorks_btn = QPushButton("Load from Dork List Tab")
        load_dorks_btn.clicked.connect(self._load_dorks_to_fast_scanner)
        fast_dork_buttons.addWidget(load_dorks_btn)
        
        fast_dork_layout.addLayout(fast_dork_buttons)
        fast_dork_widget.setLayout(fast_dork_layout)
        operation_tabs.addTab(fast_dork_widget, "Fast Dork Scan")
        
        # Tab 2: Fast SQLi Scanning
        fast_sqli_widget = QWidget()
        fast_sqli_layout = QVBoxLayout()
        
        fast_sqli_layout.addWidget(QLabel("URL List (one per line):"))
        self.fast_sqli_input = QTextEdit()
        self.fast_sqli_input.setMaximumHeight(150)
        self.fast_sqli_input.setPlaceholderText("http://example.com/page.php?id=1\nhttp://example.com/product.php?id=2")
        fast_sqli_layout.addWidget(self.fast_sqli_input)
        
        fast_sqli_buttons = QHBoxLayout()
        
        fast_sqli_scan_btn = QPushButton("⚡ Parallel SQLi Scan")
        fast_sqli_scan_btn.setStyleSheet("background-color: #FF5722; color: white; font-weight: bold; padding: 10px;")
        fast_sqli_scan_btn.clicked.connect(self._start_fast_sqli_scan)
        fast_sqli_buttons.addWidget(fast_sqli_scan_btn)
        
        batch_sqli_btn = QPushButton("Batch Process (Memory Efficient)")
        batch_sqli_btn.clicked.connect(self._start_batch_sqli_scan)
        fast_sqli_buttons.addWidget(batch_sqli_btn)
        
        load_collected_btn = QPushButton("Load Collected URLs")
        load_collected_btn.clicked.connect(self._load_collected_to_fast_scanner)
        fast_sqli_buttons.addWidget(load_collected_btn)
        
        fast_sqli_layout.addLayout(fast_sqli_buttons)
        fast_sqli_widget.setLayout(fast_sqli_layout)
        operation_tabs.addTab(fast_sqli_widget, "Fast SQLi Scan")
        
        # Tab 3: URL Checker
        url_checker_widget = QWidget()
        url_checker_layout = QVBoxLayout()
        
        url_checker_layout.addWidget(QLabel("URL List to Check:"))
        self.fast_checker_input = QTextEdit()
        self.fast_checker_input.setMaximumHeight(150)
        self.fast_checker_input.setPlaceholderText("http://example.com\nhttp://example2.com")
        url_checker_layout.addWidget(self.fast_checker_input)
        
        checker_buttons = QHBoxLayout()
        
        check_alive_btn = QPushButton("⚡ Check URLs Alive")
        check_alive_btn.setStyleSheet("background-color: #009688; color: white; font-weight: bold; padding: 10px;")
        check_alive_btn.clicked.connect(self._check_urls_alive)
        checker_buttons.addWidget(check_alive_btn)
        
        gather_info_btn = QPushButton("⚡ Gather URL Info")
        gather_info_btn.clicked.connect(self._gather_urls_info)
        checker_buttons.addWidget(gather_info_btn)
        
        url_checker_layout.addLayout(checker_buttons)
        url_checker_widget.setLayout(url_checker_layout)
        operation_tabs.addTab(url_checker_widget, "URL Checker")
        
        layout.addWidget(operation_tabs)
        
        # Results display
        results_label = QLabel("Results:")
        results_label.setStyleSheet("font-weight: bold; margin-top: 10px;")
        layout.addWidget(results_label)
        
        self.fast_results_text = QTextEdit()
        self.fast_results_text.setReadOnly(True)
        self.fast_results_text.setStyleSheet("background-color: #263238; color: #00FF00; font-family: 'Courier New';")
        layout.addWidget(self.fast_results_text)
        
        # Statistics
        self.fast_stats_label = QLabel("Status: Ready | Workers: 10 | Timeout: 5s")
        self.fast_stats_label.setStyleSheet("background-color: #37474F; color: white; padding: 5px;")
        layout.addWidget(self.fast_stats_label)
        self.fast_cancel_button = QPushButton("Cancel active scan")
        self.fast_cancel_button.setEnabled(False)
        self.fast_cancel_button.clicked.connect(self._cancel_network_operation)
        layout.addWidget(self.fast_cancel_button)
        
        # Action buttons
        action_buttons = QHBoxLayout()
        
        export_fast_btn = QPushButton("Export Results")
        export_fast_btn.clicked.connect(self._export_fast_results)
        action_buttons.addWidget(export_fast_btn)
        
        clear_fast_btn = QPushButton("Clear Results")
        clear_fast_btn.clicked.connect(self._clear_fast_results)
        action_buttons.addWidget(clear_fast_btn)
        
        stats_btn = QPushButton("Show Statistics")
        stats_btn.clicked.connect(self._show_fast_scanner_stats)
        action_buttons.addWidget(stats_btn)
        
        action_buttons.addStretch()
        layout.addLayout(action_buttons)
        
        widget.setLayout(layout)
        return widget
    
    def _apply_fast_scanner_config(self):
        """Apply Fast Scanner configuration"""
        max_workers = self.fast_workers_spin.value()
        timeout = self.fast_timeout_spin.value()
        
        # Recreate fast scanner with new config
        self.fast_scanner = FastScanner(max_workers=max_workers, timeout=timeout)
        
        # Re-apply proxy if configured
        if hasattr(self, 'http_proxy_input') and hasattr(self, 'https_proxy_input'):
            http_proxy = self.http_proxy_input.text().strip()
            https_proxy = self.https_proxy_input.text().strip()
            if http_proxy or https_proxy:
                self.fast_scanner.set_proxies(http_proxy, https_proxy)
        
        self.fast_stats_label.setText(f"Status: Ready | Workers: {max_workers} | Timeout: {timeout}s")
        self._log_fast(f"Configuration applied: {max_workers} workers, {timeout}s timeout")
    
    def _start_fast_dork_scan(self):
        """Start parallel dork scanning"""
        dorks_text = self.fast_dork_input.toPlainText().strip()
        if not dorks_text:
            QMessageBox.warning(self, "Error", "Please enter dork queries")
            return
        
        dorks = [d.strip() for d in dorks_text.split('\n') if d.strip()]
        
        self._log_fast(f"Starting parallel dork scan: {len(dorks)} dorks with {self.fast_workers_spin.value()} workers")
        self.fast_stats_label.setText(f"Status: Scanning {len(dorks)} dorks...")
        def show_results(results):
            # Display results
            total_urls = sum(len(urls) for urls in results.values())
            self._log_fast(f"\n{'='*60}")
            self._log_fast(f"DORK SCAN COMPLETE")
            self._log_fast(f"{'='*60}")
            self._log_fast(f"Total dorks scanned: {len(dorks)}")
            self._log_fast(f"Total URLs found: {total_urls}")
            self._log_fast(f"")
            
            for dork, urls in results.items():
                if urls:
                    self._log_fast(f"\n[{dork}] - {len(urls)} URLs:")
                    for url in urls[:5]:  # Show first 5
                        self._log_fast(f"  • {url}")
                    if len(urls) > 5:
                        self._log_fast(f"  ... and {len(urls)-5} more")
            
            self.fast_stats_label.setText(f"Status: Complete | URLs: {total_urls} | Workers: {self.fast_workers_spin.value()}")
            QMessageBox.information(self, "Success", f"Scan complete!\nFound {total_urls} URLs from {len(dorks)} dorks")

        self._run_network_operation(
            lambda: self.fast_scanner.scan_dorks_parallel(dorks, max_results_per_dork=10),
            show_results,
            self._on_fast_network_error,
        )
    
    def _start_fast_sqli_scan(self):
        """Start parallel SQLi scanning"""
        urls_text = self.fast_sqli_input.toPlainText().strip()
        if not urls_text:
            QMessageBox.warning(self, "Error", "Please enter URLs to scan")
            return
        
        urls = [u.strip() for u in urls_text.split('\n') if u.strip() and u.startswith('http')]
        
        if not urls:
            QMessageBox.warning(self, "Error", "No valid URLs found")
            return
        
        self._log_fast(f"Starting parallel SQLi scan: {len(urls)} URLs with {self.fast_workers_spin.value()} workers")
        self.fast_stats_label.setText(f"Status: Scanning {len(urls)} URLs for SQLi...")
        def show_results(results):
            # Count vulnerabilities
            confirmed = [url for url, data in results.items() if data.get('status') == 'confirmed']
            potential = [url for url, data in results.items()
                         if data.get('status') in {'potential', 'indication', 'inconclusive'}]
            cancelled = [url for url, data in results.items() if data.get('status') == 'cancelled']
            
            self._log_fast(f"\n{'='*60}")
            self._log_fast(f"SQLI SCAN COMPLETE")
            self._log_fast(f"{'='*60}")
            self._log_fast(f"Total URLs scanned: {len(urls)}")
            self._log_fast(f"Confirmed: {len(confirmed)}")
            self._log_fast(f"Needs review: {len(potential)}")
            self._log_fast(f"No finding: {len(urls) - len(confirmed) - len(potential) - len(cancelled)}")
            self._log_fast(f"Cancelled: {len(cancelled)}")
            self._log_fast(f"")
            
            if confirmed or potential:
                self._log_fast("\nFINDINGS:")
                for url in confirmed + potential:
                    data = results[url]
                    self._log_fast(f"  • {url}")
                    self._log_fast(f"    Finding: {data.get('status', 'inconclusive')} | Confidence: {data.get('confidence', 'none')}")
                    self._log_fast(f"    Method: {data.get('method', 'Unknown')}")
                    self._log_fast(f"    Risk: {data.get('risk_level', 'Unknown')}")
                    self._log_fast(f"    Details: {', '.join(data.get('details', []))}")
                    self._log_fast(f"    Evidence: {data.get('evidence', [])}")
            
            self.fast_stats_label.setText(f"Status: Complete | Confirmed: {len(confirmed)} | Review: {len(potential)}")
            
            msg = f"SQLi Scan Complete!\n\n"
            msg += f"Total URLs: {len(urls)}\n"
            msg += f"Confirmed: {len(confirmed)}\n"
            msg += f"Needs review: {len(potential)}\n"
            msg += f"No finding: {len(urls) - len(confirmed) - len(potential) - len(cancelled)}\n"
            msg += f"Cancelled: {len(cancelled)}"
            QMessageBox.information(self, "Success", msg)

        self._run_network_operation(
            lambda cancel_event, progress: self.fast_scanner.scan_urls_for_sqli_parallel(
                urls, cancel_event=cancel_event, progress_callback=progress
            ),
            show_results,
            self._on_fast_network_error,
            cancellable=True,
        )
    
    def _start_batch_sqli_scan(self):
        """Start batch SQLi scanning for memory efficiency"""
        urls_text = self.fast_sqli_input.toPlainText().strip()
        if not urls_text:
            QMessageBox.warning(self, "Error", "Please enter URLs to scan")
            return
        
        urls = [u.strip() for u in urls_text.split('\n') if u.strip() and u.startswith('http')]
        batch_size = self.fast_batch_spin.value()
        
        if not urls:
            QMessageBox.warning(self, "Error", "No valid URLs found")
            return
        
        self._log_fast(f"Starting batch SQLi scan: {len(urls)} URLs in batches of {batch_size}")
        self.fast_stats_label.setText(f"Status: Batch scanning...")
        def show_results(results):
            confirmed = [url for url, data in results.items() if data.get('status') == 'confirmed']
            review = [url for url, data in results.items()
                      if data.get('status') in {'potential', 'indication', 'inconclusive'}]
            cancelled = [url for url, data in results.items() if data.get('status') == 'cancelled']
            self._log_fast(f"\n{'='*60}")
            self._log_fast(f"BATCH SQLI SCAN COMPLETE")
            self._log_fast(f"{'='*60}")
            self._log_fast(f"Confirmed: {len(confirmed)}/{len(urls)}")
            self._log_fast(f"Needs review: {len(review)}/{len(urls)}")
            self._log_fast(f"Cancelled: {len(cancelled)}/{len(urls)}")
            
            self.fast_stats_label.setText(f"Status: Complete | Confirmed: {len(confirmed)} | Review: {len(review)} | Cancelled: {len(cancelled)}")
            QMessageBox.information(self, "Scan complete", f"Confirmed: {len(confirmed)}\nNeeds review: {len(review)}\nCancelled: {len(cancelled)}")

        self._run_network_operation(
            lambda cancel_event, progress: self.fast_scanner.process_urls_in_batches(
                urls, batch_size, operation='sqli', cancel_event=cancel_event,
                progress_callback=progress,
            ),
            show_results,
            self._on_fast_network_error,
            cancellable=True,
        )
    
    def _check_urls_alive(self):
        """Check if URLs are alive"""
        urls_text = self.fast_checker_input.toPlainText().strip()
        if not urls_text:
            QMessageBox.warning(self, "Error", "Please enter URLs to check")
            return
        
        urls = [u.strip() for u in urls_text.split('\n') if u.strip() and u.startswith('http')]
        
        self._log_fast(f"Checking {len(urls)} URLs alive status...")
        self.fast_stats_label.setText(f"Status: Checking {len(urls)} URLs...")
        def show_results(results):
            alive = sum(1 for v in results.values() if v)
            dead = len(urls) - alive
            
            self._log_fast(f"\n{'='*60}")
            self._log_fast(f"URL ALIVE CHECK COMPLETE")
            self._log_fast(f"{'='*60}")
            self._log_fast(f"Alive: {alive}/{len(urls)}")
            self._log_fast(f"Dead: {dead}/{len(urls)}")
            self._log_fast(f"")
            
            for url, status in results.items():
                symbol = "✓" if status else "✗"
                self._log_fast(f"  {symbol} {url}")
            
            self.fast_stats_label.setText(f"Status: Complete | Alive: {alive}/{len(urls)}")
            QMessageBox.information(self, "Success", f"Check complete!\n{alive} URLs are alive")

        self._run_network_operation(
            lambda: self.fast_scanner.check_urls_alive_parallel(urls),
            show_results,
            self._on_fast_network_error,
        )
    
    def _gather_urls_info(self):
        """Gather info from URLs"""
        urls_text = self.fast_checker_input.toPlainText().strip()
        if not urls_text:
            QMessageBox.warning(self, "Error", "Please enter URLs")
            return
        
        urls = [u.strip() for u in urls_text.split('\n') if u.strip() and u.startswith('http')]
        
        self._log_fast(f"Gathering info from {len(urls)} URLs...")
        self.fast_stats_label.setText(f"Status: Gathering info...")
        def show_results(results):
            self._log_fast(f"\n{'='*60}")
            self._log_fast(f"URL INFO GATHERING COMPLETE")
            self._log_fast(f"{'='*60}")
            
            for url, info in results.items():
                self._log_fast(f"\n{url}")
                self._log_fast(f"  Status: {info.get('status', 'N/A')}")
                self._log_fast(f"  Server: {info.get('server', 'Unknown')}")
                self._log_fast(f"  Content-Type: {info.get('content_type', 'Unknown')}")
                self._log_fast(f"  Response Time: {info.get('response_time', 0):.3f}s")
            
            self.fast_stats_label.setText(f"Status: Complete | URLs: {len(urls)}")
            QMessageBox.information(self, "Success", f"Info gathered from {len(urls)} URLs")

        self._run_network_operation(
            lambda: self.fast_scanner.gather_url_info_parallel(urls),
            show_results,
            self._on_fast_network_error,
        )
    
    def _load_dorks_to_fast_scanner(self):
        """Load dorks from Dork List tab"""
        dorks = self.scanner.get_dork_list()
        if not dorks:
            QMessageBox.warning(self, "Error", "No dorks in Dork List tab")
            return
        
        self.fast_dork_input.setPlainText('\n'.join(dorks))
        self._log_fast(f"Loaded {len(dorks)} dorks from Dork List tab")
        QMessageBox.information(self, "Success", f"Loaded {len(dorks)} dorks")
    
    def _load_collected_to_fast_scanner(self):
        """Load collected URLs to fast scanner"""
        urls = self.scanner.get_collected_urls()
        if not urls:
            QMessageBox.warning(self, "Error", "No collected URLs")
            return
        
        self.fast_sqli_input.setPlainText('\n'.join(urls))
        self._log_fast(f"Loaded {len(urls)} collected URLs")
        QMessageBox.information(self, "Success", f"Loaded {len(urls)} URLs")
    
    def _export_fast_results(self):
        """Export fast scanner results"""
        content = self.fast_results_text.toPlainText()
        if not content:
            QMessageBox.warning(self, "Error", "No results to export")
            return
        
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Export Results", "fast_scan_results.txt",
            "Text Files (*.txt);;All Files (*.*)"
        )
        
        if file_path:
            try:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(content)
                QMessageBox.information(self, "Success", f"Results exported to:\n{file_path}")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Export failed:\n{str(e)}")
    
    def _clear_fast_results(self):
        """Clear fast scanner results"""
        self.fast_results_text.clear()
        self.fast_scanner.clear_results()
        self._log_fast("Results cleared")
    
    def _show_fast_scanner_stats(self):
        """Show fast scanner statistics"""
        stats = self.fast_scanner.get_statistics()
        
        msg = "Fast Scanner Statistics:\n\n"
        msg += f"Total URLs Collected: {stats['total_urls_collected']}\n"
        msg += f"Vulnerable URLs: {stats['vulnerable_urls']}\n"
        msg += f"Max Workers: {stats['max_workers']}\n"
        msg += f"Timeout: {stats['timeout']}s\n"
        msg += f"Sessions in Pool: {stats['sessions_in_pool']}\n"
        
        QMessageBox.information(self, "Statistics", msg)
    
    def _log_fast(self, message: str):
        """Log message to fast scanner results"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.fast_results_text.append(f"[{timestamp}] {message}")
        QApplication.processEvents()

