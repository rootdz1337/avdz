import sys
import os
import socket
import psutil
import hashlib
import json
import threading
import time
from datetime import datetime, timedelta
from collections import defaultdict
from pathlib import Path
import ipaddress
import requests
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor
import win32security
import win32file
import win32con
from win32com.client import GetObject
import pythoncom
import struct
from ctypes import *

# Qt imports
from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                            QHBoxLayout, QPushButton, QLabel, QTreeWidget, 
                            QTreeWidgetItem, QTabWidget, QTextEdit, QProgressBar,
                            QSplitter, QComboBox, QCheckBox, QSpinBox, QFileDialog,
                            QMessageBox, QTableWidget, QTableWidgetItem, QHeaderView,
                            QGroupBox, QRadioButton, QLineEdit, QListWidget)
from PyQt5.QtCore import (Qt, QThread, pyqtSignal, QTimer, QDateTime, 
                         QSortFilterProxyModel, QStringListModel, QModelIndex)
from PyQt5.QtGui import QFont, QColor, QPalette, QBrush
from PyQt5.QtChart import QChart, QChartView, QPieSeries, QBarSeries, QBarSet, QBarCategoryAxis

# 3D Globe imports
from PyQt5.Qt3DCore import *
from PyQt5.Qt3DExtras import *
from PyQt5.Qt3DRender import *
from PyQt5.QtGui import QVector3D, QQuaternion, QColor as QColor3D

# File Scanner Component
class FileScanner(QThread):
    progress_update = pyqtSignal(int)
    file_found = pyqtSignal(dict)
    scan_complete = pyqtSignal()
    
    def __init__(self):
        super().__init__()
        self.running = True
        self.file_stats = {
            'total_files': 0,
            'extensions': defaultdict(int),
            'permissions': defaultdict(int),
            'creation_info': defaultdict(int),
            'file_sizes': defaultdict(float),
            'file_types': defaultdict(int)
        }
        
    def run(self):
        drives = [d.device for d in psutil.disk_partitions()]
        total_files = 0
        
        for drive in drives:
            if not self.running:
                break
            self.scan_directory(drive)
            
        self.scan_complete.emit()
    
    def scan_directory(self, path):
        try:
            for root, dirs, files in os.walk(path):
                if not self.running:
                    break
                    
                for file in files:
                    if not self.running:
                        break
                        
                    file_path = os.path.join(root, file)
                    try:
                        file_info = self.get_file_info(file_path)
                        self.file_found.emit(file_info)
                        self.update_stats(file_info)
                    except (PermissionError, OSError):
                        continue
                        
        except PermissionError:
            pass
    
    def get_file_info(self, file_path):
        stat = os.stat(file_path)
        ext = os.path.splitext(file_path)[1].lower() or 'no_extension'
        
        # Get file permissions/ACLs on Windows
        permissions = self.get_file_permissions(file_path)
        
        # Get creation time info
        creation_info = self.get_creation_info(file_path, stat)
        
        return {
            'path': file_path,
            'name': os.path.basename(file_path),
            'extension': ext,
            'size': stat.st_size,
            'created': datetime.fromtimestamp(stat.st_ctime),
            'modified': datetime.fromtimestamp(stat.st_mtime),
            'accessed': datetime.fromtimestamp(stat.st_atime),
            'permissions': permissions,
            'creation_info': creation_info,
            'owner': self.get_file_owner(file_path)
        }
    
    def get_file_permissions(self, file_path):
        try:
            security = win32security.GetFileSecurity(
                file_path, 
                win32security.DACL_SECURITY_INFORMATION
            )
            dacl = security.GetSecurityDescriptorDacl()
            
            permissions = []
            if dacl:
                for i in range(dacl.GetAceCount()):
                    ace = dacl.GetAce(i)
                    permissions.append(str(ace))
            
            return permissions
        except:
            return []
    
    def get_file_owner(self, file_path):
        try:
            security = win32security.GetFileSecurity(
                file_path,
                win32security.OWNER_SECURITY_INFORMATION
            )
            owner_sid = security.GetSecurityDescriptorOwner()
            name, domain, _ = win32security.LookupAccountSid(None, owner_sid)
            return f"{domain}\\{name}"
        except:
            return "Unknown"
    
    def get_creation_info(self, file_path, stat):
        info = {
            'process': 'Unknown',
            'user': 'Unknown',
            'time': datetime.fromtimestamp(stat.st_ctime)
        }
        
        # Try to get process that created the file (Windows)
        try:
            # This is simplified - actual implementation would need ETW or similar
            creation_process = self.get_creation_process(file_path)
            if creation_process:
                info['process'] = creation_process
        except:
            pass
            
        return info
    
    def get_creation_process(self, file_path):
        # Placeholder for actual implementation
        # Would need Windows ETW or USN Journal parsing
        return "System"
    
    def update_stats(self, file_info):
        self.file_stats['total_files'] += 1
        self.file_stats['extensions'][file_info['extension']] += 1
        self.file_stats['creation_info'][str(file_info['creation']['time'].hour)] += 1
        
        # Update file size categories
        size = file_info['size']
        if size < 1024:
            cat = '< 1KB'
        elif size < 1024*1024:
            cat = '1KB-1MB'
        elif size < 1024*1024*100:
            cat = '1MB-100MB'
        else:
            cat = '> 100MB'
        self.file_stats['file_sizes'][cat] += 1

# Network Connection Monitor
class NetworkMonitor(QThread):
    connection_found = pyqtSignal(dict)
    stats_updated = pyqtSignal(dict)
    
    def __init__(self):
        super().__init__()
        self.running = True
        self.connections = []
        self.connection_history = []
        self.stats = {
            'total_connections': 0,
            'active_connections': 0,
            'protocols': defaultdict(int),
            'destinations': defaultdict(int),
            'processes': defaultdict(int),
            'threat_ips': set()
        }
        self.threat_feeds = [
            'https://www.binarydefense.com/banlist.txt',
            'https://rules.emergingthreats.net/blockrules/compromised-ips.txt'
        ]
        
    def run(self):
        while self.running:
            self.scan_connections()
            time.sleep(5)  # Update every 5 seconds
    
    def scan_connections(self):
        current_connections = []
        
        for conn in psutil.net_connections():
            try:
                if conn.status == 'ESTABLISHED' and conn.raddr:
                    process = psutil.Process(conn.pid) if conn.pid else None
                    
                    connection_info = {
                        'local_addr': f"{conn.laddr.ip}:{conn.laddr.port}",
                        'remote_addr': f"{conn.raddr.ip}:{conn.raddr.port}",
                        'status': conn.status,
                        'pid': conn.pid,
                        'process': process.name() if process else 'Unknown',
                        'protocol': 'TCP' if conn.type == socket.SOCK_STREAM else 'UDP',
                        'timestamp': datetime.now(),
                        'threat_level': self.check_threat_level(conn.raddr.ip)
                    }
                    
                    # Geolocate IP
                    connection_info['geo'] = self.geolocate_ip(conn.raddr.ip)
                    
                    current_connections.append(connection_info)
                    self.connection_found.emit(connection_info)
                    
            except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
                continue
        
        self.connections = current_connections
        self.update_stats()
    
    def geolocate_ip(self, ip):
        try:
            # Use ip-api.com for geolocation (free tier)
            response = requests.get(f'http://ip-api.com/json/{ip}', timeout=2)
            if response.status_code == 200:
                data = response.json()
                if data['status'] == 'success':
                    return {
                        'country': data['country'],
                        'city': data['city'],
                        'lat': data['lat'],
                        'lon': data['lon'],
                        'isp': data['isp']
                    }
        except:
            pass
        return {'country': 'Unknown', 'city': 'Unknown', 'lat': 0, 'lon': 0}
    
    def check_threat_level(self, ip):
        # Check against known threat intelligence
        # This is a simplified version
        try:
            # Check against AlienVault OTX
            # Would need API key for production
            pass
        except:
            pass
        
        # Return threat level (0-100)
        return 0
    
    def update_stats(self):
        self.stats['active_connections'] = len(self.connections)
        self.stats['total_connections'] += len(self.connections)
        
        for conn in self.connections:
            self.stats['protocols'][conn['protocol']] += 1
            self.stats['destinations'][conn['remote_addr'].split(':')[0]] += 1
            self.stats['processes'][conn['process']] += 1
        
        self.stats_updated.emit(self.stats)

# 3D Globe Visualization
class Globe3DWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setup_3d_scene()
        self.connection_points = []
        
    def setup_3d_scene(self):
        # Create 3D view
        self.view = Qt3DExtras.Qt3DWindow()
        self.view.defaultFrameGraph().setClearColor(QColor3D(0, 0, 0))
        
        # Create container widget
        self.container = self.createWindowContainer(self.view)
        layout = QVBoxLayout(self)
        layout.addWidget(self.container)
        
        # Setup scene
        self.root = QEntity()
        
        # Camera
        self.camera = self.view.camera()
        self.camera.lens().setPerspectiveProjection(45, 16/9, 0.1, 1000)
        self.camera.setPosition(QVector3D(0, 0, 20))
        self.camera.setViewCenter(QVector3D(0, 0, 0))
        
        # Light
        self.light_entity = QEntity(self.root)
        self.light = Qt3DRender.QPointLight(self.light_entity)
        self.light.setColor(QColor3D(255, 255, 255))
        self.light.setIntensity(1)
        self.light_entity.addComponent(self.light)
        
        self.light_transform = Qt3DCore.QTransform(self.light_entity)
        self.light_transform.setTranslation(QVector3D(10, 10, 10))
        self.light_entity.addComponent(self.light_transform)
        
        # Create sphere for Earth
        self.create_earth()
        
        self.view.setRootEntity(self.root)
        
    def create_earth(self):
        # Earth sphere
        self.earth = QEntity(self.root)
        
        # Sphere mesh
        sphere_mesh = Qt3DExtras.QSphereMesh(self.earth)
        sphere_mesh.setRadius(5)
        sphere_mesh.setSlices(64)
        sphere_mesh.setRings(64)
        
        # Earth texture (you would need to load an actual Earth texture)
        texture_loader = Qt3DRender.QTextureLoader(self.earth)
        texture_loader.setSource(QUrl.fromLocalFile("earth_texture.jpg"))
        
        material = Qt3DExtras.QDiffuseMapMaterial(self.earth)
        material.setDiffuse(texture_loader)
        
        self.earth.addComponent(sphere_mesh)
        self.earth.addComponent(material)
        
        # Add rotation
        self.earth_transform = Qt3DCore.QTransform(self.earth)
        self.earth.addComponent(self.earth_transform)
        
        # Animation
        self.rotation_angle = 0
        
    def add_connection_line(self, point1, point2, color=QColor3D(0, 255, 0)):
        """Add a curved line between two points on the globe"""
        line_entity = QEntity(self.root)
        
        # Create curved line geometry
        # This is simplified - would need proper great circle calculation
        geometry = Qt3DRender.QGeometry(line_entity)
        
        # Add vertices for curved line
        # Implementation would create multiple points along great circle
        
        material = Qt3DExtras.QPhongMaterial(line_entity)
        material.setDiffuse(color)
        
        line_entity.addComponent(geometry)
        line_entity.addComponent(material)
        
        self.connection_points.append(line_entity)
    
    def lat_lon_to_3d(self, lat, lon, radius=5):
        """Convert latitude/longitude to 3D coordinates"""
        phi = (90 - lat) * math.pi / 180
        theta = lon * math.pi / 180
        
        x = radius * math.sin(phi) * math.cos(theta)
        y = radius * math.cos(phi)
        z = radius * math.sin(phi) * math.sin(theta)
        
        return QVector3D(x, y, z)

# Main Application Window
class SecurityMonitorWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("System Security Monitor")
        self.setGeometry(100, 100, 1400, 900)
        
        # Initialize components
        self.file_scanner = FileScanner()
        self.network_monitor = NetworkMonitor()
        
        self.init_ui()
        self.connect_signals()
        
        # Start network monitoring
        self.network_monitor.start()
        
    def init_ui(self):
        # Central widget and main layout
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        
        # Create tab widget
        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs)
        
        # File Scanner Tab
        self.create_file_scanner_tab()
        
        # Network Monitor Tab
        self.create_network_monitor_tab()
        
        # 3D Globe Tab
        self.create_globe_tab()
        
        # Logs Tab
        self.create_logs_tab()
        
        # Status bar
        self.statusBar().showMessage("Ready")
        
    def create_file_scanner_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        # Control panel
        control_panel = QHBoxLayout()
        
        self.scan_btn = QPushButton("Start Scan")
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setEnabled(False)
        
        control_panel.addWidget(self.scan_btn)
        control_panel.addWidget(self.stop_btn)
        control_panel.addStretch()
        
        layout.addLayout(control_panel)
        
        # Progress bar
        self.progress_bar = QProgressBar()
        layout.addWidget(self.progress_bar)
        
        # Splitter for tree and stats
        splitter = QSplitter(Qt.Horizontal)
        
        # File tree
        self.file_tree = QTreeWidget()
        self.file_tree.setHeaderLabels(["Name", "Path", "Extension", "Size", "Created", "Owner"])
        splitter.addWidget(self.file_tree)
        
        # Stats widget
        stats_widget = QWidget()
        stats_layout = QVBoxLayout(stats_widget)
        
        # Charts
        self.extension_chart_view = QChartView()
        stats_layout.addWidget(QLabel("File Extensions"))
        stats_layout.addWidget(self.extension_chart_view)
        
        self.permission_chart_view = QChartView()
        stats_layout.addWidget(QLabel("Permissions"))
        stats_layout.addWidget(self.permission_chart_view)
        
        splitter.addWidget(stats_widget)
        splitter.setSizes([600, 400])
        
        layout.addWidget(splitter)
        
        self.tabs.addTab(tab, "File Scanner")
        
    def create_network_monitor_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        # Control panel
        control_panel = QHBoxLayout()
        
        self.refresh_btn = QPushButton("Refresh")
        self.threat_check_btn = QPushButton("Check Threats")
        
        control_panel.addWidget(self.refresh_btn)
        control_panel.addWidget(self.threat_check_btn)
        control_panel.addStretch()
        
        layout.addLayout(control_panel)
        
        # Stats summary
        stats_widget = QWidget()
        stats_layout = QHBoxLayout(stats_widget)
        
        self.conn_count_label = QLabel("Active Connections: 0")
        self.threat_count_label = QLabel("Threats Detected: 0")
        
        stats_layout.addWidget(self.conn_count_label)
        stats_layout.addWidget(self.threat_count_label)
        stats_layout.addStretch()
        
        layout.addWidget(stats_widget)
        
        # Connection table
        self.connection_table = QTableWidget()
        self.connection_table.setColumnCount(9)
        self.connection_table.setHorizontalHeaderLabels([
            "Local Address", "Remote Address", "Protocol", "Process", 
            "Status", "Country", "City", "Threat Level", "Timestamp"
        ])
        
        # Set column widths
        header = self.connection_table.horizontalHeader()
        for i in range(9):
            header.setSectionResizeMode(i, QHeaderView.Stretch)
        
        layout.addWidget(self.connection_table)
        
        self.tabs.addTab(tab, "Network Monitor")
        
    def create_globe_tab(self):
        self.globe_widget = Globe3DWidget()
        self.tabs.addTab(self.globe_widget, "3D Globe")
        
    def create_logs_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        # Log controls
        control_panel = QHBoxLayout()
        
        self.clear_logs_btn = QPushButton("Clear Logs")
        self.export_logs_btn = QPushButton("Export Logs")
        
        control_panel.addWidget(self.clear_logs_btn)
        control_panel.addWidget(self.export_logs_btn)
        control_panel.addStretch()
        
        layout.addLayout(control_panel)
        
        # Log text area
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setFont(QFont("Courier New", 10))
        
        layout.addWidget(self.log_text)
        
        self.tabs.addTab(tab, "Logs")
        
    def connect_signals(self):
        # File scanner signals
        self.scan_btn.clicked.connect(self.start_scan)
        self.stop_btn.clicked.connect(self.stop_scan)
        self.file_scanner.file_found.connect(self.add_file_to_tree)
        self.file_scanner.progress_update.connect(self.progress_bar.setValue)
        self.file_scanner.scan_complete.connect(self.scan_complete)
        
        # Network monitor signals
        self.refresh_btn.clicked.connect(self.refresh_connections)
        self.threat_check_btn.clicked.connect(self.check_threats)
        self.network_monitor.connection_found.connect(self.add_connection_to_table)
        self.network_monitor.stats_updated.connect(self.update_network_stats)
        
        # Logs signals
        self.clear_logs_btn.clicked.connect(self.log_text.clear)
        self.export_logs_btn.clicked.connect(self.export_logs)
        
    def start_scan(self):
        self.scan_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.file_tree.clear()
        self.file_scanner.start()
        self.log_message("File scan started")
        
    def stop_scan(self):
        self.file_scanner.running = False
        self.stop_btn.setEnabled(False)
        self.log_message("File scan stopped")
        
    def scan_complete(self):
        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.log_message("File scan completed")
        self.update_file_charts()
        
    def add_file_to_tree(self, file_info):
        item = QTreeWidgetItem([
            file_info['name'],
            file_info['path'],
            file_info['extension'],
            self.format_size(file_info['size']),
            file_info['created'].strftime("%Y-%m-%d %H:%M"),
            file_info['owner']
        ])
        
        # Color code based on permissions/creation info
        if file_info['creation_info']['process'] != 'System':
            item.setForeground(0, QBrush(QColor(255, 165, 0)))  # Orange for user-created
        
        self.file_tree.addTopLevelItem(item)
        
    def add_connection_to_table(self, connection):
        row = self.connection_table.rowCount()
        self.connection_table.insertRow(row)
        
        self.connection_table.setItem(row, 0, QTableWidgetItem(connection['local_addr']))
        self.connection_table.setItem(row, 1, QTableWidgetItem(connection['remote_addr']))
        self.connection_table.setItem(row, 2, QTableWidgetItem(connection['protocol']))
        self.connection_table.setItem(row, 3, QTableWidgetItem(connection['process']))
        self.connection_table.setItem(row, 4, QTableWidgetItem(connection['status']))
        
        geo = connection.get('geo', {})
        self.connection_table.setItem(row, 5, QTableWidgetItem(geo.get('country', 'Unknown')))
        self.connection_table.setItem(row, 6, QTableWidgetItem(geo.get('city', 'Unknown')))
        
        threat_level = connection.get('threat_level', 0)
        threat_item = QTableWidgetItem(str(threat_level))
        if threat_level > 50:
            threat_item.setForeground(QBrush(QColor(255, 0, 0)))
        self.connection_table.setItem(row, 7, threat_item)
        
        self.connection_table.setItem(row, 8, QTableWidgetItem(
            connection['timestamp'].strftime("%H:%M:%S")
        ))
        
        # Add to 3D globe if coordinates exist
        if 'geo' in connection and connection['geo']['lat'] != 0:
            # Add point on globe
            pass
        
    def update_file_charts(self):
        # Update extension pie chart
        series = QPieSeries()
        for ext, count in list(self.file_scanner.file_stats['extensions'].items())[:10]:
            series.append(ext, count)
        
        chart = QChart()
        chart.addSeries(series)
        chart.setTitle("Top 10 File Extensions")
        self.extension_chart_view.setChart(chart)
        
        # Update permission chart
        perm_series = QPieSeries()
        for perm, count in self.file_scanner.file_stats['permissions'].items():
            perm_series.append(perm, count)
        
        perm_chart = QChart()
        perm_chart.addSeries(perm_series)
        perm_chart.setTitle("File Permissions Distribution")
        self.permission_chart_view.setChart(perm_chart)
        
    def update_network_stats(self, stats):
        self.conn_count_label.setText(f"Active Connections: {stats['active_connections']}")
        self.threat_count_label.setText(f"Threats Detected: {len(stats['threat_ips'])}")
        
    def refresh_connections(self):
        self.connection_table.setRowCount(0)
        self.network_monitor.scan_connections()
        
    def check_threats(self):
        self.log_message("Checking threats against intelligence feeds...")
        # Implement threat checking
        pass
        
    def export_logs(self):
        filename, _ = QFileDialog.getSaveFileName(
            self, "Export Logs", "", "Text Files (*.txt);;JSON Files (*.json)"
        )
        if filename:
            with open(filename, 'w') as f:
                f.write(self.log_text.toPlainText())
            self.log_message(f"Logs exported to {filename}")
        
    def log_message(self, message):
        timestamp = QDateTime.currentDateTime().toString("yyyy-MM-dd hh:mm:ss")
        self.log_text.append(f"[{timestamp}] {message}")
        
    def format_size(self, size):
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size < 1024.0:
                return f"{size:.1f} {unit}"
            size /= 1024.0
        return f"{size:.1f} TB"
        
    def closeEvent(self, event):
        self.file_scanner.running = False
        self.network_monitor.running = False
        event.accept()

# Threat Hunting Integration
class ThreatHunter:
    def __init__(self):
        self.api_keys = {
            'virustotal': None,  # Add your API key
            'alienvault': None,  # Add your API key
            'ibm_xforce': None   # Add your API key
        }
        
    def check_ip_virustotal(self, ip):
        if not self.api_keys['virustotal']:
            return None
            
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        headers = {"x-apikey": self.api_keys['virustotal']}
        
        try:
            response = requests.get(url, headers=headers)
            if response.status_code == 200:
                data = response.json()
                return {
                    'malicious': data['data']['attributes']['last_analysis_stats']['malicious'],
                    'suspicious': data['data']['attributes']['last_analysis_stats']['suspicious'],
                    'harmless': data['data']['attributes']['last_analysis_stats']['harmless']
                }
        except:
            pass
        return None
    
    def check_ip_alienvault(self, ip):
        if not self.api_keys['alienvault']:
            return None
            
        url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
        headers = {"X-OTX-API-KEY": self.api_keys['alienvault']}
        
        try:
            response = requests.get(url, headers=headers)
            if response.status_code == 200:
                data = response.json()
                return {
                    'pulse_count': data['pulse_info']['count'],
                    'reputation': data['reputation']
                }
        except:
            pass
        return None

# Windows Kernel Events Monitor (requires admin privileges)
class KernelMonitor:
    def __init__(self):
        self.running = True
        
    def monitor_process_creation(self):
        # Use Windows ETW for process creation monitoring
        # This is a simplified placeholder
        pass
    
    def monitor_network_connections(self):
        # Monitor Windows Filtering Platform (WFP) for connections
        pass
    
    def get_etw_events(self):
        # Collect ETW events for comprehensive monitoring
        import subprocess
        try:
            # Use logman to start ETW trace
            subprocess.run(['logman', 'start', 'SystemTrace', '-p', 
                           'Microsoft-Windows-Kernel-Process', '-ets'])
        except:
            pass

def main():
    app = QApplication(sys.argv)
    
    # Set application style
    app.setStyle('Fusion')
    
    # Dark theme
    dark_palette = QPalette()
    dark_palette.setColor(QPalette.Window, QColor(53, 53, 53))
    dark_palette.setColor(QPalette.WindowText, Qt.white)
    dark_palette.setColor(QPalette.Base, QColor(25, 25, 25))
    dark_palette.setColor(QPalette.AlternateBase, QColor(53, 53, 53))
    dark_palette.setColor(QPalette.ToolTipBase, Qt.white)
    dark_palette.setColor(QPalette.ToolTipText, Qt.white)
    dark_palette.setColor(QPalette.Text, Qt.white)
    dark_palette.setColor(QPalette.Button, QColor(53, 53, 53))
    dark_palette.setColor(QPalette.ButtonText, Qt.white)
    dark_palette.setColor(QPalette.BrightText, Qt.red)
    dark_palette.setColor(QPalette.Link, QColor(42, 130, 218))
    dark_palette.setColor(QPalette.Highlight, QColor(42, 130, 218))
    dark_palette.setColor(QPalette.HighlightedText, Qt.black)
    
    app.setPalette(dark_palette)
    
    window = SecurityMonitorWindow()
    window.show()
    
    sys.exit(app.exec_())

if __name__ == '__main__':
    main()
