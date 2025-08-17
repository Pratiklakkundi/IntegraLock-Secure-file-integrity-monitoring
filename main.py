import os
import hashlib
import sqlite3
import threading
import logging
import csv
import json
import time
import fnmatch
import argparse
import requests
import smtplib
from email.mime.text import MIMEText
from datetime import datetime
from multiprocessing import Pool, cpu_count
import tkinter as tk
from tkinter import messagebox, simpledialog
from tkinter.filedialog import askdirectory, asksaveasfilename
import shutil
from win10toast import ToastNotifier

def send_windows_notification(title, message, duration=5):
    """Send a Windows toast notification."""
    try:
        toaster = ToastNotifier()
        toaster.show_toast(title, message, duration=duration, threaded=True)
    except Exception as e:
        logging.error(f"Failed to send Windows notification: {e}")

import customtkinter as ctk
import pyotp
import qrcode
from PIL import Image, ImageTk
from cryptography.fernet import Fernet
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# -----------------------------
# Dependencies:
# pip install customtkinter pyotp qrcode pillow cryptography watchdog requests
# -----------------------------

# -----------------------------
# Logging Configuration
# -----------------------------
logging.basicConfig(
    filename='integrity_checker.log',
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s'
)

# -----------------------------
# Config file
# -----------------------------
CONFIG_FILE = 'config.json'

def load_config():
    """Loads configuration from the config file."""
    if not os.path.exists(CONFIG_FILE):
        return {}
    with open(CONFIG_FILE, 'r') as f:
        return json.load(f)

def save_config(cfg):
    """Saves configuration to the config file."""
    with open(CONFIG_FILE, 'w') as f:
        json.dump(cfg, f, indent=4)

# -----------------------------
# NEW: Alerter Class
# -----------------------------
class Alerter:
    """Handles sending notifications via different channels."""
    def __init__(self, config):
        self.config = config

    def send_alert(self, subject, body):
        """Sends alerts to all configured channels."""
        if self.config.get('discord_webhook_url'):
            self.send_discord_alert(subject, body)
        if self.config.get('smtp_server'):
            self.send_email_alert(subject, body)

    def send_discord_alert(self, subject, body):
        """Sends an alert to a Discord webhook."""
        url = self.config['discord_webhook_url']
        data = {
            "embeds": [{
                "title": f"🚨 {subject}",
                "description": body,
                "color": 15158332,  # Red
                "timestamp": datetime.utcnow().isoformat()
            }]
        }
        try:
            response = requests.post(url, json=data, timeout=10)
            if 200 <= response.status_code < 300:
                logging.info("Discord alert sent successfully.")
            else:
                logging.error(f"Failed to send Discord alert, status code: {response.status_code}, response: {response.text}")
        except Exception as e:
            logging.error(f"Error sending Discord alert: {e}")

    def send_email_alert(self, subject, body):
        """Sends an email alert."""
        try:
            msg = MIMEText(body)
            msg['Subject'] = subject
            msg['From'] = self.config['smtp_from']
            msg['To'] = self.config['smtp_to']

            with smtplib.SMTP(self.config['smtp_server'], self.config['smtp_port']) as server:
                server.starttls()
                server.login(self.config['smtp_user'], self.config['smtp_password'])
                server.send_message(msg)
                logging.info("Email alert sent successfully.")
        except Exception as e:
            logging.error(f"Error sending email alert: {e}")

# -----------------------------
# Hash Utilities
# -----------------------------
class HashUtils:
    """Utility class for calculating file hashes."""
    algorithms = {
        'SHA-256': 'sha256',
        'SHA-512': 'sha512',
        'BLAKE2b': 'blake2b'
    }

    @staticmethod
    def calculate(args):
        file_path, algo = args
        h = hashlib.new(HashUtils.algorithms[algo])
        try:
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    h.update(chunk)
            return file_path, h.hexdigest()
        except Exception as e:
            logging.error(f"Error calculating hash for {file_path}: {e}")
            return file_path, None

# -----------------------------
# Encryption Utilities
# -----------------------------
class Encryption:
    """Utility class for file encryption and decryption using Fernet."""
    @staticmethod
    def generate_key():
        return Fernet.generate_key().decode()

    @staticmethod
    def encrypt_file(path, key):
        fernet = Fernet(key.encode())
        with open(path, 'rb') as file:
            data = file.read()
        enc = fernet.encrypt(data)
        with open(path, 'wb') as file:
            file.write(enc)
        logging.info(f"Encrypted file: {path}")

    @staticmethod
    def decrypt_file(path, key):
        fernet = Fernet(key.encode())
        with open(path, 'rb') as file:
            data = file.read()
        dec = fernet.decrypt(data)
        with open(path, 'wb') as file:
            file.write(dec)
        logging.info(f"Decrypted file: {path}")

# -----------------------------
# Baseline Database
# -----------------------------
class BaselineDB:
    """Manages the SQLite database for storing file baselines."""
    def __init__(self, db_path='baseline.db'):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.lock = threading.Lock()
        self._create_table()

    def _create_table(self):
        with self.lock, self.conn:
            self.conn.execute('''
                CREATE TABLE IF NOT EXISTS baselines (
                    path TEXT PRIMARY KEY,
                    hash TEXT,
                    modified TIMESTAMP
                )
            ''')

    def update_file(self, path, hash_val):
        with self.lock, self.conn:
            self.conn.execute('''
                INSERT INTO baselines(path, hash, modified)
                VALUES(?,?,?)
                ON CONFLICT(path) DO UPDATE SET hash=excluded.hash, modified=excluded.modified
            ''', (path, hash_val, datetime.now()))
            self.conn.commit()

    def get_all(self):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute('SELECT path, hash FROM baselines')
            return dict(cur.fetchall())

    def remove_file(self, path):
        with self.lock, self.conn:
            self.conn.execute('DELETE FROM baselines WHERE path = ?', (path,))
            self.conn.commit()

# -----------------------------
# File Integrity Checker
# -----------------------------
class FileIntegrityChecker:
    """Core logic for checking and managing file integrity."""
    def __init__(self, folder, algo, gui, enc_key, ignore_patterns=None):
        self.folder = folder
        self.algo = algo
        self.gui = gui
        self.db = BaselineDB()
        self.enc_key = enc_key
        self.locked = False
        self.ignore_patterns = ignore_patterns or []
        self.alerter = Alerter(load_config())
        self.backup_dir = os.path.join(os.path.dirname(folder), 'backups')
        os.makedirs(self.backup_dir, exist_ok=True)

    def _create_backup(self):
        """Create a backup of files before locking"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = os.path.join(self.backup_dir, f'backup_{timestamp}')
        os.makedirs(backup_path, exist_ok=True)
        
        try:
            for root, _, files in os.walk(self.folder):
                for file in files:
                    src_path = os.path.join(root, file)
                    if not any(fnmatch.fnmatch(src_path, pattern) for pattern in self.ignore_patterns):
                        rel_path = os.path.relpath(src_path, self.folder)
                        dst_path = os.path.join(backup_path, rel_path)
                        os.makedirs(os.path.dirname(dst_path), exist_ok=True)
                        shutil.copy2(src_path, dst_path)
            
            logging.info(f'Backup created at: {backup_path}')
            return backup_path
        except Exception as e:
            logging.error(f'Backup failed: {e}')
            return None

    def _cleanup_old_backups(self, keep_last=5):
        """Keep only the most recent backups"""
        try:
            backups = sorted([d for d in os.listdir(self.backup_dir) 
                            if d.startswith('backup_')])
            while len(backups) > keep_last:
                oldest = backups.pop(0)
                shutil.rmtree(os.path.join(self.backup_dir, oldest))
                logging.info(f'Removed old backup: {oldest}')
        except Exception as e:
            logging.error(f'Backup cleanup failed: {e}')

    def _gather_files(self):
        """Yields paths of all files in the monitored folder, respecting ignore patterns."""
        for root, dirs, files in os.walk(self.folder):
            dirs[:] = [d for d in dirs if not any(fnmatch.fnmatch(os.path.join(root, d), pattern) for pattern in self.ignore_patterns)]
            for f in files:
                file_path = os.path.join(root, f)
                if not any(fnmatch.fnmatch(file_path, pattern) for pattern in self.ignore_patterns):
                    yield file_path

    def update_baseline(self):
        self.gui.set_message('Updating baseline...')
        backup_path = self._create_backup()
        if backup_path:
            self.gui.set_message(f'Backup created at: {backup_path}')
        self._cleanup_old_backups()
        files = list(self._gather_files())
        algo_str = self.algo.get() if hasattr(self.algo, 'get') else self.algo
        args = [(f, algo_str) for f in files]

        results = []
        with Pool(cpu_count()) as pool:
            for path, h in pool.map(HashUtils.calculate, args):
                if h is not None:
                    results.append((os.path.normpath(path), h))

        # Remove old hashes for this folder
        all_db_hashes = self.db.get_all()
        for k in list(all_db_hashes.keys()):
            if os.path.normpath(k).startswith(os.path.normpath(self.folder)):
                self.db.remove_file(k)

        # Save new hashes
        for path, h in results:
            self.db.update_file(path, h)

        self.locked = False
        self.gui.set_message('Baseline updated successfully.')
        logging.info('Baseline updated')
        self.gui.set_locked_status(False)

    def check_integrity(self):
        if self.locked:
            self.gui.set_message('Files are locked! Unlock required.')
            return

        self.gui.set_message('Checking integrity...')
        # Only use baseline hashes for files in the current folder
        all_db_hashes = self.db.get_all()
        db_hashes = {os.path.normpath(k): v for k, v in all_db_hashes.items()
                     if os.path.normpath(k).startswith(os.path.normpath(self.folder))}
        files = list(self._gather_files())
        algo_str = self.algo.get() if hasattr(self.algo, 'get') else self.algo
        args = [(f, algo_str) for f in files]

        changed, added, removed = [], [], []
        current = {}

        results = []
        with Pool(cpu_count()) as pool:
            for path, h in pool.map(HashUtils.calculate, args):
                if h is not None:
                    current[os.path.normpath(path)] = h

        logging.info(f"Baseline files: {sorted(db_hashes.keys())}")
        logging.info(f"Current files: {sorted(current.keys())}")

        for f in current:
            if f in db_hashes:
                if current[f] != db_hashes[f]:
                    changed.append(f)
            else:
                added.append(f)

        for f in db_hashes:
            if f not in current:
                removed.append(f)

        if changed or added or removed:
            backup_path = self._create_backup()
            if backup_path:
                self.gui.set_message(f'Backup created at: {backup_path}')
            self._cleanup_old_backups()
            self.lock_and_encrypt_all()
            self.gui.display_results(changed, added, removed)
            self.gui.set_message('Integrity breach detected! Files locked. Please unlock with credentials.')
            log_msg = f'Integrity anomaly: Changed={len(changed)}, Added={len(added)}, Removed={len(removed)}'
            logging.warning(log_msg)
            alert_body = f"Integrity check on folder '{self.folder}' found anomalies:\n"
            if changed: alert_body += f"\nModified Files:\n" + "\n".join(changed)
            if added: alert_body += f"\n\nAdded Files:\n" + "\n".join(added)
            if removed: alert_body += f"\n\nRemoved Files:\n" + "\n".join(removed)
            self.alerter.send_alert("File Integrity Alert!", alert_body)
            send_windows_notification("Secure HashLine", "Files have been locked due to integrity breach.")
            self.gui.set_locked_status(True)
        else:
            self.gui.display_results([], [], [])
            self.gui.set_message('✅ No integrity breach detected.')
            logging.info('Integrity check clean.')
            self.gui.set_locked_status(False)

    def _encrypt_single_file(self, file_path):
        """Encrypt a single file with error handling"""
        try:
            Encryption.encrypt_file(file_path, self.enc_key)
            logging.info(f'Encrypted: {file_path}')
        except Exception as e:
            logging.error(f'Encrypt error {file_path}: {e}')

    def _decrypt_single_file(self, file_path):
        """Decrypt a single file with error handling"""
        try:
            Encryption.decrypt_file(file_path, self.enc_key)
            logging.info(f'Decrypted: {file_path}')
        except Exception as e:
            logging.error(f'Decrypt error {file_path}: {e}')

    def lock_and_encrypt_all(self):
        if self.locked:
            self.gui.set_message('Files are already locked!')
            return
        
        self.locked = True
        self.gui.set_locked_status(True)
        self.gui.set_message('Encrypting files due to integrity breach...')
        
        # Create a list of files to encrypt
        files_to_encrypt = list(self._gather_files())
        
        # Encrypt files sequentially instead of using multiprocessing
        for file_path in files_to_encrypt:
            self._encrypt_single_file(file_path)
        
        self.gui.set_message('!!! FILES LOCKED DUE TO INTEGRITY BREACH !!!\nContact admin with 2FA to unlock.')
        logging.warning('Files locked due to integrity anomaly.')
        self.alerter.send_alert("File Lock Alert", "Files have been locked due to integrity breach.")
        send_windows_notification("Secure HashLine", "Files have been locked due to integrity breach.")

    def decrypt_all(self):
        if not self.locked:
            self.gui.set_message('Files are not locked.')
            return
        
        self.gui.set_message('Decrypting files...')
        
        # Create a list of files to decrypt
        files_to_decrypt = list(self._gather_files())
        
        # Decrypt files sequentially instead of using multiprocessing
        for file_path in files_to_decrypt:
            self._decrypt_single_file(file_path)
        
        self.locked = False
        self.gui.set_locked_status(False)
        self.gui.set_message('Files decrypted and unlocked.')
        logging.info('Files decrypted and unlocked.')
        self.alerter.send_alert("File Unlock Alert", "Files have been unlocked by admin.")
        send_windows_notification("Secure HashLine", "Files have been unlocked by admin.")

# -----------------------------
# Real-time Monitor
# -----------------------------
class RealtimeMonitor:
    """Monitors a directory in real-time using watchdog."""
    def __init__(self, checker):
        self.checker = checker
        self.observer = Observer()
        self.event_handler = self.ChangeHandler(checker)
        self.is_running = False

    def start(self):
        self.observer.schedule(self.event_handler, self.checker.folder, recursive=True)
        self.observer.start()
        self.is_running = True
        self.checker.gui.set_message(f"Real-time monitoring started on {self.checker.folder}")
        logging.info(f"Real-time monitoring started on {self.checker.folder}")

    def stop(self):
        if self.is_running:
            self.observer.stop()
            self.observer.join()
            self.is_running = False
            self.checker.gui.set_message("Real-time monitoring stopped.")
            logging.info("Real-time monitoring stopped.")

    class ChangeHandler(FileSystemEventHandler):
        """Triggers an integrity check when a file system event occurs."""
        def __init__(self, checker):
            self.checker = checker
            self.last_check = 0

        def on_any_event(self, event):
            if time.time() - self.last_check < 5:
                return
            if event.is_directory or any(fnmatch.fnmatch(event.src_path, p) for p in self.checker.ignore_patterns):
                return
            self.last_check = time.time()
            msg = f"Change detected: {event.src_path}. Logging event."
            self.checker.gui.set_message(msg)
            logging.info(msg)
            # Do NOT lock or encrypt files here

# -----------------------------
# GUI Controller (with modifications)
# -----------------------------
class GUIController:
    def __init__(self):
        ctk.set_appearance_mode('dark')
        ctk.set_default_color_theme('blue')
        self.root = ctk.CTk()
        self.root.title('Secure HashLine')
        self.root.geometry('1200x800')
        self.config = load_config()
        # More vibrant colors
        self.colors = {
            'success': '#27ae60',
            'warning': '#f39c12',
            'error': '#e74c3c',
            'info': '#2980b9',
            'bg': '#232526',
            'fg': '#ffffff',
            'accent': '#8e44ad'
        }
        
        # Status variables
        self.status = {
            'monitoring': False,
            'locked': False,
            'processing': False
        }
        
        self._build_login()

    def _build_login(self):
        self.login_frame = ctk.CTkFrame(self.root, fg_color=self.colors['bg'])
        self.login_frame.pack(fill='both', expand=True)

        # Logo/Title
        title_frame = ctk.CTkFrame(self.login_frame, fg_color='transparent')
        title_frame.pack(pady=40)
        ctk.CTkLabel(title_frame, text='Secure HashLine', font=('Helvetica', 32, 'bold')).pack()
        ctk.CTkLabel(title_frame, text='File Integrity Monitor', font=('Helvetica', 16)).pack()

        # Login form
        form_frame = ctk.CTkFrame(self.login_frame, fg_color='transparent')
        form_frame.pack(pady=20)

        ctk.CTkLabel(form_frame, text='Username', font=('Helvetica', 14)).pack(pady=5)
        self.user_entry = ctk.CTkEntry(form_frame, width=300, height=40)
        self.user_entry.pack(pady=5)

        ctk.CTkLabel(form_frame, text='Password', font=('Helvetica', 14)).pack(pady=5)
        self.pass_entry = ctk.CTkEntry(form_frame, width=300, height=40, show='•')
        self.pass_entry.pack(pady=5)

        if 'totp_secret' not in self.config:
            btn = ctk.CTkButton(form_frame, text='Setup 2FA', command=self._setup_2fa,
                              width=300, height=40, font=('Helvetica', 14))
            btn.pack(pady=20)
        else:
            ctk.CTkLabel(form_frame, text='Enter 2FA Code', font=('Helvetica', 14)).pack(pady=5)
            self.code_entry = ctk.CTkEntry(form_frame, width=300, height=40)
            self.code_entry.pack(pady=5)
            btn = ctk.CTkButton(form_frame, text='Login', command=self._verify_login,
                              width=300, height=40, font=('Helvetica', 14))
            btn.pack(pady=20)

    def _setup_2fa(self):
        username = self.user_entry.get()
        password = self.pass_entry.get()
        if not username or not password:
            self._show_error('Enter username and password before setting up 2FA.')
            return

        self.config['username'] = username
        self.config['password_hash'] = hashlib.sha256(password.encode()).hexdigest()
        self.config['totp_secret'] = pyotp.random_base32()
        self.config['enc_key'] = Encryption.generate_key()
        save_config(self.config)

        uri = pyotp.TOTP(self.config['totp_secret']).provisioning_uri(username, issuer_name='SecureHashLine')
        qr = qrcode.make(uri)
        qr.save('qrcode.png')

        img = Image.open('qrcode.png')
        self.qr_img = ImageTk.PhotoImage(img)

        self.login_frame.destroy()
        frame = ctk.CTkFrame(self.root, fg_color=self.colors['bg'])
        frame.pack(fill='both', expand=True)
        
        ctk.CTkLabel(frame, text='Scan this QR with your Authenticator App',
                    font=('Helvetica', 20, 'bold')).pack(pady=20)
        ctk.CTkLabel(frame, image=self.qr_img, text="").pack(pady=20)
        ctk.CTkButton(frame, text='Continue to Login',
                     command=lambda: [frame.destroy(), self._build_login()],
                     width=300, height=40, font=('Helvetica', 14)).pack(pady=20)

    def _verify_login(self):
        user = self.user_entry.get()
        pwd = hashlib.sha256(self.pass_entry.get().encode()).hexdigest()
        code = self.code_entry.get()

        if user != self.config.get('username') or pwd != self.config.get('password_hash'):
            self._show_error('Invalid credentials')
            return

        totp = pyotp.TOTP(self.config['totp_secret'])
        if not totp.verify(code):
            self._show_error('Invalid 2FA code')
            return

        self.login_frame.destroy()
        self._build_main()

    def _build_main(self):
        self.folder = ''
        self.algo = tk.StringVar(value='SHA-256')
        self.checker = None
        self.monitor = None

        # Main container
        main_container = ctk.CTkFrame(self.root, fg_color=self.colors['bg'])
        main_container.pack(fill='both', expand=True)

        # Top bar with status indicators
        top_bar = ctk.CTkFrame(main_container, height=60, fg_color='transparent')
        top_bar.pack(fill='x', padx=20, pady=10)

        # Status indicators
        self.status_frame = ctk.CTkFrame(top_bar, fg_color='transparent')
        self.status_frame.pack(side='right')
        
        self.monitor_status = self._create_status_indicator('Monitoring', '🔴')
        self.lock_status = self._create_status_indicator('Locked', '🔓')
        self.processing_status = self._create_status_indicator('Processing', '⏳')

        # Main content area
        content = ctk.CTkFrame(main_container, fg_color='transparent')
        content.pack(fill='both', expand=True, padx=20, pady=10)

        # Left sidebar
        sidebar = ctk.CTkFrame(content, width=250, fg_color='#2d2d2d')
        sidebar.pack(side='left', fill='y', padx=(0, 10))

        # Folder selection
        folder_frame = ctk.CTkFrame(sidebar, fg_color='transparent')
        folder_frame.pack(fill='x', padx=10, pady=10)
        ctk.CTkLabel(folder_frame, text='Selected Folder:', font=('Helvetica', 12)).pack(anchor='w')
        self.folder_label = ctk.CTkLabel(folder_frame, text='None', font=('Helvetica', 12))
        self.folder_label.pack(anchor='w')
        ctk.CTkButton(folder_frame, text='Browse Folder', command=self._choose_folder,
                     width=200, height=35).pack(pady=5)

        # Algorithm selection
        algo_frame = ctk.CTkFrame(sidebar, fg_color='transparent')
        algo_frame.pack(fill='x', padx=10, pady=10)
        ctk.CTkLabel(algo_frame, text='Hash Algorithm:', font=('Helvetica', 12)).pack(anchor='w')
        ctk.CTkOptionMenu(algo_frame, variable=self.algo,
                         values=list(HashUtils.algorithms.keys()),
                         width=200, height=35).pack(pady=5)

        # Action buttons
        buttons = [
            ('Update Baseline', self._update_baseline, '📊'),
            ('Check Integrity', self._check_integrity, '🔍'),
            ('Start Monitor', self._start_monitor, '▶️'),
            ('Stop Monitor', self._stop_monitor, '⏹️'),
            ('Unlock Files', self._unlock_files, '🔓'),
            ('Export Report', self._export_report, '📤'),
            ('AIML Analyze', self._aiml_analyze, '🤖')
        ]
        
        for txt, cmd, icon in buttons:
            btn = ctk.CTkButton(sidebar, text=f'{icon} {txt}', command=cmd,
                              width=200, height=35, font=('Helvetica', 12))
            btn.pack(pady=5, padx=10)

        # Main content area
        main = ctk.CTkFrame(content, fg_color='#2d2d2d')
        main.pack(side='right', fill='both', expand=True)

        # Status message
        self.msg_label = ctk.CTkLabel(main, text='Ready. Select a folder to begin.',
                                     font=('Helvetica', 14))
        self.msg_label.pack(pady=10)

        # Progress bar
        self.progress = ctk.CTkProgressBar(main, width=600)
        self.progress.pack(pady=5)
        self.progress.set(0)

        # Results text area
        self.text = ctk.CTkTextbox(main, width=600, height=500,
                                  font=('Consolas', 12))
        self.text.pack(pady=10, fill='both', expand=True)

    def _create_status_indicator(self, text, icon):
        frame = ctk.CTkFrame(self.status_frame, fg_color='transparent')
        frame.pack(side='left', padx=10)
        label = ctk.CTkLabel(frame, text=f'{icon} {text}',
                           font=('Helvetica', 12))
        label.pack()
        return label

    def _update_status_indicators(self):
        self.monitor_status.configure(text=f'{"🟢" if self.status["monitoring"] else "🔴"} Monitoring')
        self.lock_status.configure(text=f'{"🔒" if self.status["locked"] else "🔓"} Locked')
        self.processing_status.configure(text=f'{"⚙️" if self.status["processing"] else "⏳"} Processing')

    def _show_error(self, message):
        messagebox.showerror('Error', message)

    def _show_success(self, message):
        messagebox.showinfo('Success', message)

    def _choose_folder(self):
        folder = askdirectory()
        if folder:
            self.folder = folder
            self.folder_label.configure(text=folder)
            self.set_message(f'Selected: {folder}')
            ignore_list = self.config.get('ignore_patterns', [])
            backup_dir = os.path.join(os.path.dirname(folder), 'backups')
            if backup_dir not in ignore_list:
                ignore_list.append(backup_dir)
            self.checker = FileIntegrityChecker(self.folder, self.algo, self, self.config['enc_key'], ignore_list)

    def _update_baseline(self):
        if not self.checker:
            self._show_error('Please select a folder first.')
            return
        self.status['processing'] = True
        self._update_status_indicators()
        self.progress.set(0)
        threading.Thread(target=self._update_baseline_thread, daemon=True).start()

    def _update_baseline_thread(self):
        try:
            self.checker.update_baseline()
            self._animate_progress(1)
            self._show_success('Baseline updated successfully.')
        finally:
            self.status['processing'] = False
            self._update_status_indicators()

    def _check_integrity(self):
        if not self.checker: 
            self._show_error('Please select a folder first.')
            return
        self.status['processing'] = True
        self._update_status_indicators()
        self.progress.set(0)
        threading.Thread(target=self._check_integrity_thread, daemon=True).start()

    def _check_integrity_thread(self):
        try:
            self.checker.check_integrity()
            self._animate_progress(1)
        finally:
            self.status['processing'] = False
            self._update_status_indicators()

    def _start_monitor(self):
        if not self.checker:
            self._show_error('Please select a folder first.')
            return
        if self.monitor and self.monitor.is_running:
            self.set_message("Monitoring is already active.")
            return
        self.monitor = RealtimeMonitor(self.checker)
        self.monitor.start()
        self.status['monitoring'] = True
        self._update_status_indicators()

    def _stop_monitor(self):
        if self.monitor and self.monitor.is_running:
            self.monitor.stop()
            self.status['monitoring'] = False
            self._update_status_indicators()
        else:
            self.set_message("Monitoring is not active.")

    def _unlock_files(self):
        if not self.checker:
            self._show_error('Please select a folder first.')
            return
        if not self.checker.locked:
            self.set_message('Files are not currently locked.')
            return

        code = simpledialog.askstring('2FA Unlock', 'Enter 2FA code to unlock files:', show='•')
        if not code: return

        totp = pyotp.TOTP(self.config['totp_secret'])
        if not totp.verify(code):
            self._show_error('Invalid 2FA code.')
            return

        self.status['processing'] = True
        self._update_status_indicators()
        self.progress.set(0)
        threading.Thread(target=self._unlock_files_thread, daemon=True).start()

    def _unlock_files_thread(self):
        try:
            self.checker.decrypt_all()
            self.progress.set(1)
            self.status['locked'] = False
            self._update_status_indicators()
        finally:
            self.status['processing'] = False
            self._update_status_indicators()

    def display_results(self, changed, added, removed):
        text = ''
        if changed: text += f'🔴 Changed files ({len(changed)}):\n' + '\n'.join(changed) + '\n\n'
        if added: text += f'🟢 Added files ({len(added)}):\n' + '\n'.join(added) + '\n\n'
        if removed: text += f'🟡 Removed files ({len(removed)}):\n' + '\n'.join(removed) + '\n\n'
        if not text: text = '✅ No changes detected.'
        
        self.root.after(0, lambda: self._update_text_widget(text))

    def _update_text_widget(self, text):
        self.text.delete('1.0', tk.END)
        self.text.insert(tk.END, text)

    def set_message(self, msg):
        self.root.after(0, lambda: self.msg_label.configure(text=msg))

    def set_locked_status(self, locked):
        self.status['locked'] = locked
        self._update_status_indicators()

    def _export_report(self):
        if not self.checker:
            self._show_error('Please select a folder first.')
            return

        path = asksaveasfilename(defaultextension='.csv',
                               filetypes=[('CSV files', '*.csv')])
        if not path: return

        content = self.text.get('1.0', tk.END).strip()
        if not content or content == '✅ No changes detected.':
            self.set_message('No report to export.')
            return

        try:
            with open(path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(['Status', 'File Path'])
                lines = content.split('\n\n')
                for section in lines:
                    parts = section.split(':\n')
                    if len(parts) == 2:
                        status = parts[0].split(' ')[0]  # Get emoji
                        files = parts[1].split('\n')
                        for file in files:
                            writer.writerow([status, file])
            self._show_success(f'Report exported to {path}')
        except Exception as e:
            self._show_error(f'Error exporting report: {e}')
            logging.error(f'Failed to export report: {e}')

    def _aiml_analyze(self):
        try:
            with open('integrity_checker.log', 'r') as f:
                lines = f.readlines()
            anomalies = [line for line in lines if 'locked' in line or 'anomaly' in line]
            suggestion = "Suggestion: Review changed files and unlock only if verified safe."
            result = "AIML Analysis:\n\n"
            if anomalies:
                result += "Anomalies Detected:\n" + "".join(anomalies) + "\n\n"
            else:
                result += "No anomalies detected.\n"
            result += suggestion
            self._show_success(result)
        except Exception as e:
            self._show_error(f"AIML analysis failed: {e}")

    def run(self):
        self.root.mainloop()

    def _animate_progress(self, target=1.0, duration=1000):
        steps = 50
        delay = duration // steps
        current = self.progress.get()
        delta = (target - current) / steps
        def step(i=0):
            if i < steps:
                self.progress.set(self.progress.get() + delta)
                self.root.after(delay, lambda: step(i+1))
            else:
                self.progress.set(target)
        step()

# -----------------------------
# Headless "GUI" for command-line mode
# -----------------------------
class HeadlessGUI:
    """A mock GUI for running in headless/command-line mode."""
    def set_message(self, msg):
        print(f"[INFO] {msg}")
        logging.info(msg)

    def display_results(self, changed, added, removed):
        print("--- Integrity Check Results ---")
        if not any([changed, added, removed]):
            print("No changes detected.")
            return
        if changed: print(f"Changed files ({len(changed)}):\n" + '\n'.join(changed))
        if added: print(f"\nAdded files ({len(added)}):\n" + '\n'.join(added))
        if removed: print(f"\nRemoved files ({len(removed)}):\n" + '\n'.join(removed))
        print("-----------------------------")

# -----------------------------
# Main Program
# -----------------------------
def main():
    parser = argparse.ArgumentParser(description="Secure HashLine File Integrity Monitor.")
    parser.add_argument('--algo', type=str, default='SHA-256', choices=list(HashUtils.algorithms.keys()), help='Hashing algorithm to use.')
    parser.add_argument('--folder', type=str, help='Folder to monitor (for headless mode).')
    parser.add_argument('--baseline', action='store_true', help='Update baseline (for headless mode).')
    parser.add_argument('--check', action='store_true', help='Check integrity (for headless mode).')
    args = parser.parse_args()

    if args.folder and (args.baseline or args.check):
        # Headless mode for scheduled scans
        print("Running in headless mode...")
        config = load_config()
        if 'enc_key' not in config:
            print("[ERROR] config.json is not fully set up. Please run the GUI first to configure.")
            return
            
        ignore_list = config.get('ignore_patterns', [])
        checker = FileIntegrityChecker(
            folder=args.folder,
            algo=args.algo,
            gui=HeadlessGUI(),
            enc_key=config['enc_key'],
            ignore_patterns=ignore_list
        )
        if args.baseline:
            checker.update_baseline()
        if args.check:
            checker.check_integrity()
    else:
        # GUI mode
        app = GUIController()
        app.run()

if __name__ == '__main__':
    import warnings
    warnings.filterwarnings("ignore", category=UserWarning, module="win10toast")
    main()

import logging

logging.basicConfig(level=logging.INFO)