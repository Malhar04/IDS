import sqlite3
import json
from datetime import datetime, timedelta
import threading

class WAFLogger:
    
    def __init__(self, db_path="waf_logs.db"):
        self.db_path = db_path
        self.lock = threading.Lock()
        self._init_database()
    
    def _init_database(self):
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Main access logs table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS access_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    method TEXT NOT NULL,
                    url TEXT NOT NULL,
                    user_agent TEXT,
                    status_code INTEGER,
                    threats_detected INTEGER DEFAULT 0,
                    action_taken TEXT NOT NULL,
                    threat_details TEXT
                )
            ''')
            
            # Individual threat logs table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS threat_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT NOT NULL,
                    location TEXT NOT NULL,
                    matched_content TEXT
                )
            ''')

            cursor.execute('CREATE INDEX IF NOT EXISTS idx_access_timestamp ON access_logs(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_access_ip ON access_logs(ip_address)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_threat_timestamp ON threat_logs(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_threat_severity ON threat_logs(severity)')
            
            conn.commit()
            conn.close()
    
    def log_request(self, request_info, threats, action, status_code=200):
        """Log a request with associated threats"""
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Insert main access log entry
            cursor.execute('''
                INSERT INTO access_logs 
                (timestamp, ip_address, method, url, user_agent, status_code, 
                 threats_detected, action_taken, threat_details)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                datetime.now().isoformat(),
                request_info.get('ip', 'unknown'),
                request_info.get('method', 'unknown'),
                request_info.get('url', '/'),
                request_info.get('ua', ''),
                status_code,
                len(threats),
                action,
                json.dumps(threats) if threats else None
            ))

            for threat in threats:
                cursor.execute('''
                    INSERT INTO threat_logs 
                    (timestamp, ip_address, rule_name, severity, description, 
                     location, matched_content)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    datetime.now().isoformat(),
                    request_info.get('ip', 'unknown'),
                    threat['rule_name'],
                    threat['severity'],
                    threat['description'],
                    threat['location'],
                    threat['matched_content']
                ))
            
            conn.commit()
            conn.close()
    
    def get_recent_logs(self, limit=100):
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT * FROM access_logs 
                ORDER BY timestamp DESC 
                LIMIT ?
            ''', (limit,))
            
            logs = [dict(row) for row in cursor.fetchall()]
            conn.close()
            
            return logs
    
    def get_threat_stats(self):
        """Get comprehensive threat statistics"""
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Threat counts by severity
            cursor.execute('''
                SELECT severity, COUNT(*) as count 
                FROM threat_logs 
                GROUP BY severity 
                ORDER BY count DESC
            ''')
            severity_stats = dict(cursor.fetchall())
            
            # Top threats by rule name
            cursor.execute('''
                SELECT rule_name, COUNT(*) as count 
                FROM threat_logs 
                GROUP BY rule_name 
                ORDER BY count DESC 
                LIMIT 10
            ''')
            top_threats = cursor.fetchall()
            
            # Recent threat activity (last 24 hours)
            cursor.execute('''
                SELECT COUNT(*) as count 
                FROM threat_logs 
                WHERE timestamp > datetime('now', '-24 hours')
            ''')
            recent_threats = cursor.fetchone()[0]
            
            # Top attacking IPs
            cursor.execute('''
                SELECT ip_address, COUNT(*) as threat_count
                FROM threat_logs 
                WHERE timestamp > datetime('now', '-24 hours')
                GROUP BY ip_address 
                ORDER BY threat_count DESC 
                LIMIT 10
            ''')
            top_attackers = cursor.fetchall()
            
            conn.close()
            
            return {
                'severity_stats': severity_stats,
                'top_threats': top_threats,
                'recent_threats': recent_threats,
                'top_attackers': top_attackers
            }
    
    def cleanup_old_logs(self, days=30):
        """Clean up logs older than specified days"""
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cutoff_date = datetime.now() - timedelta(days=days)
            
            cursor.execute('DELETE FROM threat_logs WHERE timestamp < ?', (cutoff_date.isoformat(),))
            cursor.execute('DELETE FROM access_logs WHERE timestamp < ?', (cutoff_date.isoformat(),))
            
            deleted_rows = cursor.rowcount
            conn.commit()
            conn.close()
            
            return deleted_rows