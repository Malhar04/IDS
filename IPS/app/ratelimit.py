import time
from collections import defaultdict, deque
import threading

class RateLimiter:
    """Rate limiting implementation using sliding window algorithm"""
    
    def __init__(self, max_requests=100, time_window=60, block_duration=300):
        self.max_requests = max_requests
        self.time_window = time_window
        self.block_duration = block_duration
        self.requests = defaultdict(deque)
        self.blocked_until = {}
        self.lock = threading.Lock()
    
    def is_rate_limited(self, ip_address):
        """Check if an IP address should be rate limited"""
        now = time.time()
        
        with self.lock:
            # Check if IP is currently blocked
            if ip_address in self.blocked_until:
                if now < self.blocked_until[ip_address]:
                    return True
                else:
                    # Block period expired, remove from blocked list
                    del self.blocked_until[ip_address]
            
            # Get request history for this IP
            request_times = self.requests[ip_address]
            
            # Remove old requests outside the time window
            while request_times and request_times[0] <= now - self.time_window:
                request_times.popleft()
            
            # Check if rate limit is exceeded
            if len(request_times) >= self.max_requests:
                # Block this IP
                self.blocked_until[ip_address] = now + self.block_duration
                return True
            
            # Add current request to history
            request_times.append(now)
            return False
    
    def get_request_count(self, ip_address):
        """Get current request count for an IP within the time window"""
        now = time.time()
        
        with self.lock:
            request_times = self.requests[ip_address]
            
            # Clean old requests
            while request_times and request_times[0] <= now - self.time_window:
                request_times.popleft()
            
            return len(request_times)
    
    def is_blocked(self, ip_address):
        now = time.time()
        
        with self.lock:
            if ip_address in self.blocked_until:
                if now < self.blocked_until[ip_address]:
                    return True
                else:
                    del self.blocked_until[ip_address]
            
            return False
    
    def get_stats(self):

        now = time.time()
        
        with self.lock:
            # Clean expired blocks
            expired_blocks = [ip for ip, until in self.blocked_until.items() if now >= until]
            for ip in expired_blocks:
                del self.blocked_until[ip]
            
            stats = {
                'active_ips': len(self.requests),
                'blocked_ips': len(self.blocked_until),
                'max_requests_per_window': self.max_requests,
                'time_window_seconds': self.time_window,
                'block_duration_seconds': self.block_duration
            }
            
            return stats
    
    def unblock_ip(self, ip_address):

        with self.lock:
            if ip_address in self.blocked_until:
                del self.blocked_until[ip_address]
                return True
            return False
    
    def reset_ip(self, ip_address):
        with self.lock:
            if ip_address in self.requests:
                self.requests[ip_address].clear()
            if ip_address in self.blocked_until:
                del self.blocked_until[ip_address]