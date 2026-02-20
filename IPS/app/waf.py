from flask import request, jsonify, render_template, abort
import requests
from datetime import datetime
from .rules import ThreatDetector, SecurityRule
from .ratelimit import RateLimiter
from .logger import WAFLogger

# Configuration
TARGET = "http://localhost:8080"
BLOCK_ON = {"HIGH", "CRITICAL"}

def register_routes(app):
    """Register all WAF routes with the Flask app"""
    
    # Initialize WAF components
    detector = ThreatDetector()
    limiter = RateLimiter(max_requests=60, time_window=60, block_duration=300)
    logger = WAFLogger()
    
    # Statistics tracking
    stats = {
        "total_requests": 0,
        "blocked_requests": 0,
        "threats_detected": 0,
        "start_time": datetime.now()
    }

    @app.route("/waf-admin")
    def dashboard():
        """WAF Dashboard - Main monitoring interface"""
        return render_template("dashboard.html",
                               stats=stats, 
                               logs=logger.get_recent_logs(20),
                               threat_stats=logger.get_threat_stats(), 
                               rules=detector.rules)

    @app.route("/waf-admin/api/stats")
    def get_stats():
        """API endpoint to get current statistics"""
        return jsonify(stats)

    @app.route("/waf-admin/api/logs")
    def get_logs():
        """API endpoint to get recent logs"""
        return jsonify(logger.get_recent_logs(50))

    @app.route("/waf-admin/api/threats")
    def get_threats():
        """API endpoint to get threat statistics"""
        return jsonify(logger.get_threat_stats())

    @app.route("/waf-admin/api/rules", methods=["POST"])
    def add_rule():
        """API endpoint to add custom security rules"""
        try:
            data = request.get_json(force=True)
            rule = SecurityRule(
                name=data["name"],
                pattern=data["pattern"],
                severity=data["severity"],
                description=data["description"]
            )
            detector.add_rule(rule)
            return jsonify({"success": True, "message": "Rule added successfully"})
        except Exception as e:
            return jsonify({"success": False, "message": str(e)})

    @app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
    @app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
    def proxy(path):
        """Main proxy function - handles all requests through WAF"""
        
        # Increment request counter
        stats["total_requests"] += 1
        
        # Extract request data for analysis
        request_data = {
            "ip": request.remote_addr,
            "method": request.method,
            "url": f"/{path}" if path else "/",
            "query": request.query_string.decode() if request.query_string else "",
            "body": request.get_data(as_text=True) if request.method in ["POST", "PUT", "PATCH"] else "",
            "headers": dict(request.headers),
            "ua": request.headers.get("User-Agent", ""),
            "cookies": dict(request.cookies)
        }

        # Check rate limiting
        if limiter.is_rate_limited(request_data["ip"]):
            stats["blocked_requests"] += 1
            logger.log_request(request_data, [{
                "rule_name": "Rate Limit Exceeded",
                "severity": "HIGH",
                "description": "Too many requests from IP address",
                "location": "ip_address",
                "matched_content": request_data["ip"]
            }], "BLOCKED", 429)
            abort(429, description="Rate limit exceeded. Please slow down your requests.")

        # Scan for security threats
        threats = detector.scan_request(request_data)
        
        # Update threat statistics
        if threats:
            stats["threats_detected"] += len(threats)
            
            # Check if we should block based on threat severity
            high_severity_threats = [t for t in threats if t["severity"] in BLOCK_ON]
            
            if high_severity_threats:
                stats["blocked_requests"] += 1
                logger.log_request(request_data, threats, "BLOCKED", 403)
                return render_template("blocked.html", 
                                     threats=threats,
                                     ip=request_data["ip"],
                                     timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S')), 403

        # Forward request to target application or show demo
        try:
            target_url = f"{TARGET}/{path}"
            
            # Prepare headers (remove hop-by-hop headers)
            headers = {k: v for k, v in request.headers.items() 
                      if k.lower() not in ['host', 'connection', 'upgrade', 
                                         'proxy-authenticate', 'proxy-authorization', 
                                         'te', 'trailers', 'transfer-encoding']}
            
            # Make request to target application
            response = requests.request(
                method=request.method,
                url=target_url,
                headers=headers,
                data=request.get_data(),
                params=request.args,
                cookies=request.cookies,
                allow_redirects=False,
                timeout=10
            )
            
            # Log successful request
            logger.log_request(request_data, threats, "ALLOWED", response.status_code)
            
            # Return proxied response
            return (response.content, response.status_code, response.headers.items())
            
        except requests.exceptions.RequestException:
            # Target application not available, show demo page
            logger.log_request(request_data, threats, "ALLOWED", 200)
            return render_template("demo.html")
        except Exception as e:
            # Log error and return 500
            logger.log_request(request_data, threats, "ERROR", 500)
            return f"WAF Error: {str(e)}", 500