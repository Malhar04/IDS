import re
from datetime import datetime


class SecurityRule:
    """Represents a security rule for threat detection"""

    def __init__(self, name, pattern, severity, description, rule_type="regex", excluded_locations=None):
        self.name = name
        try:
            self.pattern = re.compile(pattern, re.IGNORECASE) if rule_type == "regex" else pattern
        except re.error as e:
            print(f"Regex error in rule '{name}': {e}")
            # Use a simple string match as fallback
            self.pattern = pattern
            self.rule_type = "string"
        else:
            self.rule_type = rule_type

        self.severity = severity
        self.description = description
        self.hits = 0
        self.created = datetime.now()
        self.excluded_locations = excluded_locations or []

    def match(self, text):
        """Check if the rule matches the given text"""
        if not text:
            return False

        try:
            if self.rule_type == "regex":
                return bool(self.pattern.search(str(text)))
            else:
                return self.pattern.lower() in str(text).lower()
        except Exception:
            return False


class ThreatDetector:
    """Core threat detection engine with predefined security rules"""

    def __init__(self):
        self.rules = []
        self.load_default_rules()

    def load_default_rules(self):
        """Load default security rules covering OWASP Top 10 vulnerabilities"""
        default_rules = [
            # SQL Injection Detection - Basic patterns
            SecurityRule(
                "SQL Injection - UNION SELECT",
                r"\bunion\b.*\bselect\b",
                "HIGH",
                "Detected UNION SELECT SQL injection attempt"
            ),
            SecurityRule(
                "SQL Injection - OR Tautology",
                r"\bor\s+\d+\s*=\s*\d+",
                "HIGH",
                "Detected OR 1=1 style SQL injection"
            ),
            SecurityRule(
                "SQL Injection - Single Quote",
                r"'.*or.*'.*'",
                "HIGH",
                "Detected SQL injection with single quotes"
            ),
            SecurityRule(
                "SQL Injection - DROP Statement",
                r"\bdrop\s+table\b",
                "CRITICAL",
                "Detected DROP TABLE statement"
            ),
            SecurityRule(
                "SQL Injection - Information Schema",
                r"information_schema",
                "HIGH",
                "Detected information_schema access"
            ),

            # Cross-Site Scripting (XSS) Detection
            SecurityRule(
                "XSS - Script Tag",
                r"<script.*?>.*?</script>",
                "HIGH",
                "Detected script tag injection"
            ),
            SecurityRule(
                "XSS - JavaScript onclick",
                r"onclick\s*=",
                "MEDIUM",
                "Detected onclick event handler"
            ),
            SecurityRule(
                "XSS - JavaScript Protocol",
                r"javascript:",
                "MEDIUM",
                "Detected javascript: protocol"
            ),
            SecurityRule(
                "XSS - Alert Function",
                r"alert\s*\(",
                "MEDIUM",
                "Detected alert() function call"
            ),

            # Path Traversal Detection
            SecurityRule(
                "Path Traversal - Dot Dot Slash",
                r"\.\./",
                "HIGH",
                "Detected directory traversal attempt"
            ),
            SecurityRule(
                "Path Traversal - Windows",
                r"\.\.\\",
                "HIGH",
                "Detected Windows directory traversal"
            ),
            SecurityRule(
                "Path Traversal - etc/passwd",
                r"/etc/passwd",
                "HIGH",
                "Detected attempt to access /etc/passwd"
            ),

            # Command Injection Detection
            SecurityRule(
                "Command Injection - Semicolon",
                r";\s*(ls|cat|wget|curl|rm|del)",
                "HIGH",
                "Detected command injection with semicolon"
            ),
            SecurityRule(
                "Command Injection - Pipe",
                r"\|\s*(ls|cat|wget|curl|rm|del)",
                "HIGH",
                "Detected command injection with pipe"
            ),
            SecurityRule(
                "Command Injection - Backticks",
                r"`.*`",
                "HIGH",
                "Detected backtick command execution"
            ),

            # File Upload Attacks
            SecurityRule(
                "Malicious File - PHP",
                r"\.php$",
                "MEDIUM",
                "Detected PHP file extension"
            ),
            SecurityRule(
                "Malicious File - ASP",
                r"\.asp$",
                "MEDIUM",
                "Detected ASP file extension"
            ),
            SecurityRule(
                "Malicious File - JSP",
                r"\.jsp$",
                "MEDIUM",
                "Detected JSP file extension"
            ),
            SecurityRule(
                "Malicious File - Executable",
                r"\.(exe|bat|cmd|sh)$",
                "HIGH",
                "Detected executable file extension"
            ),

            # Header Injection
            SecurityRule(
                "CRLF Injection",
                r"%0d%0a",
                "MEDIUM",
                "Detected CRLF injection"
            ),

            # Simple string-based rules to avoid regex complexity
            SecurityRule(
                "SQL Comment - Double Dash",
                "--",
                "LOW",
                "Detected SQL comment marker",
                rule_type="string",
                excluded_locations=['headers', 'user_agent']
            ),
            SecurityRule(
                "Potential XSS - Script",
                "<script",
                "MEDIUM",
                "Detected script tag",
                rule_type="string"
            ),
            SecurityRule(
                "Potential SQLi - Select",
                "select * from",
                "MEDIUM",
                "Detected SELECT statement",
                rule_type="string"
            ),
            SecurityRule(
                "System Command - rm -rf",
                "rm -rf",
                "CRITICAL",
                "Detected dangerous rm command",
                rule_type="string"
            ),
        ]

        self.rules = default_rules
        print(f"Loaded {len(self.rules)} security rules")

    def add_rule(self, rule):
        """Add a custom security rule"""
        self.rules.append(rule)

    def scan_request(self, request_data):
        """Scan request data against all security rules"""
        threats = []

        # Define what parts of the request to scan
        scan_targets = {
            'url': request_data.get('url', ''),
            'query_string': request_data.get('query', ''),
            'post_data': request_data.get('body', ''),
            'user_agent': request_data.get('ua', ''),
            'cookies': str(request_data.get('cookies', {}))
        }

        # Check each rule against each scan target
        for rule in self.rules:
            for location, data in scan_targets.items():
                # Skip if this location is excluded for this rule
                if location in rule.excluded_locations:
                    continue

                if data and rule.match(data):
                    rule.hits += 1
                    threats.append({
                        'rule_name': rule.name,
                        'severity': rule.severity,
                        'description': rule.description,
                        'location': location,
                        'matched_content': (data[:100] + '...') if len(data) > 100 else data
                    })

        return threats

    def get_rule_stats(self):
        """Get statistics about rule usage"""
        stats = {
            'total_rules': len(self.rules),
            'rules_with_hits': len([r for r in self.rules if r.hits > 0]),
            'total_hits': sum(r.hits for r in self.rules),
            'top_rules': sorted(self.rules, key=lambda r: r.hits, reverse=True)[:10]
        }
        return stats