import os
from app import create_app

if __name__ == "__main__":
    app = create_app()
    
    # Configuration
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))
    debug = os.getenv("DEBUG", "False").lower() == "true"
    
    print(f"🛡️  Starting Educational WAF on {host}:{port}")
    print(f"📊 Dashboard: http://{host}:{port}/waf-admin")
    print(f"🎯 Demo app: http://{host}:{port}/")
    
    app.run(host=host, port=port, debug=debug)