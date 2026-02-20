from flask import Flask
from .waf import register_routes

def create_app():
    """Application factory pattern for creating Flask app"""
    app = Flask(__name__)
    app.config['SECRET_KEY'] = 'waf-demo-secret-key-change-in-production'
    
    # Register WAF routes
    register_routes(app)
    
    return app