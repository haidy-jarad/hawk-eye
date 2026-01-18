#!/usr/bin/env python3
"""
Secure Falco Alert Webhook Receiver
-----------------------------------
This service receives HTTP POST alerts from Falco, validates them using HMAC-SHA256,
and forwards them to a dashboard API.
"""
import os
import hmac
import hashlib
import logging
import json
from datetime import datetime
import requests
from flask import Flask, request, jsonify, Response

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('falco-webhook')

# Initialize Flask application
app = Flask(__name__)

# Load configuration from environment variables
SHARED_SECRET = os.environ.get('SHARED_SECRET')
DASHBOARD_URL = os.environ.get('DASHBOARD_URL')

# Verify environment variables are set
if not SHARED_SECRET:
    logger.critical("SHARED_SECRET environment variable is not set")
    raise ValueError("SHARED_SECRET environment variable is not set")

if not DASHBOARD_URL:
    logger.critical("DASHBOARD_URL environment variable is not set")
    raise ValueError("DASHBOARD_URL environment variable is not set")


def verify_signature(payload_body, signature_header):
    """
    Verify the HMAC-SHA256 signature of the request
    
    Args:
        payload_body: The raw request body as bytes
        signature_header: The signature from the X-Signature header
    
    Returns:
        bool: True if the signature is valid, False otherwise
    """
    if not signature_header or not signature_header.startswith('sha256='):
        logger.warning("Invalid signature header format")
        return False
    
    # Extract the signature from the header
    received_signature = signature_header.split('=', 1)[1]
    
    # Calculate the expected signature
    expected_signature = hmac.new(
        SHARED_SECRET.encode('utf-8'),
        payload_body,
        hashlib.sha256
    ).hexdigest()
    
    # Compare the signatures using a constant-time comparison
    return hmac.compare_digest(received_signature, expected_signature)


def generate_signature(payload_body):
    """
    Generate HMAC-SHA256 signature for forwarding
    
    Args:
        payload_body: The request body to sign as bytes
    
    Returns:
        str: The hex digest of the HMAC-SHA256 signature
    """
    signature = hmac.new(
        SHARED_SECRET.encode('utf-8'),
        payload_body,
        hashlib.sha256
    ).hexdigest()
    
    return f"sha256={signature}"


@app.route('/webhook', methods=['POST'])
def webhook_receiver():
    """
    Main webhook endpoint to receive Falco alerts
    """
    # Get the raw request body for signature verification
    payload_body = request.get_data()
    
    # Extract signature from headers
    signature_header = request.headers.get('X-Signature')
    
    # Verify the signature
    if not verify_signature(payload_body, signature_header):
        logger.warning("Invalid signature - request rejected")
        return jsonify({"error": "Unauthorized - Invalid signature"}), 401
    
    # Parse the JSON payload safely
    try:
        payload = json.loads(payload_body.decode('utf-8'))
    except json.JSONDecodeError:
        logger.error("Invalid JSON payload")
        return jsonify({"error": "Bad request - Invalid JSON"}), 400
    
    # Log the alert with timestamp and priority
    priority = payload.get('priority', 'unknown')
    logger.info(f"Received Falco alert - Priority: {priority}")
    
    # Forward the validated alert to the Dashboard API
    try:
        # Generate a signature for the forwarded request
        forward_signature = generate_signature(payload_body)
        
        # Send the request to the dashboard API
        response = requests.post(
            DASHBOARD_URL,
            data=payload_body,
            headers={
                'Content-Type': 'application/json',
                'X-Signature': forward_signature
            },
            timeout=10  # Set a reasonable timeout
        )
        
        # Check if the forwarding was successful
        if response.status_code == 200:
            logger.info("Alert forwarded successfully to dashboard")
            return jsonify({"status": "success"}), 200
        else:
            logger.error(f"Failed to forward alert - Dashboard API returned {response.status_code}")
            return jsonify({"error": f"Failed to forward alert - Dashboard returned {response.status_code}"}), 502
            
    except requests.RequestException as e:
        logger.error(f"Error forwarding alert: {str(e)}")
        return jsonify({"error": f"Failed to forward alert: {str(e)}"}), 502


if __name__ == '__main__':
    # Note: In production, use a proper WSGI server like Gunicorn or uWSGI
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port)
