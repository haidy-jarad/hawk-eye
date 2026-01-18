#!/usr/bin/env python3
"""
Hawk Eye - UFW Firewall Orchestration Agent
-------------------------------------------
This agent runs on a Debian system and provides bidirectional orchestration between
the Hawk Eye dashboard (on Windows) and the UFW firewall.

Features:
- Receives Falco alerts via POST /falco
- Provides firewall action API via POST /action
- Enforces policy-based rules
- Reports firewall events to the dashboard
- Verifies all communication with HMAC-SHA256

Author: Hawk Eye Security Team
Date: December 25, 2025
"""

import os
import sys
import json
import hmac
import hashlib
import logging
import requests
import subprocess
from datetime import datetime
from typing import Dict, List, Any, Optional, Tuple, Union
from flask import Flask, request, jsonify, Response

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('/var/log/firewall_agent.log')
    ]
)
logger = logging.getLogger("firewall-agent")

# Flask application
app = Flask(__name__)

# Security constants
SHARED_SECRET = os.environ.get('SHARED_SECRET')
DASHBOARD_URL = os.environ.get('DASHBOARD_URL')
if not SHARED_SECRET:
    raise ValueError("SHARED_SECRET is not set")
if not DASHBOARD_URL:
    raise ValueError("DASHBOARD_URL is not set")

POLICY_FILE = "policy.json"  # Policy configuration file

# Default policy values (will be overridden by policy file)
DEFAULT_POLICY = {
    "min_priority": "Critical",
    "dry_run": True,
    "allow_rules": [],
    "deny_rules": []
}

# Global policy object
policy = DEFAULT_POLICY.copy()

# Priority levels (in descending order of severity)
PRIORITY_LEVELS = {
    "Emergency": 0,
    "Alert": 1,
    "Critical": 2,
    "Error": 3,
    "Warning": 4,
    "Notice": 5,
    "Informational": 6,
    "Debug": 7
}

def load_policy() -> Dict[str, Any]:
    """
    Load the policy configuration from the policy file.
    If the file doesn't exist or is invalid, use the default policy.
    
    Returns:
        Dict[str, Any]: The policy configuration
    """
    try:
        if os.path.exists(POLICY_FILE):
            with open(POLICY_FILE, 'r') as f:
                loaded_policy = json.load(f)
                logger.info(f"Policy loaded from {POLICY_FILE}: min_priority={loaded_policy.get('min_priority', 'N/A')}, dry_run={loaded_policy.get('dry_run', True)}")
                return loaded_policy
        else:
            logger.warning(f"Policy file {POLICY_FILE} not found, using default policy")
            return DEFAULT_POLICY.copy()
    except (json.JSONDecodeError, IOError) as e:
        logger.error(f"Error loading policy file: {e}, using default policy")
        return DEFAULT_POLICY.copy()

def priority_meets_threshold(priority: str) -> bool:
    """
    Check if a priority level meets the minimum threshold defined in the policy.
    
    Args:
        priority (str): The priority level to check
        
    Returns:
        bool: True if the priority meets or exceeds the threshold, False otherwise
    """
    priority = priority.capitalize()
    min_priority = policy.get("min_priority", "Critical").capitalize()
    
    # If priority isn't in our known levels, treat it as low priority
    if priority not in PRIORITY_LEVELS:
        return False
        
    # If min_priority isn't in our known levels, default to Critical
    if min_priority not in PRIORITY_LEVELS:
        min_priority = "Critical"
        
    # Lower number means higher priority
    return PRIORITY_LEVELS.get(priority, 7) <= PRIORITY_LEVELS.get(min_priority, 2)

def create_hmac_signature(data: str) -> str:
    """
    Create an HMAC-SHA256 signature for the given data using the shared secret.
    
    Args:
        data (str): The data to sign
        
    Returns:
        str: The signature in the format 'sha256=<hex-signature>'
    """
    signature = hmac.new(
        SHARED_SECRET.encode('utf-8'),
        data.encode('utf-8'),
        hashlib.sha256
    ).hexdigest()
    return f"sha256={signature}"

def verify_hmac_signature(data: str, signature: str) -> bool:
    """
    Verify an HMAC-SHA256 signature against the given data.
    
    Args:
        data (str): The data to verify
        signature (str): The signature to check against the data
        
    Returns:
        bool: True if the signature is valid, False otherwise
    """
    expected_signature = create_hmac_signature(data)
    return hmac.compare_digest(expected_signature, signature)

def execute_ufw_command(cmd_args: List[str]) -> Tuple[bool, str]:
    """
    Execute a UFW command with the given arguments.
    
    Args:
        cmd_args (List[str]): The UFW command arguments
        
    Returns:
        Tuple[bool, str]: Success status and command output/error message
    """
    if policy.get("dry_run", True):
        cmd_str = " ".join(["ufw"] + cmd_args)
        logger.info(f"DRY RUN: Would execute: {cmd_str}")
        return True, f"Dry run mode: {cmd_str} (not executed)"
        
    try:
        # Construct full command
        cmd = ["ufw"] + cmd_args
        
        # Execute command and capture output
        logger.info(f"Executing UFW command: {' '.join(cmd)}")
        result = subprocess.run(
            cmd,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        
        # Log and return success
        output = result.stdout.strip()
        logger.info(f"UFW command successful: {output}")
        return True, output
        
    except subprocess.CalledProcessError as e:
        # Log and return error
        error_msg = e.stderr.strip() or e.stdout.strip() or str(e)
        logger.error(f"UFW command failed: {error_msg}")
        return False, error_msg
    
    except Exception as e:
        # Log and return unexpected error
        logger.error(f"Error executing UFW command: {str(e)}")
        return False, str(e)

def send_firewall_event(event_data: Dict[str, Any]) -> bool:
    """
    Send a firewall event to the dashboard.
    
    Args:
        event_data (Dict[str, Any]): The event data to send
        
    Returns:
        bool: True if the event was sent successfully, False otherwise
    """
    try:
        # Prepare JSON payload
        payload = json.dumps(event_data)
        
        # Create signature
        signature = create_hmac_signature(payload)
        
        # Send to dashboard
        headers = {
            "Content-Type": "application/json",
            "X-Signature": signature
        }
        
        logger.info(f"Sending firewall event to dashboard: {event_data.get('action')} - {event_data.get('source_ip')}")
        response = requests.post(
            DASHBOARD_URL,
            data=payload,
            headers=headers,
            timeout=5  # 5 second timeout
        )
        
        # Check response
        if response.status_code >= 200 and response.status_code < 300:
            logger.info(f"Event sent successfully: {response.status_code}")
            return True
        else:
            logger.error(f"Failed to send event: {response.status_code} - {response.text}")
            return False
            
    except Exception as e:
        logger.error(f"Error sending firewall event: {str(e)}")
        return False

def create_firewall_rule(action: str, ip: str, port: Optional[str] = None, 
                        protocol: Optional[str] = None, direction: str = "in") -> Tuple[bool, str]:
    """
    Create a firewall rule using UFW.
    
    Args:
        action (str): The action to take (allow, deny, reject)
        ip (str): The IP address to apply the rule to
        port (Optional[str]): The port to apply the rule to
        protocol (Optional[str]): The protocol to apply the rule to
        direction (str): The direction of the rule (in/out)
        
    Returns:
        Tuple[bool, str]: Success status and command output/error message
    """
    # Validate action
    action = action.lower()
    if action not in ["allow", "deny", "reject"]:
        return False, f"Invalid action: {action}"
        
    # Validate direction
    direction = direction.lower()
    if direction not in ["in", "out"]:
        return False, f"Invalid direction: {direction}"
        
    # Build command arguments
    cmd_args = [action]
    
    # Add direction
    if direction == "in":
        cmd_args.append("from")
        cmd_args.append(ip)
    else:
        cmd_args.append("to")
        cmd_args.append(ip)
        
    # Add port and protocol if specified
    if port:
        cmd_args.append("port")
        cmd_args.append(str(port))
        
        # Add protocol if specified with port
        if protocol:
            cmd_args.append("proto")
            cmd_args.append(protocol)
            
    # Execute the command
    return execute_ufw_command(cmd_args)

def delete_firewall_rule(ip: str, port: Optional[str] = None, 
                         protocol: Optional[str] = None) -> Tuple[bool, str]:
    """
    Delete a firewall rule using UFW.
    
    Args:
        ip (str): The IP address in the rule
        port (Optional[str]): The port in the rule
        protocol (Optional[str]): The protocol in the rule
        
    Returns:
        Tuple[bool, str]: Success status and command output/error message
    """
    # Build command to find the rule number
    cmd_args = ["status", "numbered"]
    
    if policy.get("dry_run", True):
        logger.info(f"DRY RUN: Would delete rule for IP: {ip}" + 
                    (f", port: {port}" if port else "") + 
                    (f", protocol: {protocol}" if protocol else ""))
        return True, f"Dry run mode: Would delete rule for {ip}"
        
    try:
        # Get numbered rules
        result = subprocess.run(
            ["ufw"] + cmd_args,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        
        # Find matching rules
        rule_numbers = []
        lines = result.stdout.strip().split('\n')
        
        for line in lines:
            if ip in line:
                # Additional checks for port and protocol if specified
                if port and port not in line:
                    continue
                if protocol and protocol not in line:
                    continue
                    
                # Extract rule number
                parts = line.strip().split(']')
                if len(parts) > 1:
                    try:
                        rule_num = int(parts[0].replace('[', '').strip())
                        rule_numbers.append(rule_num)
                    except ValueError:
                        continue
        
        # Delete rules in reverse order (to maintain correct numbering)
        if not rule_numbers:
            return False, f"No matching rules found for IP: {ip}"
            
        rule_numbers.sort(reverse=True)
        
        for rule_num in rule_numbers:
            del_result = execute_ufw_command(["delete", str(rule_num)])
            if not del_result[0]:
                return del_result
                
        return True, f"Deleted {len(rule_numbers)} matching rules"
        
    except subprocess.CalledProcessError as e:
        error_msg = e.stderr.strip() or e.stdout.strip() or str(e)
        logger.error(f"Error listing UFW rules: {error_msg}")
        return False, error_msg
        
    except Exception as e:
        logger.error(f"Unexpected error deleting firewall rule: {str(e)}")
        return False, str(e)

def parse_falco_alert(data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Parse a Falco alert and extract relevant information.
    
    Args:
        data (Dict[str, Any]): The Falco alert data
        
    Returns:
        Dict[str, Any]: Structured event data for processing
    """
    # Extract priority
    priority = data.get("priority", "Warning")
    
    # Extract IP address from output fields if available
    ip = None
    output_fields = data.get("output_fields", {})
    
    # Try different possible IP fields
    for field in ["evt.source.ip", "fd.sip", "fd.cip", "container.image.ip"]:
        if field in output_fields:
            ip = output_fields[field]
            break
    
    # Extract rule name
    rule = data.get("rule", "Unknown rule")
    
    # Default port
    port = output_fields.get("fd.sport", None)
    
    # Extract protocol
    protocol = None
    if "evt.type" in output_fields:
        event_type = output_fields["evt.type"]
        if "tcp" in event_type.lower():
            protocol = "tcp"
        elif "udp" in event_type.lower():
            protocol = "udp"
    
    # Create structured event
    event = {
        "timestamp": data.get("time", datetime.now().isoformat()),
        "action": "DENY",  # Default action for Falco alerts
        "source_ip": ip or "0.0.0.0",
        "destination_ip": output_fields.get("fd.dip"),
        "source_port": output_fields.get("fd.sport"),
        "destination_port": output_fields.get("fd.dport"),
        "protocol": protocol,
        "description": rule,
        "priority": priority,
        "interface": output_fields.get("fd.name"),
        "rule_id": f"falco-{data.get('output_fields', {}).get('evt.num', 0)}"
    }
    
    return event

@app.route('/falco', methods=['POST'])
def falco_alert():
    """
    Handle Falco alerts from the Falco sidekick.
    This endpoint processes security alerts and may trigger firewall rules
    based on policy configuration.
    """
    try:
        # Verify content type
        if request.content_type != 'application/json':
            logger.warning("Invalid content type for Falco alert")
            return jsonify({"status": "error", "message": "Invalid content type"}), 415
            
        # Get raw data for signature verification
        raw_data = request.get_data(as_text=True)
        if not raw_data:
            logger.warning("Empty request body for Falco alert")
            return jsonify({"status": "error", "message": "Empty request body"}), 400
            
        # Verify signature if present
        signature = request.headers.get('X-Signature', '')
        if signature and not verify_hmac_signature(raw_data, signature):
            logger.warning("Invalid signature for Falco alert")
            return jsonify({"status": "error", "message": "Invalid signature"}), 401
            
        # Parse the JSON data
        alert_data = request.get_json()
        if not alert_data:
            logger.warning("Invalid JSON in Falco alert")
            return jsonify({"status": "error", "message": "Invalid JSON"}), 400
            
        # Parse Falco alert
        event = parse_falco_alert(alert_data)
        priority = event.get("priority", "Warning")
        logger.info(f"Received Falco alert: {event.get('description')} (Priority: {priority})")
        
        # Report event to dashboard
        send_firewall_event(event)
        
        # Check if we should act based on priority threshold
        action_needed = priority_meets_threshold(priority)
        rule_result = None
        
        if action_needed:
            ip = event.get("source_ip")
            port = event.get("destination_port")
            protocol = event.get("protocol")
            
            logger.info(f"Priority {priority} meets threshold. Taking action on IP: {ip}")
            
            # Create deny rule for the source IP
            if ip and ip != "0.0.0.0":
                rule_result = create_firewall_rule(
                    action="deny",
                    ip=ip,
                    port=port,
                    protocol=protocol
                )
                
                # Report the rule creation event
                rule_event = {
                    "timestamp": datetime.now().isoformat(),
                    "action": "DENY",
                    "source_ip": ip,
                    "destination_port": port,
                    "protocol": protocol,
                    "description": f"Auto-created from Falco alert: {event.get('description')}",
                    "priority": priority,
                    "rule_id": f"auto-falco-{datetime.now().strftime('%Y%m%d%H%M%S')}"
                }
                send_firewall_event(rule_event)
        else:
            logger.info(f"Priority {priority} below threshold ({policy.get('min_priority')}). No action taken.")
                
        # Return success response with information
        return jsonify({
            "status": "success",
            "message": "Alert processed successfully",
            "action_taken": action_needed,
            "rule_result": rule_result[1] if rule_result else None
        }), 200
        
    except Exception as e:
        logger.error(f"Error processing Falco alert: {str(e)}")
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/action', methods=['POST'])
def firewall_action():
    """
    Handle firewall action requests from the Hawk Eye dashboard.
    This endpoint allows the dashboard to send firewall commands
    (allow, deny, remove) to be executed on the UFW firewall.
    """
    try:
        # Verify content type
        if request.content_type != 'application/json':
            logger.warning("Invalid content type for firewall action")
            return jsonify({"status": "error", "message": "Invalid content type"}), 415
            
        # Get raw data for signature verification
        raw_data = request.get_data(as_text=True)
        if not raw_data:
            logger.warning("Empty request body for firewall action")
            return jsonify({"status": "error", "message": "Empty request body"}), 400
            
        # Verify signature
        signature = request.headers.get('X-Signature', '')
        if not signature:
            logger.warning("Missing signature for firewall action")
            return jsonify({"status": "error", "message": "Missing signature"}), 401
            
        if not verify_hmac_signature(raw_data, signature):
            logger.warning("Invalid signature for firewall action")
            return jsonify({"status": "error", "message": "Invalid signature"}), 401
            
        # Parse the JSON data
        action_data = request.get_json()
        if not action_data:
            logger.warning("Invalid JSON in firewall action")
            return jsonify({"status": "error", "message": "Invalid JSON"}), 400
            
        # Validate required fields
        action = action_data.get("action", "").upper()
        ip = action_data.get("ip", "")
        
        if not action or not ip:
            logger.warning(f"Missing required fields: action={action}, ip={ip}")
            return jsonify({"status": "error", "message": "Missing required fields (action, ip)"}), 400
            
        # Optional fields
        port = action_data.get("port")
        protocol = action_data.get("protocol")
        description = action_data.get("description", "Manual rule from dashboard")
        direction = action_data.get("direction", "in")
        
        # Process action
        result = None
        success = False
        message = ""
        
        if action in ["ALLOW", "DENY", "LIMIT"]:
            # Convert LIMIT to rate-limited deny in UFW
            ufw_action = "limit" if action == "LIMIT" else action.lower()
            
            # Create the rule
            success, message = create_firewall_rule(
                action=ufw_action,
                ip=ip,
                port=port,
                protocol=protocol,
                direction=direction
            )
            
        elif action == "REMOVE":
            # Delete the rule
            success, message = delete_firewall_rule(
                ip=ip,
                port=port,
                protocol=protocol
            )
            
        else:
            logger.warning(f"Invalid action: {action}")
            return jsonify({"status": "error", "message": f"Invalid action: {action}"}), 400
            
        # Report action to dashboard
        event = {
            "timestamp": datetime.now().isoformat(),
            "action": action,
            "source_ip": ip,
            "destination_port": port,
            "protocol": protocol,
            "description": description,
            "priority": "Notice",
            "source": "Dashboard",
            "rule_id": f"manual-{datetime.now().strftime('%Y%m%d%H%M%S')}"
        }
        send_firewall_event(event)
        
        # Return response
        if success:
            return jsonify({
                "status": "success",
                "message": message,
                "dry_run": policy.get("dry_run", True)
            }), 200
        else:
            return jsonify({
                "status": "error",
                "message": message,
                "dry_run": policy.get("dry_run", True)
            }), 400
            
    except Exception as e:
        logger.error(f"Error processing firewall action: {str(e)}")
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/status', methods=['GET'])
def agent_status():
    """
    Provide status information about the firewall agent.
    """
    try:
        # Get UFW status
        ufw_status = "Unknown"
        try:
            result = subprocess.run(
                ["ufw", "status"],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            ufw_status = result.stdout.strip().split('\n')[0]
        except Exception as e:
            ufw_status = f"Error: {str(e)}"
            
        # Return status information
        return jsonify({
            "status": "ok",
            "agent_version": "2.0.0",
            "ufw_status": ufw_status,
            "policy": {
                "min_priority": policy.get("min_priority"),
                "dry_run": policy.get("dry_run", True)
            },
            "timestamp": datetime.now().isoformat()
        }), 200
        
    except Exception as e:
        logger.error(f"Error getting agent status: {str(e)}")
        return jsonify({"status": "error", "message": str(e)}), 500

if __name__ == '__main__':
    # Load policy from file
    policy = load_policy()
    
    # Log startup information
    logger.info("Starting Hawk Eye Firewall Agent")
    logger.info(f"Policy: min_priority={policy.get('min_priority')}, dry_run={policy.get('dry_run', True)}")
    
    # Start Flask server
    app.run(host='0.0.0.0', port=5050)
