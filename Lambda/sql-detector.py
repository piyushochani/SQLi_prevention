import os
import json
import boto3
import base64
import gzip
import time
import logging
import re
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# --------------------------
# Environment variables
# --------------------------
SNS_TOPIC = os.environ.get("SNS_TOPIC", "")
WAF_SCOPE = os.environ.get("WAF_SCOPE", "REGIONAL")  
WAF_IP_SET_ID = os.environ.get("WAF_IP_SET_ID", "")
WAF_IP_SET_NAME = os.environ.get("WAF_IP_SET_NAME", "")
AWS_REGION = os.environ.get("AWS_REGION", "ap-south-1")
BLOCK_THRESHOLD = float(os.environ.get("BLOCK_THRESHOLD", "3.0"))

sns = boto3.client("sns", region_name=AWS_REGION)
wafv2 = boto3.client("wafv2", region_name=AWS_REGION)

# --------------------------
# ML-like weights
# --------------------------
ML_WEIGHTS = {
    "UNION": 1.4,
    "DROP": 2.0,
    "INFORMATION_SCHEMA": 2.5,
    "1=1": 1.6,
    "--": 0.8,
    "/*": 0.8,
    "*/": 0.8,
    "SELECT_ALL_COLUMNS": 0.4,
    "LENGTH": 0.3
}

IP_REGEX = re.compile(r"(?:(?:\d{1,3}\.){3}\d{1,3})")
SELECT_ALL_RE = re.compile(r"SELECT\s+\*\s+FROM", re.IGNORECASE)


# --------------------------
# Rule-based score
# --------------------------
def rule_score(q):
    q_upper = q.upper()
    score = 0
    reasons = []

    if "UNION" in q_upper:
        score += 2
        reasons.append("UNION keyword detected")

    if "1=1" in q_upper:
        score += 2
        reasons.append("Tautology (1=1)")

    if "--" in q or "/*" in q or "*/" in q:
        score += 1
        reasons.append("SQL comment detected")

    if "INFORMATION_SCHEMA" in q_upper:
        score += 3
        reasons.append("Access to INFORMATION_SCHEMA")

    if len(q) > 150:
        score += 1
        reasons.append("Abnormally long query")

    return float(score), reasons


# --------------------------
# ML-like score
# --------------------------
def ml_score(q):
    q_upper = q.upper()
    score = 0.0
    details = []

    for token, w in ML_WEIGHTS.items():
        if token == "SELECT_ALL_COLUMNS":
            if SELECT_ALL_RE.search(q):
                score += w
                details.append("select_all_columns")
        elif token == "LENGTH":
            if len(q) > 200:
                score += ((len(q) - 200) / 200.0) * w
                details.append("very_long_query")
        else:
            if token in q_upper:
                score += w
                details.append(token.lower())

    return score, details


# --------------------------
# Combine rule + ML scores
# --------------------------
def final_score(rule_score, ml_score):
    return rule_score * 0.7 + ml_score * 0.3


# --------------------------
# Extract IP (best effort)
# --------------------------
def extract_ip_from_message(msg):
    # Try patterns like: host=1.2.3.4, client=1.2.3.4, etc.
    m = re.search(r"(host=|client=|from\s+)(?P<ip>\d{1,3}(?:\.\d{1,3}){3})", msg, re.IGNORECASE)
    if m:
        return m.group("ip")

    # fallback plain IPv4
    m2 = IP_REGEX.search(msg)
    if m2:
        return m2.group(0)

    return None


# --------------------------
# WAF IP set update
# --------------------------
def add_ip_to_waf(ip):
    if not WAF_IP_SET_ID or not WAF_IP_SET_NAME:
        return False, "WAF not configured"

    cidr = f"{ip}/32"

    try:
        resp = wafv2.get_ip_set(
            Name=WAF_IP_SET_NAME,
            Scope=WAF_SCOPE,
            Id=WAF_IP_SET_ID
        )
        addresses = resp["IPSet"]["Addresses"]
        lock_token = resp["LockToken"]

        if cidr in addresses:
            return False, "already_in_ipset"

        addresses.append(cidr)

        wafv2.update_ip_set(
            Name=WAF_IP_SET_NAME,
            Scope=WAF_SCOPE,
            Id=WAF_IP_SET_ID,
            Addresses=addresses,
            LockToken=lock_token
        )

        return True, "ip_blocked"

    except Exception as e:
        logger.error("WAF update error: %s", str(e))
        return False, f"error: {str(e)}"


# --------------------------
# Build nice SNS email
# --------------------------
def publish_alert(payload):
    message = f"""
🚨 *SQL Injection Attempt Detected* 🚨

*Timestamp:* {payload['time']}
*Final Score:* {payload['final_score']:.2f}

*Rule-based Score:* {payload['rule_score']:.2f}
*Rule Indicators:* {', '.join(payload['rule_reasons']) if payload['rule_reasons'] else 'None'}

*ML Score:* {payload['ml_score']:.2f}
*ML Indicators:* {', '.join(payload['ml_reasons']) if payload['ml_reasons'] else 'None'}

*Query:* {payload['query']}

*Source IP:* {payload['ip'] or '❌ Not available (RDS logs do not include client IP)'}

*Action:* {payload['action_taken']}

---

📌 *Original Log Entry:*  {payload['original_log']}

"""

    sns.publish(
        TopicArn=SNS_TOPIC,
        Subject="[ALERT] SQL Injection Attempt Detected",
        Message=message
    )


# --------------------------
# Parse CloudWatch compressed data
# --------------------------
def parse_cloudwatch(event):
    data = event["awslogs"]["data"]
    decoded = gzip.decompress(base64.b64decode(data))
    return json.loads(decoded).get("logEvents", [])


# --------------------------
# MAIN LAMBDA HANDLER
# --------------------------
def lambda_handler(event, context):
    log_events = parse_cloudwatch(event)
    results = []

    for entry in log_events:
        msg = entry.get("message", "")

        if "Query" not in msg:
            continue

        try:
            raw_query = msg.split("Query", 1)[1].strip()
        except:
            raw_query = msg.strip()

        rscore, rreasons = rule_score(raw_query)
        mscore, mreasons = ml_score(raw_query)
        fscore = final_score(rscore, mscore)

        ip = extract_ip_from_message(msg)

        action = "no_action"
        block_details = None

        if fscore >= BLOCK_THRESHOLD and ip:
            blocked, status = add_ip_to_waf(ip)
            action = status
            block_details = {"ip": ip, "status": status}

        elif fscore >= BLOCK_THRESHOLD and not ip:
            action = "no_ip_found"

        alert_payload = {
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
            "query": raw_query,
            "rule_score": rscore,
            "rule_reasons": rreasons,
            "ml_score": mscore,
            "ml_reasons": mreasons,
            "final_score": fscore,
            "ip": ip,
            "action_taken": action,
            "original_log": msg
        }

        if rscore >= 2 or fscore >= BLOCK_THRESHOLD:
            publish_alert(alert_payload)

        results.append(alert_payload)

    return {"status": "ok", "processed": len(results)}

