"""
CRE AI Studio - Stripe to Google Analytics Webhook Server
Tracks new subscriber signups with marketing channel attribution
"""

import os
import json
import hmac
import hashlib
import requests
from flask import Flask, request, jsonify
from datetime import datetime

app = Flask(__name__)

# Configuration from environment variables
STRIPE_WEBHOOK_SECRET = os.environ.get('STRIPE_WEBHOOK_SECRET', '')
GA_MEASUREMENT_ID = os.environ.get('GA_MEASUREMENT_ID', 'G-V6HYB523GP')
GA_API_SECRET = os.environ.get('GA_API_SECRET', 'So2eAs91RzWOBXW4FjXv3g')
STRIPE_API_KEY = os.environ.get('STRIPE_API_KEY', '')

# Google Analytics Measurement Protocol endpoint
GA_ENDPOINT = f"https://www.google-analytics.com/mp/collect?measurement_id={GA_MEASUREMENT_ID}&api_secret={GA_API_SECRET}"


def verify_stripe_signature(payload, sig_header, secret):
    """Verify that the webhook came from Stripe"""
    if not secret:
        # Skip verification if no secret configured (for testing)
        return True
    
    try:
        # Parse the signature header
        elements = dict(item.split('=') for item in sig_header.split(','))
        timestamp = elements.get('t')
        signature = elements.get('v1')
        
        if not timestamp or not signature:
            return False
        
        # Create the signed payload
        signed_payload = f"{timestamp}.{payload}"
        
        # Compute expected signature
        expected_sig = hmac.new(
            secret.encode('utf-8'),
            signed_payload.encode('utf-8'),
            hashlib.sha256
        ).hexdigest()
        
        return hmac.compare_digest(expected_sig, signature)
    except Exception as e:
        print(f"Signature verification error: {e}")
        return False


def get_checkout_session_details(session_id):
    """Fetch full checkout session details from Stripe including line items"""
    try:
        # Get session with expanded line items
        response = requests.get(
            f"https://api.stripe.com/v1/checkout/sessions/{session_id}",
            params={'expand[]': 'line_items'},
            auth=(STRIPE_API_KEY, '')
        )
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        print(f"Error fetching session details: {e}")
    return None


def extract_tracking_params(session):
    """Extract GA tracking parameters from checkout session metadata or URL params"""
    metadata = session.get('metadata', {})
    
    # Try to get client_id from metadata (passed from website)
    client_id = metadata.get('ga_client_id', '')
    
    # If no client_id, generate one based on customer email for consistency
    if not client_id:
        customer_details = session.get('customer_details', {})
        email = customer_details.get('email', '')
        if email:
            # Create a consistent client_id from email hash
            client_id = hashlib.md5(email.encode()).hexdigest()[:20] + '.website'
        else:
            # Fallback: use session ID
            client_id = session.get('id', 'unknown')[:20] + '.stripe'
    
    # Extract UTM parameters if passed
    utm_params = {
        'source': metadata.get('utm_source', ''),
        'medium': metadata.get('utm_medium', ''),
        'campaign': metadata.get('utm_campaign', ''),
        'term': metadata.get('utm_term', ''),
        'content': metadata.get('utm_content', '')
    }
    
    return client_id, utm_params


def send_to_google_analytics(session):
    """Send purchase event to Google Analytics"""
    
    # Extract tracking parameters
    client_id, utm_params = extract_tracking_params(session)
    
    # Get transaction details
    session_id = session.get('id', '')
    amount_total = session.get('amount_total', 0) / 100  # Convert cents to dollars
    currency = session.get('currency', 'usd').upper()
    
    # Get product/item details
    items = []
    line_items = session.get('line_items', {}).get('data', [])
    
    for item in line_items:
        items.append({
            'item_id': item.get('price', {}).get('id', 'unknown'),
            'item_name': item.get('description', 'Subscription'),
            'item_category': 'subscription',
            'price': item.get('amount_total', 0) / 100,
            'quantity': item.get('quantity', 1)
        })
    
    # If no line items found, create a generic one
    if not items:
        items.append({
            'item_id': 'subscription',
            'item_name': 'CRE AI Studio Subscription',
            'item_category': 'subscription',
            'price': amount_total,
            'quantity': 1
        })
    
    # Get customer details for user properties
    customer_details = session.get('customer_details', {})
    customer_email = customer_details.get('email', '')
    
    # Get the "How did you hear about us" response
    custom_fields = session.get('custom_fields', [])
    referral_source = ''
    for field in custom_fields:
        if field.get('key') == 'howdidyouhearaboutcreaistudio':
            referral_source = field.get('text', {}).get('value', '')
            break
    
    # Build the GA4 Measurement Protocol payload
    payload = {
        'client_id': client_id,
        'events': [{
            'name': 'new_subscriber',
            'params': {
                'transaction_id': session_id,
                'value': amount_total,
                'currency': currency,
                'items': items,
                # Custom parameters
                'payment_method': 'stripe',
                'customer_email': customer_email,
                'self_reported_source': referral_source
            }
        }]
    }
    
    # Add traffic source if available
    if utm_params.get('source'):
        payload['events'][0]['params']['source'] = utm_params['source']
    if utm_params.get('medium'):
        payload['events'][0]['params']['medium'] = utm_params['medium']
    if utm_params.get('campaign'):
        payload['events'][0]['params']['campaign'] = utm_params['campaign']
    
    # Add user properties
    if customer_email:
        payload['user_properties'] = {
            'email': {'value': customer_email}
        }
    
    # Send to Google Analytics
    try:
        response = requests.post(
            GA_ENDPOINT,
            json=payload,
            headers={'Content-Type': 'application/json'}
        )
        
        print(f"GA Response Status: {response.status_code}")
        print(f"GA Response Body: {response.text}")
        print(f"Sent purchase event: transaction_id={session_id}, value={amount_total} {currency}")
        print(f"Client ID: {client_id}")
        print(f"UTM Source: {utm_params.get('source', 'none')}")
        print(f"Full payload sent: {json.dumps(payload, indent=2)}")
        
        return response.status_code == 204 or response.status_code == 200
    except Exception as e:
        print(f"Error sending to GA: {e}")
        return False


@app.route('/webhook', methods=['POST'])
def stripe_webhook():
    """Handle incoming Stripe webhooks"""
    payload = request.get_data(as_text=True)
    sig_header = request.headers.get('Stripe-Signature', '')
    
    # Verify signature
    if STRIPE_WEBHOOK_SECRET and not verify_stripe_signature(payload, sig_header, STRIPE_WEBHOOK_SECRET):
        print("Invalid signature")
        return jsonify({'error': 'Invalid signature'}), 400
    
    try:
        event = json.loads(payload)
    except json.JSONDecodeError:
        return jsonify({'error': 'Invalid JSON'}), 400
    
    event_type = event.get('type', '')
    print(f"Received event: {event_type}")
    
    # Handle checkout.session.completed (new subscriber)
    if event_type == 'checkout.session.completed':
        print("=" * 50)
        print("PROCESSING CHECKOUT SESSION COMPLETED EVENT")
        print("=" * 50)
        session = event.get('data', {}).get('object', {})
        session_id = session.get('id', '')
        
        # Fetch full session details with line items
        full_session = get_checkout_session_details(session_id)
        if full_session:
            session = full_session
        
        # Only track if this is a subscription (not one-time payment)
        mode = session.get('mode', '')
        if mode == 'subscription':
            print(f"Processing new subscription: {session_id}")
            success = send_to_google_analytics(session)
            if success:
                print(f"Successfully sent to GA: {session_id}")
            else:
                print(f"Failed to send to GA: {session_id}")
        else:
            # Also track one-time payments (like the AI Tool Primer Guide)
            print(f"Processing payment: {session_id} (mode: {mode})")
            success = send_to_google_analytics(session)
    
    return jsonify({'status': 'received'}), 200


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'service': 'CRE AI Studio Stripe-GA Webhook',
        'ga_measurement_id': GA_MEASUREMENT_ID,
        'timestamp': datetime.utcnow().isoformat()
    }), 200


@app.route('/', methods=['GET'])
def index():
    """Root endpoint"""
    return jsonify({
        'service': 'CRE AI Studio Stripe-GA Webhook',
        'endpoints': {
            '/webhook': 'POST - Stripe webhook endpoint',
            '/health': 'GET - Health check'
        }
    }), 200


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)
