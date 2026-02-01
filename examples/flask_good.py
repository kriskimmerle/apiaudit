"""Flask example with proper security practices"""
from flask import Flask, request, jsonify
from flask_login import login_required
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)

# Proper CORS configuration
CORS(app, origins=["https://example.com", "https://app.example.com"])

# Rate limiting configured
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)


@app.route('/api/users', methods=['GET'])
@login_required
@limiter.limit("10 per minute")
def get_users():
    # Using parameterized queries (safe)
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    
    # No sensitive data in response
    return jsonify({
        'username': 'john',
        'email': 'john@example.com'
    })


@app.post('/api/data')
@login_required
def create_data():
    # Proper input validation with schema
    schema.validate(request.json)
    data = request.json
    return jsonify({'status': 'ok'})


@app.errorhandler(Exception)
def handle_error(e):
    # Generic error message, no details leaked
    return jsonify({'error': 'An error occurred'}), 500


if __name__ == '__main__':
    # Debug disabled for production
    app.run(debug=False, ssl_context='adhoc')
